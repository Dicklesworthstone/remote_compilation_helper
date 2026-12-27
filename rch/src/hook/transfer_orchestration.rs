//! Transfer / remote-execution orchestration for the hook.
//!
//! This submodule owns the remote-build execution pipeline: `execute_remote_compilation`
//! — which syncs the project to a worker, runs the command remotely with a
//! streaming heartbeat, and retrieves artifacts back — together with the leaf
//! telemetry-forwarding helpers it drives (wrapping the remote command so it
//! piggybacks worker telemetry on stdout, and the two daemon-IPC POST helpers
//! that forward the collected `WorkerTelemetry` / `TestRunRecord` back to the
//! local daemon).
//!
//! It reaches its support layer from the parent via `use super::*`: the
//! sync-topology / dependency-manifest helpers, `HookReporter`, and the
//! `rch_common` types/consts. The offload SSH primitives now live in the sibling
//! `ssh` submodule — this module drives the remote topology preflight via
//! `ensure_worker_projects_topology`, imported explicitly below. The build
//! heartbeat (`progress_reporting`) and the repo_updater pre-sync entry point
//! (`repo_updater`) likewise live in sibling submodules and are imported below.
//!
//! `execute_remote_compilation` is `pub(super)` (its only non-test callers,
//! `run_hook`/`run_exec`, are re-exported into `hook`); `wrap_command_with_telemetry`
//! stays `pub(super)` for the hook test suite; the two daemon-IPC POST helpers
//! are private to this module.

use super::artifact_patterns::{
    artifact_delivery_kind, expected_output_glob_list, get_custom_target_artifact_patterns,
    get_project_artifact_patterns, kind_has_enumerable_output_contract,
    kind_produces_transferable_artifacts, sync_back_verified_zero_build_outputs,
    sync_back_verified_zero_package_archives,
};
use super::artifact_triple::{describe_findings, foreign_target_artifacts};
use super::cargo_output_contract::{CargoOutputCapture, CargoOutputContract};
use super::cargo_target_dir::{
    cargo_target_env_allowlist, cargo_target_env_overrides, default_host_target_triple,
    explicit_target_triple_for_command, remote_cargo_pooled_target_dir_name,
    remote_cargo_target_dir_name, stale_target_reap_idle_hours, target_reuse_disabled,
};
use super::daemon_ipc::urlencoding_encode;
use super::dependency_closure::{
    SyncClosureMode, SyncClosurePlanEntry, SyncRootOutcome, build_native_sync_closure_plan,
    build_owned_sync_closure_layout, build_sync_closure_manifest, build_sync_closure_plan,
    merge_sync_result, native_repository_source_root, place_closure_in_build_container,
    verify_remote_dependency_manifests, verify_selected_dependency_inputs,
    workspace_metadata_sync_patterns,
};
use super::formatting::{cache_hit, detect_target_label, emit_job_banner, render_compile_summary};
use super::progress_reporting::{
    BuildHeartbeatLoop, BuildHeartbeatSnapshot, mark_heartbeat_progress,
};
use super::remote_result::{CollectionFailure, RemoteExecutionResult, transfer_counts};
use super::repo_updater::maybe_sync_repo_set_with_repo_updater;
use super::source_fidelity::{
    PreparedSourceContentRoot, attach_coalesced_source_roots, attach_prepared_attestation,
    attach_prepared_state, bind_build_source_aliases, build_source_commit_env,
    capture_build_source_stamp, coalesce_source_content_plan,
    finalize_owned_source_content_receipt, finalize_source_content_receipt,
    guard_owned_source_content_cargo_config, owned_source_content_freshness_identity,
    prepare_clean_overlay_source_content_root, prepare_dependency_request,
    prepare_source_content_root, reconcile_build_source_stamps,
    validate_owned_source_content_closure, verify_coalesced_source_plan,
    verify_owned_source_content_roots, verify_source_content_roots,
};
use super::ssh::{
    acquire_clean_overlay_source_pair, ensure_worker_projects_topology,
    remote_preflight_topology_policy,
};
use super::*;

#[path = "cargo_manifest.rs"]
mod cargo_manifest;

#[path = "retrieval_recovery.rs"]
pub(crate) mod recovery;

#[path = "source_namespace.rs"]
mod source_namespace;
pub(super) use source_namespace::SourceTopologyIncompatible;

fn source_sync_report<'a>(
    roots: impl IntoIterator<Item = &'a SyncClosurePlanEntry>,
) -> SourceSyncReport {
    let mut roots: Vec<_> = roots
        .into_iter()
        .map(|entry| SourceSyncRoot {
            local_root: entry.local_root.clone(),
            remote_root: entry.remote_root.clone(),
            mode: match entry.mode {
                SyncClosureMode::Full => "full",
                SyncClosureMode::WorkspaceMetadata => "workspace_metadata",
            }
            .to_owned(),
        })
        .collect();
    roots.sort_by(|left, right| {
        left.remote_root
            .cmp(&right.remote_root)
            .then_with(|| left.local_root.cmp(&right.local_root))
    });
    SourceSyncReport { roots }
}

fn completed_source_sync_report(
    plan: &[SyncClosurePlanEntry],
    outcomes: &[(SyncClosurePlanEntry, SyncRootOutcome)],
) -> anyhow::Result<SourceSyncReport> {
    for (entry, outcome) in outcomes {
        match outcome {
            SyncRootOutcome::Synced => {}
            SyncRootOutcome::Skipped { reason } => anyhow::bail!(
                "source-only preparation skipped required root {}: {reason}",
                entry.local_root.display()
            ),
            SyncRootOutcome::Failed { error } => anyhow::bail!(
                "source-only preparation failed required root {}: {error}",
                entry.local_root.display()
            ),
        }
    }
    let report = source_sync_report(outcomes.iter().map(|(entry, _)| entry));
    anyhow::ensure!(
        !plan.is_empty() && report == source_sync_report(plan.iter()),
        "source-only uploads do not exactly cover the required closure"
    );
    Ok(report)
}

struct ConvergenceBuildContext<'a> {
    socket_path: &'a str,
    worker_id: &'a str,
    build_id: u64,
    local_wrapper_id: &'a str,
    namespace: &'a str,
    closure_key: &'a str,
    closure_version: &'a str,
    required_repos: &'a [String],
}

async fn emit_sync_plan_convergence_observation(
    ctx: &ConvergenceBuildContext<'_>,
    root_outcomes: &[(SyncClosurePlanEntry, SyncRootOutcome)],
    duration_ms: u64,
    verification_error: Option<&str>,
) {
    let mut observed: Vec<String> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut skipped_count = 0u32;
    let mut failure_reasons: Vec<String> = Vec::new();
    for (entry, outcome) in root_outcomes {
        let norm = rch_common::normalize_convergence_repo_path(&entry.local_root.to_string_lossy());
        if norm.is_empty() {
            continue;
        }
        match outcome {
            SyncRootOutcome::Synced => observed.push(norm),
            SyncRootOutcome::Skipped { reason } => {
                skipped_count = skipped_count.saturating_add(1);
                missing.push(norm);
                failure_reasons.push(format!("skipped: {reason}"));
            }
            SyncRootOutcome::Failed { error } => {
                missing.push(norm);
                failure_reasons.push(format!("failed: {error}"));
            }
        }
    }
    if let Some(err) = verification_error {
        failure_reasons.push(format!("closure verification failed: {err}"));
        observed.clear();
        missing = ctx.required_repos.to_vec();
    } else {
        observed.sort();
        observed.dedup();
        let obs_set: std::collections::BTreeSet<&str> =
            observed.iter().map(String::as_str).collect();
        for req in ctx.required_repos {
            if !obs_set.contains(req.as_str()) && !missing.contains(req) {
                missing.push(req.clone());
            }
        }
    }
    missing.sort();
    missing.dedup();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default();
    let observation = rch_common::RepoConvergenceObservationRequest {
        schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
        worker_id: ctx.worker_id.to_string(),
        build_id: ctx.build_id,
        local_wrapper_id: ctx.local_wrapper_id.to_string(),
        daemon_incarnation: None,
        namespace: ctx.namespace.to_string(),
        closure_key: ctx.closure_key.to_string(),
        closure_version: ctx.closure_version.to_string(),
        required_repos: ctx.required_repos.to_vec(),
        synced_count: u32::try_from(observed.len()).unwrap_or(u32::MAX),
        failed_count: u32::try_from(missing.len()).unwrap_or(u32::MAX),
        skipped_count,
        duration_ms,
        failure: (!failure_reasons.is_empty()).then(|| failure_reasons.join("; ")),
        observed_repos: observed,
        missing_repos: missing,
        observed_at_unix_ms: now_ms,
        report_seq: 2,
    };
    if let Err(err) =
        super::daemon_ipc::report_repo_convergence_observation(ctx.socket_path, &observation).await
    {
        debug!("repo convergence observation (sync_plan) skipped: {err}");
    }
}

async fn verify_uploaded_cargo_closure(
    worker: &WorkerConfig,
    root_outcomes: &[(SyncClosurePlanEntry, SyncRootOutcome)],
    package_roots: &[PathBuf],
    selected_manifest: bool,
    policy: &PathTopologyPolicy,
    reporter: &HookReporter,
    source_identity: Option<&str>,
) -> anyhow::Result<()> {
    // Collapsed package transfers still require every original manifest.
    // Preserve the actual uploaded mapping rather than inventing a manifest
    // at the repository root for either execution or source-only work.
    let manifest_outcomes;
    let preflight_outcomes = if selected_manifest {
        manifest_outcomes =
            cargo_manifest::manifest_preflight_outcomes(root_outcomes, package_roots, policy)?;
        &manifest_outcomes
    } else {
        root_outcomes
    };
    verify_remote_dependency_manifests(worker, preflight_outcomes, reporter, source_identity).await
}

/// Read the durable completion receipt after the execution SSH session exits.
///
/// The read is idempotent (it only `cat`s an immutable, identity-bound file),
/// so a transient SSH failure is retried briefly instead of turning a build
/// that already finished into "completion unconfirmed", which retains its
/// source ownership and fences later builds on that worker. Only errors are
/// retried; an absent receipt is evidence and is returned at once.
async fn read_completion_with_retry(
    pipeline: &TransferPipeline,
    worker: &WorkerConfig,
) -> anyhow::Result<Option<i32>> {
    // Previously three 10-second reads plus 1/2-second backoffs: preserve
    // that worst-case budget at scale 1, but let fast transport failures retry
    // while time remains. The per-read deadline is scaled independently.
    retry_completion_probe(
        rch_common::timing::scale_duration(Duration::from_secs(33)),
        Duration::from_secs(1),
        async || pipeline.read_recovery_completion(worker).await,
    )
    .await
}

/// Retry errors within one monotonic budget, including probe time and backoff.
/// An absent receipt is evidence and returns immediately. Dropping an expired
/// read also drops its owned SSH process group; retries never overlap readers.
async fn retry_completion_probe(
    budget: Duration,
    backoff: Duration,
    mut probe: impl AsyncFnMut() -> anyhow::Result<Option<i32>>,
) -> anyhow::Result<Option<i32>> {
    let budget = budget.min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    let deadline = tokio::time::Instant::now()
        .checked_add(budget)
        .context("completion receipt retry deadline exceeds the clock range")?;
    let mut attempt = 1_u64;
    let mut delay = backoff.max(Duration::from_millis(1));
    let max_delay = delay.saturating_mul(2);
    loop {
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "completion receipt retry budget exhausted"
        );
        let result = tokio::time::timeout_at(deadline, probe())
            .await
            .map_err(|_| anyhow::anyhow!("completion receipt retry budget exhausted"))?;
        // Tokio polls the reader before its timer. A reader that becomes ready
        // at the deadline, or does not yield while collecting, is still late.
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "completion receipt retry budget exhausted"
        );
        match result {
            Err(error) => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining <= delay {
                    return Err(error.context("completion receipt retry budget exhausted"));
                }
                warn!(attempt, %error, "completion probe failed; retrying");
                tokio::time::sleep(delay).await;
                delay = delay.saturating_mul(2).min(max_delay);
                attempt = attempt.saturating_add(1);
            }
            other => return other,
        }
    }
}

/// Keep ownership failures distinct from a confirmed pre-workload setup refusal.
fn confirm_source_pair_execution(
    lock: Option<&mut super::ssh::RemoteSourceAuthorityLock>,
    exit_code: i32,
    own_255: bool,
) -> anyhow::Result<()> {
    if !super::ssh::proves_remote_completion(exit_code, own_255) {
        return Err(anyhow::anyhow!(
            "SSH execution exit {exit_code} does not prove remote completion"
        )
        .context(crate::transfer::RemoteExecutionUnconfirmed));
    }
    if let Some(lock) = lock {
        lock.ensure_execution_finished(exit_code, own_255)
            .context(crate::transfer::RemoteExecutionUnconfirmed)?;
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct CompileUiState {
    progress: Option<CompilationProgress>,
    pub(super) output: String,
    pub(super) output_truncated: bool,
    crates_compiled: Option<u32>,
    warnings: Option<u32>,
}

impl CompileUiState {
    pub(super) fn new(progress: Option<CompilationProgress>) -> Self {
        Self {
            progress,
            ..Self::default()
        }
    }

    pub(super) fn capture_stderr(
        &mut self,
        line: &str,
        capture: &mut String,
        diagnostic: bool,
        mut emit: impl FnMut(&str),
    ) {
        if diagnostic {
            // Attempt-bound failure causes must survive both UI truncation
            // and an unconfirmed execution return before result processing.
            emit(line);
        } else if let Some(progress) = self.progress.as_mut() {
            progress.update_from_line(line);
            if !self.output_truncated {
                const MAX_OUTPUT_BYTES: usize = 256 * 1024;
                if self.output.len() + line.len() <= MAX_OUTPUT_BYTES {
                    self.output.push_str(line);
                } else {
                    self.output_truncated = true;
                }
            }
        } else {
            emit(line);
        }
        capture.push_str(line);
    }
}

pub(super) fn capture_disk_budget_diagnostic(
    pipeline: &TransferPipeline,
    line: &str,
    state: &mut CompileUiState,
    capture: &mut String,
    emit: impl FnMut(&str),
) -> Option<crate::transfer::RemoteBuildDiskBudgetExceeded> {
    let failure = pipeline.parse_disk_budget_marker(line)?;
    state.capture_stderr(line, capture, true, emit);
    Some(failure)
}

fn capture_disk_guardian_diagnostic(
    pipeline: &TransferPipeline,
    line: &str,
    state: &mut CompileUiState,
    capture: &mut String,
    emit: impl FnMut(&str),
) -> Option<crate::transfer::DiskGuardianEvent> {
    let event = pipeline.parse_disk_guardian_marker(line)?;
    state.capture_stderr(line, capture, true, emit);
    Some(event)
}

fn capture_cpu_budget_diagnostic(
    pipeline: &TransferPipeline,
    line: &str,
    state: &mut CompileUiState,
    capture: &mut String,
    emit: impl FnMut(&str),
) -> Option<crate::transfer::RemoteBuildCpuBudgetExceeded> {
    let failure = pipeline.parse_cpu_budget_marker(line)?;
    state.capture_stderr(line, capture, true, emit);
    Some(failure)
}

/// Keep completion evidence separate from the measurements eligible for
/// learning. Both streamed diagnostics and the durable receipt use this path.
#[derive(Default)]
struct DiskUsageCapture {
    supervisor_wait: Option<rch_common::process_identity::SupervisorWait>,
    worker_timing: Option<crate::transfer::WorkerTiming>,
    peak_output_bytes: Option<u64>,
    peak_growth_bytes: Option<u64>,
    observation: Option<rch_common::BuildDiskObservation>,
    exit_code: Option<i32>,
    output_complete: Option<bool>,
    conflict: bool,
    largest_process_bytes: Option<u64>,
    build_memory_bytes: Option<u64>,
}

impl DiskUsageCapture {
    fn capture(&mut self, pipeline: &TransferPipeline, line: &str) -> bool {
        let Some(usage) = pipeline.parse_complete_disk_usage(line) else {
            return false;
        };
        let wait = usage.supervisor_wait();
        // The supervisor can print the same receipt live and after drain.
        // Never upgrade missing evidence or pick a side on disagreement.
        if self.is_missing() {
            self.supervisor_wait = wait;
            self.worker_timing = usage.worker_timing();
        } else {
            if self.supervisor_wait != wait {
                self.supervisor_wait = None;
            }
            if self.worker_timing != usage.worker_timing() {
                self.worker_timing = None;
            }
        }
        let peak = usage.peak_output_bytes;
        let status = usage.exit_code;
        let growth = Some(usage.peak_growth_bytes);
        let observation = usage.incremental;
        let output_complete = Some(usage.output_complete);
        if (self.exit_code.is_some() && self.exit_code != status)
            || (self.peak_output_bytes.is_some()
                && (self.peak_output_bytes != Some(peak)
                    || self.peak_growth_bytes != growth
                    || self.observation != observation
                    || self.output_complete != output_complete))
        {
            self.conflict = true;
        }
        self.peak_growth_bytes = growth;
        self.observation = observation;
        self.exit_code = status;
        self.output_complete = output_complete;
        self.peak_output_bytes = Some(self.peak_output_bytes.unwrap_or(0).max(peak));
        // Unlike the disk figures these say the same whatever became of the
        // output, so neither a conflict nor a partial walk takes them away.
        self.largest_process_bytes = self.largest_process_bytes.max(usage.largest_process_bytes);
        self.build_memory_bytes = self.build_memory_bytes.max(usage.build_memory_bytes);
        true
    }

    fn is_missing(&self) -> bool {
        self.peak_output_bytes.is_none()
    }

    fn matches_exit(&self, exit_code: i32) -> bool {
        !self.conflict && (self.is_missing() || self.exit_code == Some(exit_code))
    }

    /// The supervisor saw its command itself exit 255, with none of its
    /// processes left. It is the innermost layer, so an outer launcher that
    /// ends with 255 because it lost track of the build does not count.
    fn observed_exit_255(&self) -> bool {
        use rch_common::process_identity::SupervisorWait;
        self.matches_exit(255) && self.supervisor_wait == Some(SupervisorWait::Exited(255))
    }

    fn learning_measurements(&self) -> (Option<u64>, Option<rch_common::BuildDiskObservation>) {
        if !self.conflict && self.output_complete == Some(true) {
            (self.peak_output_bytes, self.observation)
        } else {
            (None, None)
        }
    }

    /// One vanished file or too many of them cost a build its observation, and
    /// most large builds meet that (bd-xpan4.10). Their growth is still known,
    /// and nothing else tells the daemon.
    fn finished_growth(&self) -> Option<u64> {
        let (peak, observation) = self.learning_measurements();
        self.peak_growth_bytes
            .filter(|_| peak.is_some() && observation.is_none())
    }
}

/// A holder can disappear while durable completion is being read. Recheck the
/// actual guard before turning a setup refusal into permission to fail over.
pub(super) fn ensure_remote_process_setup_after_completion(
    pipeline: &TransferPipeline,
    result: &rch_common::CommandResult,
    source_pair_lock: Option<&mut super::ssh::RemoteSourceAuthorityLock>,
    own_255: bool,
) -> anyhow::Result<()> {
    confirm_source_pair_execution(source_pair_lock, result.exit_code, own_255)?;
    pipeline.ensure_remote_process_setup(result)
}

/// A fresh custom-target pipeline must retain the same source grant as the
/// execution pipeline. Its size/header probes and rsync sender are activities
/// too: cancellation must drain them and fence queued reads before releasing
/// the target pool to another invocation.
fn bind_retrieval_source_authority(
    pipeline: TransferPipeline,
    source_identity: Option<&str>,
) -> anyhow::Result<TransferPipeline> {
    match source_identity {
        Some(identity) => pipeline.with_source_authority(identity.to_owned()),
        None => Ok(pipeline),
    }
}

/// Whether delivery reached a final decision, so the invocation may record its
/// return, retire the source tree and release the source pair. A transient
/// transfer failure may not: recovery must finish that delivery first.
///
/// An E327 platform rejection is final. Recovery repeats the same rejection and
/// then retires and releases (`recover_owned_job_until_retired`), so waiting only kept
/// the pair claimed: that worker then refused every later job of the project as
/// an "unfinished overlapping physical source owner" (bd-dxsx5).
fn retrieval_reached_terminal_decision(
    artifacts_failed: bool,
    cargo_evidence_terminal: bool,
    platform_rejected: bool,
    all_result_dirs_retrieved: bool,
) -> bool {
    (!artifacts_failed || cargo_evidence_terminal || platform_rejected) && all_result_dirs_retrieved
}

/// Missing declared results always take precedence. For a failed compiler or
/// test command, a pending diagnostic copy must preserve its known exit.
fn delivery_exit(
    payload_exit: i32,
    collection_failed: bool,
    diagnostics_pending: bool,
    results_complete: bool,
) -> i32 {
    if collection_failed && !(diagnostics_pending && results_complete && payload_exit != 0) {
        EXIT_ARTIFACT_TRANSFER_FAILED
    } else {
        payload_exit
    }
}

/// Cargo can place a caller-owned test executable inside its build cache.
/// Count it only when both Cargo's completed receipt and this transfer identify
/// the file in the requested target's executable tree. Both collectors still
/// verify all required staged files before publication.
/// A receipt that proves there was nothing to return settles the question too:
/// after a library-only build the transfer can match only target metadata.
fn verified_zero_outputs_after_cargo_receipt(
    manifest: &[String],
    matched: Option<u32>,
    kind: Option<CompilationKind>,
    custom_target: bool,
    pinned_triple: Option<&str>,
    contract: Option<&CargoOutputContract>,
) -> bool {
    sync_back_verified_zero_build_outputs(manifest, matched, kind, custom_target)
        && !contract.is_some_and(|contract| {
            contract.only_private_libraries
                || manifest.iter().any(|path| {
                    contract.required_files.contains(Path::new(path))
                        && super::artifact_triple::in_scope_output_path(
                            path,
                            custom_target,
                            pinned_triple,
                        )
                        .is_some()
                })
        })
}

/// A recovery request can interrupt collection, never execution. Keep the same
/// session and authority guards outside this boundary across the one explicit
/// retry, and wait for transport cancellation to reap its receiver first.
///
/// `pipeline` is the result of preparing the local stage. The command has ended
/// by then, so a stage that cannot be prepared is one more failed collection.
/// Any other error would call the completion unconfirmed and take the worker
/// out of service for a problem of this machine.
async fn retrieve_with_live_recovery<T>(
    pipeline: anyhow::Result<TransferPipeline>,
    lease: Option<&DurableLeaseWriter>,
    mut retrieve: impl AsyncFnMut(&TransferPipeline) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let pipeline = &pipeline?;
    // Retrieval futures are large; heap-pin them (bd-uz82c).
    let Some(lease) = lease else {
        return Box::pin(retrieve(pipeline)).await;
    };
    let evidence = lease.snapshot();
    if evidence.recovery.is_none() || evidence.identity.remote_build_id.is_none() {
        return Box::pin(retrieve(pipeline)).await;
    }
    let receipt = default_job_lease_directory()
        .join(format!("{}.recover", evidence.identity.local_wrapper_id));
    let started = tokio::time::Instant::now();
    for attempt in 0..2 {
        let (cancel, requested) = tokio::sync::watch::channel(false);
        let controlled = pipeline.clone().with_retrieval_control(requested, started);
        let result = {
            let mut retrieval = Box::pin(retrieve(&controlled));
            let mut poll = tokio::time::interval(Duration::from_millis(250));
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    result = &mut retrieval => break Some(result),
                    _ = poll.tick(), if attempt == 0 => {
                        if consume_recovery_request(&receipt, &evidence.identity) {
                            info!(wrapper_id = %evidence.identity.local_wrapper_id, "Interrupting artifact collection for same-job recovery");
                            let _ = cancel.send(true);
                            let result = retrieval.await;
                            if result.as_ref().is_err_and(|error| error.is::<crate::transfer::RetrievalCancelled>()) {
                                break None;
                            }
                            // A raced completion (or failure) is authoritative;
                            // only acknowledged cancellation authorizes retry.
                            break Some(result);
                        }
                    }
                }
            }
        };
        if let Some(result) = result {
            return result;
        }
        info!(wrapper_id = %evidence.identity.local_wrapper_id, "Retrying artifact collection after receiver reaped; command not replayed");
    }
    unreachable!("second collection attempt cannot consume another request")
}

fn consume_recovery_request(path: &Path, identity: &JobIdentity) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if serde_json::from_slice::<JobIdentity>(&bytes).ok().as_ref() != Some(identity) {
        return false;
    }
    // Retain evidence and avoid overwriting any previous acknowledgment. The
    // wrapper is the sole consumer; producers atomically write the same identity.
    let consumed = path.with_extension(format!("recover-consumed-{}", uuid::Uuid::new_v4()));
    match std::fs::rename(path, consumed) {
        Ok(()) => true,
        Err(error) => {
            warn!(%error, "Could not consume same-job recovery request");
            false
        }
    }
}

fn clean_overlay_source_policy_failure(
    root: &Path,
    worker: &str,
    detail: String,
    cargo_sources: bool,
) -> DependencyPreflightFailure {
    DependencyPreflightFailure::from_report(super::dependency_closure::DependencyPreflightReport {
        schema_version: DEPENDENCY_PREFLIGHT_SCHEMA_VERSION,
        worker: worker.to_owned(),
        verified: false,
        reason_code: Some(DEPENDENCY_PREFLIGHT_CODE_POLICY),
        remediation: Some(if cargo_sources {
            "Clean-overlay requires selected Cargo inputs. Bind each external sibling Git root with --dependency-base PATH=REV; non-sibling layouts are refused."
        } else {
            "Clean-overlay requires all source paths and symlink targets to remain inside the selected source inventory; commit the required inputs or correct the pinned links."
        }),
        evidence: vec![DependencyPreflightEvidence {
            root: root.display().to_string(),
            manifest: if cargo_sources { "Cargo.toml" } else { "" }.to_owned(),
            required_path: root.display().to_string(),
            required_kind: if cargo_sources {
                "selected_cargo_sources"
            } else {
                "selected_source_namespace"
            },
            status: super::dependency_closure::DependencyPreflightStatus::PolicyViolation,
            reason_code: DEPENDENCY_PREFLIGHT_CODE_POLICY,
            detail,
            is_primary: true,
        }],
    })
}

/// Every compiler must see a closed selected namespace. Cargo additionally
/// validates manifest/configuration references, but direct rustc, gcc and other
/// clean-overlay commands must not follow a pinned symlink into ambient worker
/// files merely because they do not use Cargo metadata.
async fn validate_clean_overlay_source_inputs(
    root: &Path,
    spec: &CleanOverlaySpec,
    command: &str,
    cargo_sources: bool,
) -> anyhow::Result<()> {
    if cargo_sources {
        return super::validate_clean_overlay_cargo_sources(root, spec, command).await;
    }
    let entries = super::selected_clean_overlay_source_tree(root, spec, false).await?;
    rch_common::cargo_path_deps::validate_selected_cargo_path(&entries, Path::new("."))
        .context("clean-overlay source namespace is not contained")?;
    spec.verify_overlay_unchanged()
}

/// Go control files must belong to the whole selected source image. A live
/// clean-overlay upload contains only its changed paths; unchanged controls
/// still arrive through the pinned Git archive. Ordinary uploads retain their
/// exact rsync/.rchignore selection, and receipt mode reuses its captured image.
async fn go_source_files_for_transfer(
    root: &Path,
    pipeline: &TransferPipeline,
    prepared: Option<&PreparedSourceContentRoot>,
    clean_overlay: Option<&CleanOverlaySpec>,
) -> anyhow::Result<Vec<PathBuf>> {
    if let Some(prepared) = prepared {
        return Ok(prepared.selected_file_paths());
    }
    if let Some(spec) = clean_overlay {
        return Ok(super::selected_clean_overlay_cargo_tree(root, spec, false)
            .await?
            .into_iter()
            .filter_map(|(path, entry)| {
                matches!(
                    entry,
                    rch_common::cargo_path_deps::SelectedCargoEntry::File(_)
                )
                .then_some(path)
            })
            .collect());
    }
    Ok(pipeline.enumerate_source_content_selection().await?.0)
}

/// Limit the upload of a dependency's workspace root to its Cargo files and the
/// other files directly in that folder, which members read from their build
/// scripts and `include_str!` (bd-rt7fw).
pub(super) fn select_workspace_root(
    pipeline: TransferPipeline,
    clean_overlay: bool,
) -> TransferPipeline {
    let patterns = workspace_metadata_sync_patterns();
    if clean_overlay {
        // The base commit already has the other files of this folder, and
        // the overlay's receipt binds its exclusions to its deletions.
        return pipeline.with_sync_include_patterns(patterns);
    }
    pipeline
        .with_workspace_metadata_selection(patterns)
        .with_workspace_root_files()
}

pub(super) fn source_sync_terminal_summary(
    attempts: &[crate::transfer::TransferAttemptDiagnostic],
    clean_overlay: bool,
) -> Option<String> {
    let last = attempts.last()?;
    let label = if clean_overlay {
        "clean-overlay source sync"
    } else {
        "source sync"
    };
    Some(format!(
        "[RCH] {label} failed before remote Cargo execution after {}/{} attempts; remote Cargo was not started: {}",
        attempts.len(),
        last.max_attempts,
        last.detail
    ))
}

/// Per-segment callback for the streaming source sync (issue #59): forwards
/// rsync output to the rich progress UI (when enabled) and marks
/// build-heartbeat forward progress so the daemon can distinguish a live
/// transfer from a stalled one while the build phase is still `sync_up`.
/// Every rsync output segment — including bare-`\r` `--info=progress2`
/// refreshes — counts as forward progress.
pub(super) fn sync_progress_line(
    progress: Option<&mut TransferProgress>,
    heartbeat_state: Option<&Arc<Mutex<BuildHeartbeatSnapshot>>>,
    line: &str,
) {
    if let Some(progress) = progress {
        progress.update_from_line(line);
    }
    if let Some(state) = heartbeat_state {
        mark_heartbeat_progress(state);
    }
}

// Leave room for the source holder, an optional source/target pair holder and
// the session that holds the worker's room (bd-xehux.3) on one owned SSH
// transport (OpenSSH's default MaxSessions is ten).
const MAX_CONCURRENT_SOURCE_UPLOADS: usize = 7;

/// Admit roots in source-plan order while independent receivers make progress
/// together. An ancestor/descendant pair never runs together, even when one
/// entry currently selects only workspace metadata. The remote upload prefix
/// independently enforces this exclusion; local ordering avoids lock waiters
/// occupying the bounded SSH channel budget.
///
/// A failure stops admission, but every admitted future is awaited before the
/// caller can cancel or release its source grant. These futures stay in this
/// task so the dispatch-owned SSH transport is available to every upload.
async fn run_bounded_source_uploads<T, F, Fut>(
    roots: &[String],
    limit: usize,
    mut upload: F,
) -> Vec<(usize, anyhow::Result<T>)>
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    use futures::StreamExt;
    use futures::stream::FuturesUnordered;

    let mut pending = FuturesUnordered::new();
    let mut active = Vec::new();
    let mut results = Vec::with_capacity(roots.len());
    let mut next = 0;
    let mut failed = false;
    loop {
        while !failed && next < roots.len() && pending.len() < limit.max(1) {
            let root = Path::new(&roots[next]);
            if active.iter().any(|&index: &usize| {
                let other = Path::new(&roots[index]);
                root.starts_with(other) || other.starts_with(root)
            }) {
                break;
            }
            let index = next;
            next += 1;
            active.push(index);
            let future = upload(index);
            pending.push(async move { (index, future.await) });
        }
        let Some((index, result)) = pending.next().await else {
            break;
        };
        active.retain(|&current| current != index);
        failed |= result.is_err();
        results.push((index, result));
    }
    // Receipt ordinals and manifest diagnostics follow the source plan, not
    // transfer completion timing.
    results.sort_by_key(|(index, _)| *index);
    results
}

/// Keep worker-fault evidence from all drained receivers. A sibling failure
/// must not hide disk exhaustion or a live-checkout refusal merely because
/// another root happened to fail first in source-plan order.
fn combine_source_upload_errors(
    errors: Vec<anyhow::Error>,
    worker_id: &str,
) -> Option<anyhow::Error> {
    let live_checkout_refused = errors
        .iter()
        .any(crate::transfer::sync_refused_by_live_checkout);
    let mut disk_roots = std::collections::BTreeSet::new();
    for error in &errors {
        if let Some(fault) = crate::transfer::find_remote_upload_disk_full(error)
            && fault.worker_id == worker_id
        {
            disk_roots.extend(fault.roots.iter().cloned());
        }
    }
    let mut errors = errors.into_iter();
    let mut first = errors.next()?;
    for error in errors {
        first = first.context(format!("another source upload failed: {error:#}"));
    }
    if live_checkout_refused && !crate::transfer::sync_refused_by_live_checkout(&first) {
        first = first.context(crate::transfer::LiveCheckoutRefused(
            "a concurrent source receiver refused a live checkout".to_owned(),
        ));
    }
    if !disk_roots.is_empty() {
        first = first.context(crate::transfer::RemoteUploadDiskFull {
            worker_id: worker_id.to_owned(),
            roots: disk_roots.into_iter().collect(),
        });
    }
    Some(first)
}

/// Every source upload into a worker mirror compares bytes, so it also lets
/// the worker stamp each file whose bytes it rewrites (bd-4ct7g). Rsync's
/// default size-and-mtime quick check can keep stale inputs whose metadata
/// matches, and its `-t` gave a rewritten file the dispatcher's mtime: an edit
/// saved after one upload, while the build of that upload was starting,
/// arrived older than that build's output, and the next build reused it.
///
/// This holds for every command family, not only those whose own tool judges
/// freshness by mtime (Cargo, Make, Ninja, and the jobs, `nix develop -c` and
/// package scripts that run them), because families share one mirror per
/// source root. A Rustc or Tsc upload that kept the dispatcher's mtime would
/// leave the edit older than a Cargo or Make artifact in the same mirror, and
/// that build's own checksum upload finds equal bytes and leaves the mtime
/// alone (bd-x6v60). The cost is a checksum read of the selected tree on both
/// ends of each upload, which Cargo uploads of the same trees already paid.
pub(super) fn apply_source_sync_integrity_policy(pipeline: TransferPipeline) -> TransferPipeline {
    pipeline.with_sync_checksum(true)
}

/// Select the Cargo families whose build and target directories can be bound
/// by the owned source route. External drivers keep their existing receipt
/// path; malformed commands within a supported family still fail admission.
fn supports_owned_source_content_cargo(kind: Option<CompilationKind>, command: &str) -> bool {
    matches!(
        kind,
        Some(
            CompilationKind::CargoBuild
                | CompilationKind::CargoTest
                | CompilationKind::CargoCheck
                | CompilationKind::CargoClippy
                | CompilationKind::CargoDoc
                | CompilationKind::CargoBench
        )
    ) && rch_common::patterns::cargo_xwin_compilation_kind(command).is_none()
}

fn planned_source_pair(
    container: Option<&str>,
    has_target_pool: bool,
    retained_root: Option<&str>,
    identity: &str,
) -> Option<(String, String)> {
    (has_target_pool || retained_root.is_some()).then(|| {
        (
            container.expect("paired source container").to_owned(),
            identity.to_owned(),
        )
    })
}

pub(super) fn wrap_command_with_telemetry(command: &str, worker_id: &WorkerId) -> String {
    let escaped_worker = shell_escape::escape(worker_id.as_str().into());
    // Use newline instead of semicolon to ensure trailing comments in command
    // don't comment out the status capture logic.
    format!(
        "{cmd}\nstatus=$?; if command -v rch-telemetry >/dev/null 2>&1; then \
         telemetry=$(rch-telemetry collect --format json --worker-id {worker} 2>/dev/null || true); \
         if [ -n \"$telemetry\" ]; then echo '{marker}'; echo \"$telemetry\"; fi; \
         fi; exit $status",
        cmd = command,
        worker = escaped_worker,
        marker = PIGGYBACK_MARKER
    )
}

/// Derive the remote-root component for one clean-overlay execution.
///
/// Unpooled jobs use a nonce to keep even identical source snapshots in
/// separate directories. Pooled jobs instead hold an exclusive source-pair
/// lease throughout materialization, execution, retrieval, and retirement.
fn clean_overlay_remote_project_hash(
    base_commit: &str,
    overlay_fingerprint: &str,
    job_nonce: uuid::Uuid,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rch-clean-overlay-remote-root-v1\0");
    hasher.update(base_commit.as_bytes());
    hasher.update(b"\0");
    hasher.update(overlay_fingerprint.as_bytes());
    hasher.update(b"\0");
    hasher.update(job_nonce.as_bytes());
    hasher.finalize().to_hex()[..16].to_string()
}

/// Migrate away from artifacts that embed disposable source paths. Preserve
/// the pooled basename grammar used by the cache reaper.
fn clean_overlay_source_pair_pool_name(legacy_name: &str, source_base: &str) -> String {
    let prefix = legacy_name
        .rsplit_once('-')
        .map_or(legacy_name, |(prefix, _)| prefix);
    let hash = blake3::hash(
        format!(
            "rch-clean-overlay-source-pair-v1\0{legacy_name}\0{}",
            source_base.trim_end_matches('/')
        )
        .as_bytes(),
    );
    format!("{prefix}-{}", &hash.to_hex()[..32])
}

/// Bind freshness to the entire selected closure, including explicit overlays.
/// The source-pair lease and fresh-root materialization remain prerequisites;
/// this identity only permits reusing the prior source timestamp, not bytes.
pub(super) fn clean_overlay_freshness_identity(spec: &CleanOverlaySpec) -> String {
    fn field(hash: &mut blake3::Hasher, bytes: &[u8]) {
        hash.update(&(bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
    fn selected(hash: &mut blake3::Hasher, spec: &CleanOverlaySpec) {
        field(hash, spec.base_commit().as_bytes());
        field(hash, spec.tree_object.as_bytes());
        field(hash, spec.overlay_fingerprint().as_bytes());
        hash.update(&(spec.dependencies.len() as u64).to_le_bytes());
        let mut dependencies = spec.dependencies.iter().collect::<Vec<_>>();
        dependencies.sort_by(|(left, _), (right, _)| left.cmp(right));
        for (root, dependency) in dependencies {
            field(hash, root.as_os_str().as_encoded_bytes());
            selected(hash, dependency);
        }
    }
    let mut hash = blake3::Hasher::new();
    hash.update(b"rch-clean-overlay-freshness-v1\0");
    selected(&mut hash, spec);
    hash.finalize().to_hex().to_string()
}

/// An explicit Unix store moves all pools off the mirror (#64). Otherwise
/// ordinary Cargo pools stay in the mirror. Disposable sources need a pool
/// that survives teardown (#60), and Go needs caches outside the source tree
/// even for in-place builds. Both use the selected worker's staging volume.
fn pooled_store_base_for<'a>(
    worker: &'a WorkerConfig,
    store_base: Option<&'a str>,
    external_required: bool,
    transfer_remote_base: &'a str,
) -> Option<&'a str> {
    if WorkerPlatform::from_worker(worker).is_windows() {
        return external_required.then_some(crate::transfer::WINDOWS_DEFAULT_REMOTE_BASE);
    }
    let staging = worker
        .remote_base
        .as_deref()
        .unwrap_or(transfer_remote_base);
    store_base
        .map(|base| base.trim_end_matches('/'))
        .filter(|base| !base.is_empty())
        .or_else(|| external_required.then(|| staging.trim_end_matches('/')))
}

/// The worker mirror of `root` for project lane `lane` (bd-sgvod): a sibling
/// directory, so lane 0's canonical mirror is never touched.
fn project_lane_remote_root(root: &str, lane: u32) -> String {
    format!("{}.rch-lane-{lane}", root.trim_end_matches('/'))
}

fn stable_pooled_target_dir(remote_base: &str, project_id: &str, pooled_dir_name: &str) -> String {
    format!(
        "{}/{}/{}",
        remote_base.trim_end_matches('/'),
        project_id,
        pooled_dir_name
    )
}

/// Go's caches and private compilation output must live outside every source
/// root. The existing target authority owns this runtime directory through
/// execution and recovery; lane and worker identity keep concurrent mirrors
/// separate, while ordinary repeated builds can reuse Go's content-keyed cache.
fn go_runtime_target_dir(
    remote_base: &str,
    project_id: &str,
    source: &Path,
    worker: &str,
    lane: u32,
    isolated_invocation: Option<&str>,
) -> String {
    let mut identity = blake3::Hasher::new();
    identity.update(b"rch.go.runtime.v1\0");
    identity.update(source.as_os_str().as_encoded_bytes());
    identity.update(b"\0");
    identity.update(worker.as_bytes());
    identity.update(b"\0");
    identity.update(&lane.to_le_bytes());
    if let Some(invocation) = isolated_invocation {
        identity.update(b"\0isolated\0");
        identity.update(invocation.as_bytes());
    }
    stable_pooled_target_dir(
        remote_base,
        project_id,
        &format!(
            ".rch-target-go-pool-{}",
            &identity.finalize().to_hex()[..32]
        ),
    )
}

async fn send_telemetry(
    socket_path: &str,
    source: TelemetrySource,
    telemetry: &WorkerTelemetry,
) -> anyhow::Result<()> {
    let body = telemetry.to_json()?;
    let request = format!(
        "POST /telemetry/ingest?source={}\n{}\n",
        urlencoding_encode(&source.to_string()),
        body
    );

    super::daemon_ipc::post_telemetry(socket_path, &request).await
}

/// Observe both streams before the bounded UI and SSH previews can discard
/// the final harness summary. No command output is retained in telemetry.
#[derive(Default)]
struct TestRunEvidence {
    tests_failed: bool,
    build_failed: bool,
    refusal: Option<String>,
    bun_summary: bool,
}

impl TestRunEvidence {
    fn observe(&mut self, kind: Option<CompilationKind>, line: &str) {
        let plain = ::console::strip_ansi_codes(line);
        let line = plain.trim();
        match kind {
            Some(CompilationKind::CargoTest | CompilationKind::CargoNextest) => {
                self.observe_cargo(line);
            }
            Some(CompilationKind::GoTest) => self.observe_go(line),
            Some(CompilationKind::BunTest) => self.observe_bun(line),
            _ => {}
        }
        self.observe_refusal(line);
    }

    fn observe_cargo(&mut self, line: &str) {
        // Cargo's build events and libtest's harness events share stdout.
        // Ignore rendered diagnostics and captured test output inside them.
        if line.starts_with('{') {
            if (line.contains("\"build-finished\"")
                || line.contains("\"failed\"")
                || line.contains("\"error\""))
                && let Ok(event) = serde_json::from_str::<serde_json::Value>(line)
            {
                self.build_failed |= (event["reason"] == "build-finished"
                    && event["success"] == false)
                    || (event["reason"] == "compiler-message"
                        && event["message"]["level"] == "error");
                self.tests_failed |= event["event"] == "failed"
                    && ((event["type"] == "test"
                        && event["name"].as_str().is_some_and(|s| !s.is_empty()))
                        || (event["type"] == "suite"
                            && event["failed"].as_u64().is_some_and(|n| n > 0)));
            }
            return;
        }
        if line == "test result: FAILED"
            || line.starts_with("test result: FAILED.")
            || (line.starts_with("Summary [")
                && line.split_once(" run:").is_some_and(|(_, counts)| {
                    counts.split(',').any(|entry| {
                        let mut words = entry.split_whitespace();
                        words
                            .next()
                            .and_then(|n| n.parse::<u64>().ok())
                            .is_some_and(|n| n > 0)
                            && words.next() == Some("failed")
                    })
                }))
        {
            self.tests_failed = true;
        } else if line.starts_with("error: could not compile ")
            || line.strip_prefix("error[E").is_some_and(|text| {
                text.as_bytes()
                    .get(..4)
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
                    && text.as_bytes().get(4..6) == Some(b"]:")
            })
        {
            self.build_failed = true;
        }
    }

    fn observe_go(&mut self, line: &str) {
        // A package-level fail can also mean a setup error or a crashed
        // binary. Require a named test or explicit build evidence.
        if line.starts_with('{') {
            if (line.contains("\"fail\"") || line.contains("\"build-fail\""))
                && let Ok(event) = serde_json::from_str::<serde_json::Value>(line)
            {
                let named = |key: &str| event[key].as_str().is_some_and(|s| !s.is_empty());
                if event["Action"] == "build-fail" {
                    self.build_failed |= named("ImportPath");
                } else if event["Action"] == "fail" && named("Package") {
                    if named("FailedBuild") {
                        self.build_failed = true;
                    } else if named("Test") {
                        self.tests_failed = true;
                    }
                }
            }
        } else if let Some(package) = line
            .strip_prefix("FAIL\t")
            .and_then(|s| s.strip_suffix(" [build failed]"))
        {
            self.build_failed |= !package.is_empty() && !package.contains(char::is_whitespace);
        } else if let Some((name, seconds)) = line
            .strip_prefix("--- FAIL: ")
            .and_then(|s| s.strip_suffix("s)"))
            .and_then(|s| s.rsplit_once(" ("))
        {
            self.tests_failed |= !name.is_empty()
                && seconds
                    .parse::<f64>()
                    .is_ok_and(|s| s.is_finite() && s >= 0.0);
        }
    }

    fn observe_bun(&mut self, line: &str) {
        // Bun prints pass, optional skip/todo counts, then fail. A standalone
        // "1 fail" in test output is insufficient evidence.
        let mut words = line.split_whitespace();
        let count = words.next().and_then(|n| n.parse::<u64>().ok());
        match (count, words.next(), words.next()) {
            (Some(_), Some("pass"), None) => self.bun_summary = true,
            (Some(_), Some("skip" | "todo"), None) => {}
            (Some(n), Some("fail"), None) => {
                self.tests_failed |= self.bun_summary && n > 0;
                self.bun_summary = false;
            }
            _ => self.bun_summary = false,
        }
    }

    fn observe_refusal(&mut self, line: &str) {
        if self.refusal.is_none() {
            let diagnostic = line.strip_prefix("[RCH] ").unwrap_or(line);
            let token = diagnostic
                .split([':', ' ', '\t'])
                .next()
                .unwrap_or_default();
            if (token.starts_with("RCH-E3")
                && token.len() == 8
                && token.as_bytes()[6..].iter().all(u8::is_ascii_digit))
                || (token.starts_with("RCH_SOURCE_")
                    && token.len() <= 96
                    && token.bytes().all(|c| c.is_ascii_uppercase() || c == b'_')
                    && [
                        "_REFUSED",
                        "_PRESSURE",
                        "_BUSY",
                        "_UNAVAILABLE",
                        "_FAILED",
                        "_ERROR",
                        "_INVALID",
                        "_MISMATCH",
                    ]
                    .iter()
                    .any(|suffix| token.ends_with(suffix)))
            {
                self.refusal = Some(token.to_owned());
            }
        }
    }

    fn apply(&self, record: &mut TestRunRecord, deadline: bool) {
        use rch_telemetry::protocol::TestRunReason;
        if record.exit_code == 0 {
            return;
        }
        if deadline {
            record.reason = Some(TestRunReason::TimedOut);
        } else if record.reason == Some(TestRunReason::Failed) {
            if self.tests_failed {
                record.reason = Some(TestRunReason::TestsFailed);
            } else if self.build_failed {
                record.reason = Some(TestRunReason::BuildFailed);
            } else if let Some(code) = &self.refusal {
                record.reason = Some(TestRunReason::WorkerRefused);
                record.rch_code = Some(code.clone());
            }
        }
    }
}

async fn send_test_run(socket_path: &str, record: &TestRunRecord) -> anyhow::Result<()> {
    let body = record.to_json()?;
    let request = format!("POST /test-run\n{}\n", body);
    super::daemon_ipc::post_telemetry(socket_path, &request).await
}

/// Environment opt-out for the retrieved-artifact typing gate (GitHub #65).
///
/// An operator who deliberately wants a foreign-platform artifact in the local
/// target tree — cross-build staging, a container image assembled from a Linux
/// worker's output on a macOS controller — sets `RCH_ALLOW_FOREIGN_ARTIFACTS=1`
/// and gets the pre-#65 behaviour back for that invocation. Any value other
/// than empty / `0` / `false` / `no` / `off` (case-insensitive) opts out.
fn foreign_artifact_gate_disabled() -> bool {
    foreign_artifact_gate_disabled_from_value(std::env::var(RCH_ALLOW_FOREIGN_ARTIFACTS_ENV).ok())
}

/// Pure predicate behind [`foreign_artifact_gate_disabled`], with the env value
/// injected so it is unit-testable under `#![forbid(unsafe_code)]`.
pub(super) fn foreign_artifact_gate_disabled_from_value(value: Option<String>) -> bool {
    value.is_some_and(|value| {
        let value = value.trim().to_ascii_lowercase();
        !value.is_empty() && value != "0" && value != "false" && value != "no" && value != "off"
    })
}

/// Environment variable name for [`foreign_artifact_gate_disabled`].
pub(super) const RCH_ALLOW_FOREIGN_ARTIFACTS_ENV: &str = "RCH_ALLOW_FOREIGN_ARTIFACTS";

/// Prove a mismatch before any artifact payload is downloaded. This is also
/// used by detached recovery with the original, persisted delivery policy.
async fn preflight_artifact_platform(
    pipeline: &TransferPipeline,
    worker: &WorkerConfig,
    patterns: &[String],
    custom_target: bool,
    expected: &str,
    pinned: Option<&str>,
) -> anyhow::Result<Option<String>> {
    if super::artifact_triple::expected_binary_format(expected).is_none() {
        return Ok(None);
    }
    let headers = pipeline
        .artifact_header_probe(worker, patterns, |path| {
            super::artifact_triple::in_scope_output_path(path, custom_target, pinned).is_some()
        })
        .await?;
    Ok(headers.into_iter().find_map(|(path, header)| {
        super::artifact_triple::foreign_artifact_header(&header, expected).then(|| {
            format!(
                "{}: artifact {path} is incompatible with {expected}; rejected before \
                 downloading build artifacts; local outputs were not replaced. Pin --target \
                 or set {RCH_ALLOW_FOREIGN_ARTIFACTS_ENV}=1 for intentional foreign artifacts",
                ErrorCode::BuildArtifactForeignTarget.code_string(),
            )
        })
    }))
}

/// Freeze the selected worker's staging base for the whole attempt before any
/// SSH connection or ownership acquisition. Shared mirrors keep the configured
/// canonical topology; only existing isolated and off-root modes may relocate.
fn selected_transfer_config(
    worker: &SelectedWorker,
    mut transfer_config: TransferConfig,
    topology_policy: &PathTopologyPolicy,
    isolated_source: bool,
) -> anyhow::Result<TransferConfig> {
    let isolated_source = isolated_source || topology_policy.is_off_root();
    if let Some(remote_base) = worker.remote_base.as_deref() {
        rch_common::types::validate_worker_remote_base(remote_base, worker.declared_os.as_deref())
            .map_err(anyhow::Error::msg)?;
    }
    let topology = rch_common::SourceTopology::for_worker_namespace(
        topology_policy,
        isolated_source,
        &transfer_config.remote_base,
    )
    .and_then(|topology| {
        topology.for_worker_remote_base(isolated_source, worker.remote_base.as_deref())
    })
    .map_err(anyhow::Error::msg)?;
    if isolated_source {
        transfer_config.remote_base = topology.canonical_root;
    }
    Ok(transfer_config)
}

/// Place managed Cargo caches beside the selected isolated worker's sources
/// and default target pools. The attempt config already freezes and normalizes
/// this worker's root, including when a retry selects a different worker.
fn selected_managed_cargo_cache_base<'a>(
    worker: &SelectedWorker,
    transfer_config: &'a TransferConfig,
    topology_policy: &PathTopologyPolicy,
    isolated_source: bool,
) -> Option<&'a str> {
    (worker.remote_base.is_some() && (isolated_source || topology_policy.is_off_root()))
        .then_some(transfer_config.remote_base.as_str())
}

/// Put `command`, or its guarded form, into the shells that bind the caller's
/// source aliases and the managed Cargo cache.
///
/// Those shells hide Cargo from the transfer layer, which otherwise hands the
/// selected toolchain over, so that happens here as well (bd-wr7tc).
fn launch_command(
    pipeline: &TransferPipeline,
    command: &str,
    guarded_command: Option<&str>,
    build_source_aliases: Option<&std::collections::HashMap<String, String>>,
    worker_id: &WorkerId,
    toolchain: Option<&ToolchainInfo>,
    declared_targets: &[String],
) -> String {
    let guarded_command = guarded_command.unwrap_or(command);
    let alias_bound_command =
        build_source_aliases.map(|aliases| bind_build_source_aliases(guarded_command, aliases));
    let isolated_command = add_cargo_isolation(
        alias_bound_command.as_deref().unwrap_or(guarded_command),
        worker_id,
        pipeline.uses_managed_cargo_cache(),
    );
    pipeline.launch_with_toolchain(command, isolated_command, toolchain, declared_targets)
}

/// Execute a compilation command on a remote worker.
///
/// This function:
/// 1. Syncs the project to the remote worker
/// 2. Executes the command remotely with streaming output
/// 3. Retrieves build artifacts back to local
///
/// Returns the execution result including exit code and stderr.
#[allow(clippy::too_many_arguments)] // Pipeline wiring favors explicit params
pub(super) async fn execute_remote_compilation(
    worker: &SelectedWorker,
    command: &str,
    transfer_config: TransferConfig,
    env_allowlist: Vec<String>,
    forward_cargo_profile_settings: bool,
    forwarded_cargo_target_dir: Option<PathBuf>,
    compilation_config: &rch_common::CompilationConfig,
    toolchain: Option<&ToolchainInfo>,
    kind: Option<CompilationKind>,
    reporter: &HookReporter,
    socket_path: &str,
    color_mode: ColorMode,
    build_id: Option<u64>,
    local_wrapper_id: Option<&str>,
    durable_lease: Option<&DurableLeaseWriter>,
    topology_policy: &PathTopologyPolicy,
    clean_overlay: Option<&CleanOverlaySpec>,
    source_content_receipt: bool,
    sync_only: bool,
    // Declared job result directories (bd-p0yoo), repository-relative.
    // Retrieved after the command completes on ANY exit code; a directory
    // that is missing or only partially transferable fails the invocation
    // loudly instead of surfacing the job's bare exit status.
    result_dirs: &[PathBuf],
    result_destination: Option<&recovery::JobResultDestination>,
    fresh_result_dirs: bool,
    // Resolved Layer 0 pack env pairs (bd-bqu38), forced onto the remote
    // build regardless of the ambient environment.
    layer0_env: &[(String, String)],
    // Configured `[remediation.pooled_target] reaper_pooled_idle_hours`
    // (issue #53): the transfer-start janitor prunes idle pooled target
    // stores on exactly this window so it never undercuts the reaper.
    pooled_target_prune_idle_hours: u32,
    // Configured `[remediation.pooled_target] store_base` (issue #64):
    // `None` keeps pooled stores inside the project mirror.
    pooled_target_store_base: Option<&str>,
    // Configured `[remediation.pooled_target] pooling_enabled` (bd-88zks):
    // `false` uses unique-per-job target dirs, like `RCH_DISABLE_TARGET_REUSE=1`.
    pooling_enabled: bool,
) -> anyhow::Result<RemoteExecutionResult> {
    // Include transport acquisition, which happens before the inner future
    // starts polling and can require a fresh connection on distant workers.
    let pipeline_start = Instant::now();
    let transfer_config = selected_transfer_config(
        worker,
        transfer_config,
        topology_policy,
        clean_overlay.is_some() || source_content_receipt,
    )?;
    let connection_config = transfer_config.clone();
    let operation = async {
        // The pipeline's state machine is large; held inline, debug builds moved
        // it across a 2 MiB thread stack and overflowed (bd-uz82c). Keep it on
        // the heap so every caller's future stays small.
        let mut outcome =
            super::ssh::guard_offload_ssh_operation(Box::pin(execute_remote_compilation_inner(
                pipeline_start,
                worker,
                command,
                transfer_config,
                env_allowlist,
                forward_cargo_profile_settings,
                forwarded_cargo_target_dir,
                compilation_config,
                toolchain,
                kind,
                reporter,
                socket_path,
                color_mode,
                build_id,
                local_wrapper_id,
                durable_lease,
                topology_policy,
                clean_overlay,
                source_content_receipt,
                sync_only,
                result_dirs,
                result_destination,
                fresh_result_dirs,
                layer0_env,
                pooled_target_prune_idle_hours,
                pooled_target_store_base,
                pooling_enabled,
            )))
            .await;
        if let Err(error) = &mut outcome
            && let Some(failure) =
                error.downcast_mut::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
        {
            failure.worker_id = worker.id.as_str().to_string();
        }
        // The inner future has dropped every local holder before cleanup tries to
        // reattach it. Cancellation drains remote mutation descriptors first; once
        // execution may have started, its exact completion must resolve ownership.
        // A post-command receipt failure has a persisted exit. It cannot
        // cancel preparation or be reclassified as a lost completion.
        let failed = outcome
            .as_ref()
            .err()
            .filter(|error| !error.is::<SourceReceiptFailure>())
            .map(super::remote_failure_exit_code);
        if let Some(exit) = failed
            && let Some(writer) =
                durable_lease.filter(|writer| writer.snapshot().recovery.is_some())
        {
            match recovery::withdraw_failed_attempt(writer, exit, reporter).await {
                Ok(true) => {}
                Ok(false) => {
                    return outcome.map_err(|error| {
                        error.context(crate::transfer::RemoteExecutionUnconfirmed)
                    });
                }
                Err(cleanup) => {
                    let detail = format!(
                        "source ownership remains recoverable with rch jobs recover {}: {cleanup:#}",
                        writer.snapshot().identity.local_wrapper_id
                    );
                    return outcome.map_err(|error| {
                        error
                            .context(detail)
                            .context(crate::transfer::RemoteExecutionUnconfirmed)
                    });
                }
            }
        }
        outcome
    };
    super::ssh::with_owned_offload_ssh(
        selected_worker_to_config(worker),
        &connection_config,
        socket_path,
        build_id,
        local_wrapper_id,
        operation,
    )
    .await
}

/// Source upload and ownership retain the whole selected source root. Only after
/// upload may execution and artifact retrieval adopt the caller's directory.
/// Preserve the already granted target path and full-root disk supervision.
fn invocation_execution_pipeline(
    pipeline: TransferPipeline,
    invocation_root: &Path,
    remote_invocation_root: &str,
) -> TransferPipeline {
    let source_root = pipeline.remote_path();
    let target_root = pipeline.remote_cargo_target_dir();
    pipeline
        .with_local_root(invocation_root.to_owned())
        .with_retrieval_reference_root(invocation_root.to_owned())
        .with_retrieval_filter_root(invocation_root.to_owned())
        .with_remote_path_override(remote_invocation_root)
        .with_remote_cargo_target_dir_override(target_root)
        .with_disk_source_root(source_root)
}

fn admitted_execution_disk_budget(
    returned: Option<rch_common::BuildDiskBudget>,
    command: &str,
    admitted_headroom_gib: u32,
    min_free_gib: Option<f64>,
) -> anyhow::Result<Option<rch_common::BuildDiskBudget>> {
    use rch_common::BuildDiskBudget;
    let floor = min_free_gib.unwrap_or(10.0);
    anyhow::ensure!(
        floor.is_finite() && floor >= 0.0,
        "invalid execution disk floor"
    );
    // Older daemons admit the explicit disk-budget route but omit the budget
    // from SelectedWorker. Enforce that admitted reservation, not the smaller
    // cold estimate. Never enlarge a budget actually returned by the daemon.
    let mut budget = returned.or_else(|| {
        if admitted_headroom_gib > 0 {
            Some(BuildDiskBudget {
                max_growth_bytes: u64::from(admitted_headroom_gib) * BuildDiskBudget::GIB,
                uncapped_growth_bytes: None,
                growth_limit_bytes: None,
                min_free_bytes: 0,
                warm_policy: None,
            })
        } else {
            BuildDiskBudget::cold_for_command(command)
        }
    });
    if let Some(budget) = budget.as_mut() {
        anyhow::ensure!(
            budget
                .warm_policy
                .is_none_or(|policy| policy.valid_for_budget(budget.max_growth_bytes)),
            "invalid conditional execution disk budget"
        );
        budget.min_free_bytes = budget
            .min_free_bytes
            .max((floor * BuildDiskBudget::GIB as f64).ceil() as u64);
    }
    Ok(budget)
}

fn require_guarded_warm_source_mode(
    worker_id: &WorkerId,
    budget: Option<rch_common::BuildDiskBudget>,
    guarded: bool,
) -> anyhow::Result<()> {
    if guarded {
        return Ok(());
    }
    let Some(budget) = budget.filter(|budget| budget.warm_policy.is_some()) else {
        return Ok(());
    };
    let policy = budget
        .warm_policy
        .expect("conditional budget checked above");
    Err(
        anyhow::Error::new(crate::transfer::RemoteBuildDiskBudgetExceeded {
            worker_id: worker_id.to_string(),
            roots: Vec::new(),
            reason: "cold_required".to_owned(),
            free_bytes: 0,
            growth_bytes: 0,
            max_growth_bytes: budget.max_growth_bytes,
            min_free_bytes: budget.min_free_bytes,
            started: false,
            peak_output_bytes: None,
            required_growth_bytes: Some(policy.cold_growth_bytes),
            detail: "this source preparation mode requires a cold reservation before uploading"
                .to_owned(),
            exit_code: None,
        })
        .context("source preparation requires a cold disk reservation"),
    )
}

#[allow(clippy::too_many_arguments)]
async fn execute_remote_compilation_inner(
    pipeline_start: Instant,
    worker: &SelectedWorker,
    command: &str,
    transfer_config: TransferConfig,
    env_allowlist: Vec<String>,
    forward_cargo_profile_settings: bool,
    forwarded_cargo_target_dir: Option<PathBuf>,
    compilation_config: &rch_common::CompilationConfig,
    toolchain: Option<&ToolchainInfo>,
    kind: Option<CompilationKind>,
    reporter: &HookReporter,
    socket_path: &str,
    color_mode: ColorMode,
    build_id: Option<u64>,
    local_wrapper_id: Option<&str>,
    durable_lease: Option<&DurableLeaseWriter>,
    topology_policy: &PathTopologyPolicy,
    clean_overlay: Option<&CleanOverlaySpec>,
    source_content_receipt: bool,
    sync_only: bool,
    result_dirs: &[PathBuf],
    result_destination: Option<&recovery::JobResultDestination>,
    fresh_result_dirs: bool,
    layer0_env: &[(String, String)],
    pooled_target_prune_idle_hours: u32,
    pooled_target_store_base: Option<&str>,
    pooling_enabled: bool,
) -> anyhow::Result<RemoteExecutionResult> {
    let worker_config = selected_worker_to_config(worker);
    if sync_only {
        anyhow::ensure!(
            durable_lease.is_some()
                && !WorkerPlatform::from_worker(&worker_config).is_windows()
                && !super::ssh::should_skip_remote_preflight(&worker_config)
                && clean_overlay.is_none()
                && !source_content_receipt
                && kind.is_some_and(|kind| kind != CompilationKind::Job)
                && result_dirs.is_empty()
                && result_destination.is_none()
                && !fresh_result_dirs,
            "--sync-only requires an admitted Unix build closure without jobs, output collection, or owned source retirement"
        );
    }
    if fresh_result_dirs {
        anyhow::ensure!(
            kind == Some(CompilationKind::Job)
                && durable_lease.is_some()
                && clean_overlay.is_none()
                && !source_content_receipt
                && !super::ssh::should_skip_remote_preflight(&worker_config),
            "fresh result preparation requires a durable working-tree job with source ownership"
        );
        anyhow::ensure!(
            rch_common::declared_os(&worker_config.tags).is_none_or(|os| os == "linux"),
            "--fresh-result-dirs requires a Linux worker with native no-replace retention"
        );
        super::fresh_job_results::validate_directories(result_dirs)?;
    }
    if !sync_only
        && !transfer_config.cargo_retrieval_exclude_dirs.is_empty()
        && super::artifact_patterns::cargo_retrieval_exclusions_apply(artifact_delivery_kind(
            kind,
            Some(command),
        ))
    {
        anyhow::ensure!(
            forwarded_cargo_target_dir.is_some(),
            "Cargo retrieval exclusions require a resolved target directory"
        );
        let baseline = get_custom_target_artifact_patterns(kind, Some(command));
        anyhow::ensure!(
            durable_lease.is_some()
                && !WorkerPlatform::from_worker(&worker_config).is_windows()
                && !super::ssh::should_skip_remote_preflight(&worker_config),
            "Cargo retrieval exclusions require durable Unix execution and complete output evidence"
        );
        super::artifact_patterns::cargo_retrieval_patterns(&baseline, &transfer_config, None)?;
        let capture = CargoOutputCapture::for_retrieval_policy(
            kind,
            command,
            &baseline,
            &transfer_config.cargo_retrieval_exclude_dirs,
        )?
        .context("Cargo retrieval exclusions require complete output capture")?;
        anyhow::ensure!(
            capture.supports_retrieval_exclusions(),
            "Cargo retrieval exclusions require a supported complete Cargo output capture"
        );
    }
    if let Some(destination) = result_destination {
        anyhow::ensure!(
            kind == Some(CompilationKind::Job)
                && !result_dirs.is_empty()
                && durable_lease.is_some(),
            "--result-dest requires a durable job with declared result directories"
        );
        destination.verify()?;
    }
    // Validate before source transfer. Native schedulers otherwise default to
    // all worker CPUs (or accept unlimited -j), independently of admission.
    // Keep the original command for output discovery and durable recovery;
    // only the execution command below consumes this bounded form.
    let bounded_native_command =
        super::command_parsing::bounded_native_build_command(kind, command, worker.reserved_slots)
            .map_err(|error| TransferError::TransferSkipped {
                // This is a caller/daemon admission limitation. Trying another worker
                // cannot resolve opaque argv or a missing reservation in the reply.
                reason: format!("native build job budget: {error}"),
            })?;
    let execution_disk_budget = admitted_execution_disk_budget(
        worker.disk_budget,
        command,
        compilation_config.disk_headroom_gib,
        crate::config::load_config()?.selection.min_free_gb,
    )?;
    let execution_cpu_slots = execution_disk_budget
        .map(|_| {
            worker
                .reserved_slots
                .filter(|slots| *slots > 0)
                .ok_or_else(|| TransferError::TransferSkipped {
                    reason: "worker CPU admission requires an exact positive daemon slot grant"
                        .to_owned(),
                })
        })
        .transpose()?;
    let caller_command = command;
    // The build is already registered. Source validation and fingerprinting can
    // outlast the stuck detector's deadline before any remote transfer begins.
    // Keep this RAII guard alive across preflight, including every early error;
    // the remote process-group path is attached only once planning establishes it.
    let mut heartbeat_loop = build_id.map(|id| {
        BuildHeartbeatLoop::start(
            socket_path,
            id,
            &worker_config.id,
            local_wrapper_id,
            durable_lease,
        )
    });
    if let Some(loop_ref) = heartbeat_loop.as_ref() {
        loop_ref.update_phase(
            BuildHeartbeatPhase::SyncUp,
            Some("source_validation".to_string()),
        );
        loop_ref.flush().await;
    }
    if source_content_receipt && WorkerPlatform::from_worker(&worker_config).is_windows() {
        anyhow::bail!("source-content receipts require the Unix rsync transport");
    }
    if !result_dirs.is_empty() && WorkerPlatform::from_worker(&worker_config).is_windows() {
        anyhow::bail!("--result-dir requires the Unix rsync transport; worker is Windows");
    }
    let source_content_build_id = if source_content_receipt {
        Some(build_id.ok_or_else(|| {
            anyhow::anyhow!("source-content receipt requires a durable remote build id")
        })?)
    } else {
        None
    };

    // Source authority covers the selected repository or declared workspace.
    // The invocation cwd remains the command/artifact basis.
    let project_root =
        std::env::current_dir().map_err(|e| TransferError::NoProjectRoot { source: e })?;
    let normalized_project = normalize_project_path_with_policy(&project_root, topology_policy)
        .map_err(|e| {
            anyhow::anyhow!(
                "Project path normalization failed for {}: {}",
                project_root.display(),
                e
            )
        })?;
    for decision in normalized_project.decision_trace() {
        reporter.verbose(&format!("[RCH] project path normalized: {}", decision));
    }
    let normalized_invocation_root = normalized_project.canonical_path().to_path_buf();
    let go_source_plan = if matches!(
        kind,
        Some(CompilationKind::GoBuild | CompilationKind::GoTest | CompilationKind::GoVet)
    ) {
        super::artifact_patterns::direct_compiler::discover_go_source(
            command,
            &normalized_invocation_root,
            topology_policy,
        )
        .await?
    } else {
        None
    };
    let native_source_root = if clean_overlay.is_none() {
        native_repository_source_root(&normalized_invocation_root, kind, topology_policy)?
    } else {
        None
    };
    let normalized_project_root = if let Some(spec) = clean_overlay {
        anyhow::ensure!(
            normalized_invocation_root == spec.invocation_root(),
            "clean-overlay invocation directory changed after admission"
        );
        let root = normalize_project_path_with_policy(&spec.repository_root, topology_policy)
            .context("selected Git root is outside the configured source topology")?;
        anyhow::ensure!(
            root.canonical_path() == spec.repository_root,
            "clean-overlay Git root changed after admission"
        );
        if let Some(plan) = &go_source_plan {
            anyhow::ensure!(
                plan.source_root.starts_with(&spec.repository_root),
                "Go source closure escapes its selected clean-overlay repository"
            );
        }
        spec.repository_root.clone()
    } else if let Some(plan) = &go_source_plan {
        plan.source_root.clone()
    } else if let Some(root) = &native_source_root {
        root.clone()
    } else {
        super::node_workspace::source_root(&normalized_invocation_root, kind, topology_policy)?
    };

    // Windows workers have no Unix canonical/alias projects topology and cargo
    // needs drive-letter paths, so their whole remote layout lives under the
    // Windows build base and syncs via tar-over-ssh (no rsync/streaming).
    let worker_is_windows = WorkerPlatform::from_worker(&worker_config).is_windows();
    if go_source_plan.is_some() {
        anyhow::ensure!(
            !worker_is_windows
                && durable_lease.is_some()
                && !super::ssh::should_skip_remote_preflight(&worker_config),
            "Go module/workspace source closure requires the durable Unix worker path"
        );
    }
    anyhow::ensure!(
        !worker_is_windows
            || clean_overlay.is_none_or(|spec| spec.invocation_directory.as_os_str().is_empty()),
        "clean-overlay invocation from a Git subdirectory requires a Unix worker"
    );
    if reporter.cargo_json_stdout {
        anyhow::ensure!(
            !worker_is_windows
                && durable_lease.is_some()
                && !super::ssh::should_skip_remote_preflight(&worker_config),
            "caller Cargo JSON requires the admitted durable POSIX worker route"
        );
    }

    let go_test_output = kind == Some(CompilationKind::GoTest)
        && (rch_common::patterns::go_test_invocation(command).is_some()
            || rch_common::patterns::go_coverage_invocation(command).is_some());
    let go_compilation_only = go_source_plan
        .as_ref()
        .and_then(|plan| plan.compilation_only());
    let go_build_environment = if (kind == Some(CompilationKind::GoBuild)
        && go_compilation_only.is_none())
        || go_test_output
    {
        anyhow::ensure!(
            !worker_is_windows
                && durable_lease.is_some()
                && !super::ssh::should_skip_remote_preflight(&worker_config),
            "Go output delivery requires the durable Unix worker path"
        );
        Some(
            super::artifact_patterns::direct_compiler::validate_go_build_output_in_source(
                command,
                &normalized_invocation_root,
                &normalized_project_root,
                go_source_plan.as_ref(),
            )
            .await?,
        )
    } else {
        None
    };

    let clean_overlay_cargo = clean_overlay.is_some()
        && (kind.is_some_and(|kind| kind.command_base() == "cargo") // ubs:ignore[rust.security.constant-time-compare] — compares public allowlisted compiler names, never secret values.
            || classify_command(command)
                .kind
                .is_some_and(|kind| kind.command_base() == "cargo"));
    if clean_overlay_cargo && worker_is_windows {
        return Err(clean_overlay_source_policy_failure(
            &normalized_project_root,
            &worker_config.id.to_string(),
            "Selected Cargo configuration validation requires a Unix worker".to_owned(),
            true,
        )
        .into());
    }
    if let Some(spec) = clean_overlay
        && let Err(error) = validate_clean_overlay_source_inputs(
            &normalized_project_root,
            spec,
            command,
            clean_overlay_cargo,
        )
        .await
    {
        return Err(clean_overlay_source_policy_failure(
            &normalized_project_root,
            &worker_config.id.to_string(),
            format!("{error:#}"),
            clean_overlay_cargo,
        )
        .into());
    }

    let exact_dependency_closure_sync =
        clean_overlay.is_none() && command_uses_cargo_dependency_graph(kind);
    // #70: the invocation/transfer basis need not be a Cargo package. Select
    // the graph entrypoint without changing the build cwd or artifact basis.
    let explicit_manifest_root = if exact_dependency_closure_sync {
        cargo_manifest::selected_manifest_root(command, &normalized_project_root, topology_policy)
            .context("cannot plan the selected Cargo manifest")?
    } else {
        None
    };
    let dependency_entry_root = explicit_manifest_root
        .as_deref()
        .unwrap_or(&normalized_project_root);
    let build_source_before = if kind.is_some_and(|kind| kind.command_base() == "cargo") {
        Some(capture_build_source_stamp(dependency_entry_root, clean_overlay).await)
    } else {
        None
    };
    let raw_sync_roots = if let Some(spec) = clean_overlay {
        let mut roots = vec![normalized_project_root.clone()];
        roots.extend(spec.dependencies.iter().map(|(root, _)| root.clone()));
        roots
    } else if native_source_root.is_some() {
        vec![normalized_project_root.clone()]
    } else {
        let dependency_plan =
            build_dependency_runtime_plan(dependency_entry_root, kind, reporter, topology_policy);
        if let Some(decision) = dependency_plan.fail_open_decision.as_ref() {
            let report = build_dependency_runtime_fail_open_report(
                &worker_config,
                dependency_entry_root,
                decision,
            );
            if let Ok(report_json) = serde_json::to_string(&report) {
                reporter.verbose(&format!(
                    "[RCH] dependency planner fail-open report: {}",
                    report_json
                ));
            }
            if sync_only || source_content_receipt || explicit_manifest_root.is_some() {
                warn!(
                    "Dependency planner could not prove the exact source closure on {} [{}]: refusing required closure preparation ({})",
                    worker_config.id, decision.reason_code, decision.remediation
                );
                reporter.verbose(&format!(
                    "[RCH] dependency planner refusal [{}]: selected source mode requires an exact closure — {}",
                    decision.reason_code, decision.remediation
                ));
                return Err(DependencyPreflightFailure::from_report(report).into());
            }
            if exact_dependency_closure_sync
                && should_force_local_fallback_for_runtime_fail_open(decision.reason_code)
            {
                warn!(
                    "Dependency planner fail-open on {} [{}]: refusing remote Cargo execution and falling back local ({})",
                    worker_config.id, decision.reason_code, decision.remediation
                );
                reporter.verbose(&format!(
                    "[RCH] dependency planner fail-open [{}]: exact dependency closure required, forcing local fallback — {}",
                    decision.reason_code, decision.remediation
                ));
                return Err(DependencyPreflightFailure::from_report(report).into());
            }
            warn!(
                "Dependency planner fail-open on {} [{}]: proceeding with primary-root-only sync ({})",
                worker_config.id, decision.reason_code, decision.remediation
            );
            reporter.verbose(&format!(
                "[RCH] dependency planner fail-open [{}]: proceeding with primary root only — {}",
                decision.reason_code, decision.remediation
            ));
        }
        dependency_plan.sync_roots
    };
    // Only ordinary single-root Cargo uploads currently carry the same disk
    // supervisor as execution. Other materializers keep cold admission until
    // their writes can be charged throughout preparation, not just afterward.
    require_guarded_warm_source_mode(
        &worker_config.id,
        execution_disk_budget,
        !worker_is_windows
            && durable_lease.is_some()
            && clean_overlay.is_none()
            && !source_content_receipt
            && exact_dependency_closure_sync
            && raw_sync_roots.len() == 1,
    )?;
    let project_id = project_id_from_path(&normalized_project_root);
    if clean_overlay.is_some() && kind.is_some_and(|kind| kind.command_base() == "cargo") {
        // Reject unsupported command grammar before claiming a persistent
        // owner or writing source. The real directory is bound once the
        // primary pipeline has resolved its managed target below.
        super::cargo_target_dir::managed_clean_overlay_cargo_build_dir(
            command,
            "/rch-managed-build-dir-validation",
        )?;
    }
    // Stable compiler-visible paths and their caches form one leased pair.
    // Windows lacks the POSIX source lease; retain invocation isolation there
    // with a unique target instead of reusing path-bearing artifacts unsafely.
    let reuse_disabled = target_reuse_disabled()
        || !pooling_enabled
        || (clean_overlay.is_some() && worker_is_windows);
    // The explicit source-content route can reuse compiler paths only when the
    // worker can retire a whole source tree without replacing or deleting it.
    // Probe before persisting an intent or mutating any worker path. Other Unix
    // platforms keep invocation-isolated source until their rename protocol is
    // implemented and qualified; a Linux capability failure is a refusal.
    let ordinary_source_content_pair = source_content_receipt
        && clean_overlay.is_none()
        && exact_dependency_closure_sync
        && supports_owned_source_content_cargo(kind, command)
        && !reuse_disabled;
    let clean_overlay_retention =
        source_content_receipt && clean_overlay.is_some() && !worker_is_windows;
    let retain_source = if ordinary_source_content_pair || clean_overlay_retention {
        anyhow::ensure!(
            durable_lease.is_some()
                && !super::ssh::should_skip_remote_preflight(&worker_config)
                && (!ordinary_source_content_pair || forwarded_cargo_target_dir.is_some()),
            "retained source staging requires a durable Unix source route"
        );
        let probe = format!(
            "set -eu; if [ \"$(uname -s)\" = Linux ]; then {}; \
             else printf '%s\\n' RCH_SOURCE_RETENTION_LEGACY_PLATFORM; fi",
            TransferPipeline::remote_tree_retention_capability_command(),
        );
        let output = super::ssh::run_offload_ssh_command_with_stdin(
            &worker_config,
            "sh -s",
            probe.as_bytes(),
            Duration::from_secs(30),
        )
        .await?;
        anyhow::ensure!(
            output.status.success() && output.stderr.is_empty(),
            "owned source retention admission failed on {} (status {:?}): {}",
            worker_config.id,
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim(),
        );
        match output.stdout.as_slice() {
            b"RCH_SOURCE_RETENTION_CAPABLE\n" => true,
            b"RCH_SOURCE_RETENTION_LEGACY_PLATFORM\n" => {
                anyhow::ensure!(
                    !clean_overlay_retention,
                    "source-qualified clean overlays require Linux source retention"
                );
                false
            }
            _ => anyhow::bail!("owned source retention admission returned an invalid envelope"),
        }
    } else {
        false
    };
    let owned_source_content_pair = ordinary_source_content_pair && retain_source;
    if owned_source_content_pair {
        // A managed build directory must win over ambient Cargo settings and
        // cannot be added safely to arbitrary shell grammar.
        super::cargo_target_dir::managed_clean_overlay_cargo_build_dir(
            command,
            "/rch-managed-build-dir-validation",
        )?;
    }
    let mut source_pair_pool = (clean_overlay.is_some()
        && forwarded_cargo_target_dir.is_some()
        && !reuse_disabled)
        .then(|| {
            let legacy = clean_overlay_source_pair_pool_name(
                &remote_cargo_pooled_target_dir_name(
                    &worker_config.id,
                    &normalized_project_root,
                    toolchain,
                    command,
                ),
                &transfer_config.remote_base,
            );
            if let Some(spec) = clean_overlay.filter(|spec| !spec.dependencies.is_empty()) {
                let mut layout = blake3::Hasher::new();
                layout.update(b"rch-selected-sibling-layout-v1\0");
                layout.update(legacy.as_bytes());
                for root in &raw_sync_roots {
                    layout.update(b"\0");
                    layout.update(root.file_name().unwrap_or_default().as_encoded_bytes());
                }
                debug_assert!(spec.primary_directory.is_some());
                format!(
                    ".rch-target-{}-pool-{}",
                    worker_config.id,
                    &layout.finalize().to_hex()[..32]
                )
            } else {
                legacy
            }
        });
    // The daemon knows this pool by the same digits, see
    // `selection_project_for_execution`. The worker reports them to every other
    // daemon, which cannot see this build (bd-ljbuy).
    let overlay_pool = clean_overlay
        .filter(|_| source_pair_pool.is_some())
        .and_then(|spec| super::clean_overlay_pool(spec, toolchain, command, true))
        .map(|pool| rch_common::pooled_target_key::overlay_pool_digits(&pool));
    let project_hash = if let Some(pool) = source_pair_pool.as_ref() {
        format!("paired-{}", &blake3::hash(pool.as_bytes()).to_hex()[..32])
    } else if let Some(spec) = clean_overlay {
        clean_overlay_remote_project_hash(
            spec.base_commit(),
            spec.overlay_fingerprint(),
            uuid::Uuid::new_v4(),
        )
    } else {
        compute_project_hash_with_dependency_roots_and_policy(
            &normalized_project_root,
            &raw_sync_roots,
            topology_policy,
        )
    };
    // Bind receipt provenance to this invocation. The legacy receipt route
    // also uses it for its isolated path; the owned pair instead preserves
    // compiler paths under a durable exclusive source/target lease.
    let project_hash =
        if let Some(proof_build_id) = source_content_build_id.filter(|_| clean_overlay.is_none()) {
            blake3::hash(
                format!(
                    "rch.source_content_remote_root.v1\0{}\0{}\0{}",
                    project_hash, proof_build_id, worker_config.id
                )
                .as_bytes(),
            )
            .to_hex()
            .to_string()
        } else {
            project_hash
        };
    let transfer_config =
        if clean_overlay.is_none() && normalized_project_root != normalized_invocation_root {
            super::node_workspace::preserve_invocation_excludes(
                transfer_config,
                &normalized_project_root,
                &normalized_invocation_root,
                &project_hash,
            )?
        } else {
            transfer_config
        };
    let mut sync_plan = if clean_overlay.is_some() {
        // Explicit committed roots are the whole authority. The ordinary
        // planner reads ambient ancestor manifests and must not widen this set.
        raw_sync_roots
            .iter()
            .map(|root| SyncClosurePlanEntry {
                local_root: root.clone(),
                project_id: project_id_from_path(root),
                root_hash: project_hash.clone(),
                remote_root: String::new(),
                is_primary: root == &normalized_project_root,
                mode: SyncClosureMode::Full,
            })
            .collect()
    } else if native_source_root.is_some() {
        build_native_sync_closure_plan(&normalized_project_root, &project_hash, topology_policy)?
    } else {
        build_sync_closure_plan(
            &raw_sync_roots,
            &normalized_project_root,
            &project_hash,
            topology_policy,
        )
    };
    if go_source_plan.is_some() && clean_overlay.is_none() {
        // Go's selected work/module graph already supplies the complete root.
        // An unrelated enclosing Cargo workspace cannot add source authority.
        sync_plan.retain(|entry| entry.is_primary);
    }
    let mut coalesced_source_roots = std::collections::BTreeMap::new();
    if source_content_receipt && clean_overlay.is_none() {
        (sync_plan, coalesced_source_roots) = coalesce_source_content_plan(
            sync_plan,
            &transfer_config,
            WorkerPlatform::from_worker(&worker_config),
            owned_source_content_pair,
        )
        .await?;
    }
    // Ordinary Cargo invocations target shared canonical worker paths. Capture
    // those logical authorities before any proof/overlay/Windows relocation so
    // overlapping primary projects that share a path dependency take the same
    // remote lock. Source-content and clean-overlay runs already own isolated
    // source roots and do not need this mutable-authority guard.
    let recovery_identity = uuid::Uuid::new_v4().simple().to_string();
    let mut overlay_remote_root: Option<String> = None;
    if owned_source_content_pair {
        let layout = build_owned_sync_closure_layout(
            &sync_plan,
            topology_policy,
            &transfer_config.remote_base,
            &remote_cargo_pooled_target_dir_name(
                &worker_config.id,
                &normalized_project_root,
                toolchain,
                command,
            ),
        )?;
        source_pair_pool = Some(layout.pooled_target_name);
        overlay_remote_root = Some(layout.source_root);
        sync_plan = layout.plan;
    } else if let Some(proof_build_id) = source_content_build_id.filter(|_| clean_overlay.is_none())
    {
        let proof_base = format!(
            "{}/source-content-{}-{}",
            transfer_config.remote_base.trim_end_matches('/'),
            proof_build_id,
            &project_hash[..project_hash.len().min(16)]
        );
        place_closure_in_build_container(
            &mut sync_plan,
            topology_policy,
            &proof_base,
            proof_build_id,
        )?;
    }
    verify_coalesced_source_plan(&sync_plan, &coalesced_source_roots)?;
    if fresh_result_dirs {
        for entry in &sync_plan {
            super::fresh_job_results::protected_upload_dirs(
                &normalized_invocation_root,
                result_dirs,
                &entry.local_root,
            )?;
        }
    }
    if let Some(destination) = result_destination {
        // Recheck the final source closure before any source grant or transfer.
        // Workspace metadata can live outside the command's invocation tree.
        destination
            .verify_source_roots(sync_plan.iter().map(|entry| entry.local_root.as_path()))?;
    }
    if let Some(spec) = clean_overlay {
        anyhow::ensure!(
            sync_plan.iter().filter(|entry| entry.is_primary).count() == 1,
            "clean-overlay requires exactly one primary root"
        );
        let remote_base = transfer_config.remote_base.trim_end_matches('/');
        let container = format!("{remote_base}/{project_id}/{project_hash}");
        for entry in &mut sync_plan {
            entry.remote_root = if spec.primary_directory.is_some() {
                let directory = entry
                    .local_root
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| anyhow::anyhow!("invalid selected root directory"))?;
                format!("{container}/{directory}")
            } else {
                container.clone()
            };
            entry.root_hash.clone_from(&project_hash);
        }
        overlay_remote_root = Some(container);
    }
    // bd-sgvod: a build in project lane k > 0 owns a separate worker mirror of
    // every closure root, so concurrent builds of one project on one worker
    // never share a source tree, source lock or target dir. Clean-overlay and
    // source-content runs already own isolated roots and ignore the lane.
    let project_lane = worker.project_lane;
    let ordinary_mirror =
        clean_overlay.is_none() && !owned_source_content_pair && source_content_build_id.is_none();
    if ordinary_mirror && !worker_is_windows && topology_policy.is_off_root() {
        for entry in &mut sync_plan {
            entry.remote_root = super::dependency_closure::map_offroot_sync_root_to_remote_root(
                &entry.local_root,
                &entry.project_id,
                topology_policy,
                &transfer_config.remote_base,
            )?;
        }
    }
    if project_lane > 0 && ordinary_mirror && !worker_is_windows {
        for entry in &mut sync_plan {
            entry.remote_root = project_lane_remote_root(&entry.remote_root, project_lane);
        }
        reporter.verbose(&format!(
            "[RCH] project lane {project_lane} on {}: using a separate worker mirror",
            worker_config.id
        ));
    }
    let retained_source_root = retain_source.then(|| {
        format!(
            "{}.retained-{recovery_identity}",
            overlay_remote_root
                .as_deref()
                .expect("owned source container")
        )
    });
    let source_freshness_control = owned_source_content_pair.then(|| {
        format!(
            "{}.freshness",
            overlay_remote_root
                .as_deref()
                .expect("owned source container")
        )
    });
    // Relocate every closure root under the Windows build base so all downstream
    // remote paths (sync target, build cwd, CARGO_TARGET_DIR, manifest
    // verification) use drive-letter paths. Mirrors the clean-overlay remote_root
    // override above but applies to the whole plan. See rch#<NN>.
    if worker_is_windows {
        for entry in sync_plan.iter_mut() {
            let root = format!(
                "{}/{}/{}",
                crate::transfer::WINDOWS_DEFAULT_REMOTE_BASE,
                entry.project_id,
                entry.root_hash
            );
            entry.remote_root = if project_lane > 0 && ordinary_mirror {
                project_lane_remote_root(&root, project_lane)
            } else {
                root
            };
        }
    }
    require_guarded_warm_source_mode(
        &worker_config.id,
        execution_disk_budget,
        sync_plan.len() == 1,
    )?;
    let sync_roots = sync_plan
        .iter()
        .map(|entry| entry.local_root.clone())
        .collect::<Vec<_>>();
    let sync_manifest = build_sync_closure_manifest(&sync_plan, &normalized_project_root);
    let primary_remote_source_root = sync_plan
        .iter()
        .find(|entry| entry.is_primary)
        .context("sync plan has no primary source root")?
        .remote_root
        .clone();
    let remote_invocation_root = match clean_overlay {
        Some(spec) => spec.remote_invocation_root(&primary_remote_source_root),
        None => super::node_workspace::remote_invocation_root(
            &primary_remote_source_root,
            &normalized_project_root,
            &normalized_invocation_root,
        )?,
    };

    let output_ctx = OutputContext::detect();
    let console = RchConsole::with_context(output_ctx);
    let feedback_visible = reporter.visibility != OutputVisibility::None && !console.is_machine();
    // The Windows tar-over-ssh transport has no streaming (rsync-style) progress
    // variant, so disable progress there to force the Windows-aware
    // non-streaming sync/retrieve paths.
    let progress_enabled = output_ctx.supports_rich()
        && reporter.visibility != OutputVisibility::None
        && !worker_is_windows
        && !reporter.cargo_json_stdout;
    // Windows workers run commands directly without POSIX process groups or a
    // `.pgid` file (`TransferPipeline::execute_remote_command`). Never report a
    // phantom record path that no Windows worker will ever create (bd-0grcc).
    let remote_pgid_file = build_id
        .filter(|_| !worker_is_windows)
        .map(|id| TransferPipeline::remote_pgid_file_path_for_root(&remote_invocation_root, id));
    if let Some(loop_ref) = heartbeat_loop.as_ref() {
        loop_ref.set_remote_pgid_file(remote_pgid_file);
        loop_ref.update_phase(BuildHeartbeatPhase::SyncUp, Some("sync_start".to_string()));
        loop_ref.flush().await;
    }

    if feedback_visible {
        emit_job_banner(&console, output_ctx, worker, build_id);
    }

    info!(
        "Starting remote compilation pipeline for {} (hash: {})",
        project_id, project_hash
    );
    reporter.verbose(&format!(
        "[RCH] dependency sync roots planned: {}",
        sync_plan.len()
    ));
    for (idx, entry) in sync_plan.iter().enumerate() {
        reporter.verbose(&format!(
            "[RCH] dependency sync root {}/{}: {}",
            idx + 1,
            sync_plan.len(),
            entry.local_root.display()
        ));
    }
    match serde_json::to_string(&sync_manifest) {
        Ok(manifest_json) => {
            reporter.verbose(&format!(
                "[RCH] dependency sync manifest: {}",
                manifest_json
            ));
            info!(
                "Prepared dependency sync manifest for {} roots",
                sync_manifest.entries.len()
            );
        }
        Err(err) => warn!("Failed to serialize dependency sync manifest: {}", err),
    }
    reporter.verbose(&format!(
        "[RCH] sync start (project {} on {})",
        project_id, worker_config.id
    ));

    let remote_cap = compilation_config.timeout_for_kind(kind);
    let command_timeout = if compilation_config.external_timeout_enabled() {
        remote_cap + std::time::Duration::from_secs(30)
    } else {
        remote_cap
    };
    // Ensure deterministic remote topology before any repo synchronization.
    // bd-8iwkm/bd-gc0ze: the ownership sweep inside is scoped to this
    // dispatch's closure remote roots so its cost tracks the trees about to
    // be written, not the entire multi-GB mirror tree.
    let ownership_scan_roots: Vec<PathBuf> = sync_plan
        .iter()
        .map(|entry| PathBuf::from(entry.remote_root.as_str()))
        .collect();
    let remote_topology_policy = remote_preflight_topology_policy(
        topology_policy,
        clean_overlay.is_some() && !worker_is_windows,
        source_content_receipt && !worker_is_windows,
        &transfer_config.remote_base,
        &ownership_scan_roots,
    )?;
    // Build transfer pipelines with color mode, command timeout, and compilation kind.
    // When the in-session watchdog is active it enforces the real build cap
    // remotely (same timeout_for_kind value). Give the local SSH stream a grace
    // margin over that cap so a genuine remote group-kill propagates as exit
    // 137 instead of losing the race to a local "SSH command timed out" (#20).
    let mut effective_env_allowlist =
        cargo_target_env_allowlist(&env_allowlist, forwarded_cargo_target_dir.is_some());
    let build_source_aliases = build_source_before
        .as_ref()
        .map(|_| build_source_commit_env(|key| std::env::var(key).ok()));
    if build_source_aliases.is_some() {
        // Alias cleanup/restoration belongs immediately around the caller's
        // command, after worker environment assembly. Empty forwarded values
        // would suppress valid Cargo `[env]` defaults from selected config.
        effective_env_allowlist
            .retain(|key| !rch_common::BUILD_COMMIT_ENV_VARS.contains(&key.trim()));
    }
    let cargo_env_overrides = cargo_target_env_overrides(forwarded_cargo_target_dir.as_deref());
    // Remote target-dir name for the forwarded-CARGO_TARGET_DIR sync. By default
    // this is a STABLE pooled name keyed on (project, toolchain, triple, profile,
    // features) so independent jobs with identical dimensions REUSE the same warm
    // remote incremental cache instead of cold-recompiling into a unique-per-job
    // dir. `RCH_DISABLE_TARGET_REUSE=1` or `pooling_enabled = false` restores
    // the legacy unique-per-job name.
    let remote_cargo_target_dir_name_override = forwarded_cargo_target_dir.as_ref().map(|_| {
        if reuse_disabled {
            reporter.verbose(
                "[RCH] remote target-dir reuse disabled (RCH_DISABLE_TARGET_REUSE, pooling_enabled = false, or Windows clean-overlay); using unique-per-job dir",
            );
            remote_cargo_target_dir_name(build_id, &worker_config.id)
        } else {
            let name = source_pair_pool.clone().unwrap_or_else(|| remote_cargo_pooled_target_dir_name(
                &worker_config.id,
                &normalized_project_root,
                toolchain,
                command,
            ));
            reporter.verbose(&format!(
                "[RCH] remote target-dir reuse active; pooled dir {name}"
            ));
            name
        }
    });
    let go_runtime = go_build_environment.is_some() || go_source_plan.is_some();
    let pooled_store_base = pooled_store_base_for(
        &worker_config,
        pooled_target_store_base,
        go_runtime || clean_overlay.is_some() || owned_source_content_pair,
        &transfer_config.remote_base,
    );
    let pooled_target_dir_override = if go_runtime {
        let base = pooled_store_base
            .context("Go output delivery requires an external managed runtime base")?;
        let target = go_runtime_target_dir(
            base,
            &project_id,
            &normalized_project_root,
            worker_config.id.as_str(),
            project_lane,
            reuse_disabled.then_some(recovery_identity.as_str()),
        );
        let target_path = Path::new(&target);
        anyhow::ensure!(
            target_path.is_absolute()
                && target_path.components().all(|part| matches!(
                    part,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                ))
                && !target.chars().any(char::is_control),
            "Go runtime target must be a normalized absolute worker path"
        );
        for source in sync_plan
            .iter()
            .map(|entry| entry.remote_root.as_str())
            .chain(overlay_remote_root.as_deref())
            .chain(retained_source_root.as_deref())
        {
            let source = Path::new(source);
            anyhow::ensure!(
                !target_path.starts_with(source) && !source.starts_with(target_path),
                "Go runtime target overlaps a selected source or retirement root"
            );
        }
        Some(target)
    } else if reuse_disabled {
        None
    } else {
        pooled_store_base
            .zip(remote_cargo_target_dir_name_override.as_ref())
            .map(|(base, name)| {
                // Lanes never share a pooled target (bd-sgvod).
                let stable = if project_lane > 0 && ordinary_mirror {
                    stable_pooled_target_dir(
                        base,
                        &project_id,
                        &format!("{name}-lane-{project_lane}"),
                    )
                } else {
                    stable_pooled_target_dir(base, &project_id, name)
                };
                let stable = if owned_source_content_pair {
                    super::ssh::canonical_source_authority_root(&stable)
                } else {
                    stable
                };
                reporter.verbose(&format!(
                    "[RCH] pooled target store placed outside the project mirror: {stable}"
                ));
                stable
            })
    };
    if owned_source_content_pair {
        let target = Path::new(
            pooled_target_dir_override
                .as_deref()
                .context("owned source staging requires a persistent target outside its source")?,
        );
        for source in [
            overlay_remote_root.as_deref(),
            retained_source_root.as_deref(),
            source_freshness_control.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let source = Path::new(source);
            anyhow::ensure!(
                !target.starts_with(source) && !source.starts_with(target),
                "owned source, retained trees, and freshness metadata must be separate from the target pool"
            );
        }
    }
    let durable_sources =
        !worker_is_windows && !super::ssh::should_skip_remote_preflight(&worker_config);
    // Namespace setup and ownership repair run before the first receiver.
    // Keep them out of the same excluded trees. A sibling can have a tracked
    // package called target even if the primary root does not.
    let mut excluded_targets = std::collections::BTreeSet::new();
    if durable_sources && ordinary_mirror {
        for (entry, remote) in sync_plan.iter().zip(&ownership_scan_roots) {
            if !remote.ends_with("target")
                && crate::transfer::preflight_target_scan(
                    &entry.local_root,
                    &transfer_config,
                    entry.mode == SyncClosureMode::WorkspaceMetadata,
                ) == crate::transfer::TargetScan::Excluded
            {
                excluded_targets.insert(remote.clone());
            }
        }
    }
    // Translation bases are metadata, not build-lifetime source authority.
    // Initialize under the registry mutex before any job intent or pair/source
    // lock exists. Its bounded wait must not block exact-owner recovery.
    if durable_sources {
        let writer = durable_lease.context(
            "remote source ownership requires an admitted durable job lease; use rch exec",
        )?;
        // Confirm the durable postcondition even when both paths already
        // exist: a prior initializer may have lost its final acknowledgment.
        // The same RPC rejects live checkouts BEFORE any namespace write,
        // ownership repair or repo convergence (bd-fbtws). Receivers repeat
        // that guard under their grant immediately before pruning/upload.
        let initialized = source_namespace::initialize_worker_namespace(
            &worker_config,
            &remote_topology_policy,
            &recovery_identity,
            &ownership_scan_roots,
            &excluded_targets,
        )
        .await
        .map_err(|error| {
            writer.source_namespace_preflight_failed(
                &worker_config.id,
                build_id,
                local_wrapper_id,
                SourceNamespacePreflightStage::NamespaceInitialization,
                error,
            )
        })?;
        if initialized {
            reporter
                .verbose("[RCH] initialized shared path translation without claiming its bases");
        }
    }
    let source_target_root = sync_plan
        .iter()
        .find(|entry| entry.is_primary)
        .map(|primary| {
            pooled_target_dir_override.clone().unwrap_or_else(|| {
                format!(
                    "{}/{}",
                    primary.remote_root,
                    remote_cargo_target_dir_name_override
                        .as_deref()
                        .unwrap_or(".rch-target")
                )
            })
        });
    // Keep the complete dependency closure, any already-locked pair container,
    // retirement/freshness siblings and target pool in the same immutable grant.
    let planned_pair = planned_source_pair(
        overlay_remote_root.as_deref(),
        source_pair_pool.is_some(),
        retained_source_root.as_deref(),
        &recovery_identity,
    );
    let mut mutable_source_authority_roots = source_namespace::build_source_roots(
        &sync_plan,
        planned_pair.as_ref().map(|(root, _)| root.as_str()),
        retained_source_root.as_deref(),
        source_freshness_control.as_deref(),
        if sync_only {
            None
        } else {
            source_target_root.as_deref()
        },
    );
    let fresh_results_request = fresh_result_dirs
        .then(|| {
            super::fresh_job_results::request(
                &primary_remote_source_root,
                &remote_invocation_root,
                result_dirs,
            )
        })
        .transpose()?;
    if let Some(request) = &fresh_results_request {
        // Retention mutates a sibling outside the upload root. It must be in
        // the immutable source grant before the first receiver can start.
        mutable_source_authority_roots.push(request.retention_root.clone());
        mutable_source_authority_roots.sort();
        mutable_source_authority_roots.dedup();
    }
    if worker_is_windows {
        mutable_source_authority_roots.clear();
    }
    let source_identity = durable_sources.then_some(recovery_identity.as_str());
    if durable_sources {
        recovery::RecoverySession::begin(
            durable_lease.context(
                "remote source ownership requires an admitted durable job lease; use rch exec",
            )?,
            &worker_config,
            mutable_source_authority_roots.clone(),
            planned_pair.clone(),
            overlay_remote_root.clone(),
            retained_source_root.clone(),
            transfer_config.clone(),
            normalized_invocation_root.clone(),
            recovery_identity.clone(),
        )?;
    }
    let mut source_sync_session = if sync_only {
        Some(recovery::RecoverySession::require_source_sync(
            durable_lease.context("source-only preparation requires its durable admission")?,
            source_sync_report(sync_plan.iter()),
        )?)
    } else {
        None
    };
    // Two builds take turns with one source folder, and this one keeps its
    // slots meanwhile. Say so whatever the visibility is (bd-qt900).
    let source_wait_notice = || {
        reporter.summary_critical(&format!(
            "[RCH] still waiting for this project's source folder on {}; another build is probably using it. rch keeps waiting, up to {} minutes in all",
            worker_config.id,
            command_timeout.as_secs() / 60
        ));
    };
    let mut source_pair_lock = if durable_sources {
        if let Some((root, token)) = planned_pair.as_ref() {
            reporter.verbose("[RCH] waiting for the owned source/target pair; same-pool jobs serialize through retrieval and source retirement");
            Some(
                super::ssh::notice_if_slow(
                    acquire_clean_overlay_source_pair(&worker_config, root, token, command_timeout),
                    super::ssh::SOURCE_WAIT_NOTICE,
                    source_wait_notice,
                )
                .await?,
            )
        } else {
            None
        }
    } else {
        None
    };
    let mut source_authority_lock = if mutable_source_authority_roots.is_empty()
        || super::ssh::should_skip_remote_preflight(&worker_config)
    {
        None
    } else {
        reporter.verbose(&format!(
            "[RCH] waiting for {} remote source-authority lock(s) on {}",
            mutable_source_authority_roots.len(),
            worker_config.id
        ));
        let guard = super::ssh::notice_if_slow(
            source_namespace::acquire_source_authority_with_retry(
                &worker_config,
                &mutable_source_authority_roots,
                source_pair_lock.as_mut(),
                &recovery_identity,
                command_timeout,
            ),
            super::ssh::SOURCE_WAIT_NOTICE,
            source_wait_notice,
        )
        .await?;
        reporter.verbose(&format!(
            "[RCH] acquired remote source-authority locks on {}",
            worker_config.id
        ));
        Some(guard)
    };
    // Let the worker hold this build's room from here on (bd-xehux.3). Builds
    // of other dispatchers could otherwise take it during the upload, which
    // then was for nothing. A worker without room says so before the upload.
    let hold_request = source_target_root
        .clone()
        .filter(|_| durable_sources && !sync_only)
        .map(|target| {
            TransferPipeline::new(
                normalized_invocation_root.clone(),
                "room-hold".into(),
                recovery_identity.clone(),
                transfer_config.clone(),
            )
            .with_worker_platform(WorkerPlatform::from_worker(&worker_config))
            .with_remote_path_override(primary_remote_source_root.clone())
            .with_remote_cargo_target_dir_override(target)
            .with_disk_budget(execution_disk_budget)
            .with_cpu_slots(execution_cpu_slots)
            .with_memory_need(worker.memory)
            .with_overlay_pool(overlay_pool.clone())
        });
    // Ownership repair changes source-tree metadata too. It must wait for the
    // complete grant, including ancestor/descendant exclusion, just like sync.
    // Heap-pinned like the other remote steps (bd-uz82c).
    let (topology, room_hold) = tokio::join!(
        Box::pin(ensure_worker_projects_topology(
            &worker_config,
            reporter,
            &remote_topology_policy,
            &ownership_scan_roots,
            &excluded_targets,
            source_identity,
            false, // Namespace creation is separate; a raced disappearance must refuse.
        )),
        Box::pin(async {
            match &hold_request {
                Some(request) => super::ssh::hold_worker_room(&worker_config, request).await,
                None => Ok(None),
            }
        }),
    );
    topology?;
    // Kept until this attempt ends. The build takes the room over at its launch.
    let room_hold = room_hold?;
    if let Some(hold) = &room_hold {
        reporter.verbose(&format!(
            "[RCH] {} holds this build's disk space and CPU slots during the upload",
            worker_config.id
        ));
        if let Some(heartbeat) = heartbeat_loop.as_ref() {
            heartbeat.set_room_held(hold.held());
        }
    }
    // Hold source and output authorities through retrieval, not only execution.
    // Derive the canonical convergence namespace, closure key, and required
    // repo set from this admitted build's exact sync plan (`bd-vvmd.3.2` / `bd-t1jah`).
    // Use the exact same `convergence_namespace_for_root` helper as `/select-worker`
    // so canonical and isolated selection scopes align with recorded observations.
    let is_isolated_convergence = clean_overlay.is_some()
        || source_content_receipt
        || topology_policy.is_off_root()
        || worker_is_windows;
    let convergence_namespace = if worker_is_windows {
        format!(
            "windows:{}",
            rch_common::normalize_convergence_repo_path(
                crate::transfer::WINDOWS_DEFAULT_REMOTE_BASE
            )
        )
    } else if is_isolated_convergence {
        rch_common::convergence_namespace_for_root(&transfer_config.remote_base, true)
    } else if project_lane > 0 {
        format!(
            "lane:{}:{}",
            project_lane,
            rch_common::normalize_convergence_repo_path(
                &topology_policy.canonical_root().to_string_lossy()
            )
        )
    } else {
        rch_common::convergence_namespace_for_root(
            &topology_policy.canonical_root().to_string_lossy(),
            false,
        )
    };
    let convergence_closure_key =
        rch_common::normalize_convergence_repo_path(&normalized_project_root.to_string_lossy());
    let mut convergence_required_repos: Vec<String> = sync_plan
        .iter()
        .map(|entry| {
            rch_common::normalize_convergence_repo_path(&entry.local_root.to_string_lossy())
        })
        .filter(|path| !path.is_empty())
        .collect();
    convergence_required_repos.sort();
    convergence_required_repos.dedup();
    let convergence_closure_version =
        rch_common::compute_convergence_closure_version(&convergence_required_repos, None);
    let can_report_convergence = build_id.is_some()
        && local_wrapper_id.is_some()
        && !super::ssh::should_skip_remote_preflight(&worker_config)
        && !convergence_closure_key.is_empty()
        && !convergence_required_repos.is_empty();

    // Best-effort repo convergence for ordinary multi-repo dependency graphs.
    // Both isolated modes already name their complete staged source roots.
    // Converging canonical worker checkouts would mutate paths outside this
    // job's source grant and cannot prepare any of its selected destinations.
    // A lane's roots are private mirrors, never the canonical checkouts the
    // repo updater converges (bd-sgvod).
    if clean_overlay.is_none()
        && !source_content_receipt
        && project_lane == 0
        && !topology_policy.is_off_root()
        && !worker_is_windows
        && execution_disk_budget.is_none_or(|budget| budget.warm_policy.is_none())
    {
        if let Some(ru_report) = maybe_sync_repo_set_with_repo_updater(
            &worker_config,
            &sync_roots,
            reporter,
            source_identity,
        )
        .await?
            && can_report_convergence
            && let (Some(bid), Some(wrapper)) = (build_id, local_wrapper_id)
        {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or_default();
            let observation = rch_common::RepoConvergenceObservationRequest {
                schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
                worker_id: worker_config.id.to_string(),
                build_id: bid,
                local_wrapper_id: wrapper.to_string(),
                daemon_incarnation: None,
                namespace: convergence_namespace.clone(),
                closure_key: convergence_closure_key.clone(),
                closure_version: rch_common::compute_convergence_closure_version(
                    &ru_report.required_repos,
                    None,
                ),
                required_repos: ru_report.required_repos,
                observed_repos: ru_report.observed_repos,
                missing_repos: ru_report.missing_repos,
                synced_count: ru_report.synced_count,
                failed_count: ru_report.failed_count,
                skipped_count: ru_report.skipped_count,
                duration_ms: ru_report.duration_ms,
                failure: ru_report.failure,
                observed_at_unix_ms: now_ms,
                report_seq: 1,
            };
            if let Err(err) =
                super::daemon_ipc::report_repo_convergence_observation(socket_path, &observation)
                    .await
            {
                debug!("repo convergence observation (repo_updater) skipped: {err}");
            }
        }
    } else {
        reporter
            .verbose("[RCH] isolated sources selected; canonical repository convergence skipped");
    }

    let mut primary_pipeline: Option<TransferPipeline> = None;
    let mut aggregate_sync_result: Option<SyncResult> = None;
    let trace_uploads = crate::transfer::upload_evidence::plan(sync_plan.len());
    let mut prepared_source_roots: Vec<PreparedSourceContentRoot> = Vec::new();

    // Step 1: Sync project to remote
    let pre_sync = pipeline_start.elapsed();
    info!(
        pre_sync_ms = pre_sync.as_millis() as u64,
        "Syncing project to worker {}...", worker_config.id
    );
    let mut upload_progress = if progress_enabled {
        Some(TransferProgress::upload(
            output_ctx,
            "Syncing workspace closure",
            reporter.visibility == OutputVisibility::None,
        ))
    } else {
        None
    };
    // Issue #59: the streaming sync path is used for every non-Windows worker
    // (not only when the rich progress UI is enabled) so rsync's output feeds
    // BOTH the silence-based stall detector inside the transfer layer and the
    // build heartbeat here — a live sync stays observably alive to the daemon
    // while the phase is still `sync_up`.
    let sync_streaming = !worker_is_windows;
    let sync_heartbeat_state = heartbeat_loop
        .as_ref()
        .map(BuildHeartbeatLoop::shared_state);
    // A configured rsync bandwidth limit has historically capped this entire
    // sequential phase. Preserve it rather than multiplying the user's cap
    // by the number of receivers. Ordinary Cargo uploads retain checksums;
    // clean-overlay's shared archive cache and freshness operations remain
    // serialized by their existing exclusive activity protocol.
    let concurrent_uploads = durable_sources
        && exact_dependency_closure_sync
        && sync_plan.len() > 1
        && !transfer_config.bwlimit_kbps.is_some_and(|limit| limit > 0);
    let mut queued_uploads = Vec::new();
    let mut root_outcomes: Vec<(SyncClosurePlanEntry, SyncRootOutcome)> = Vec::new();
    let dependency_selection_authorities = if exact_dependency_closure_sync
        && !super::ssh::should_skip_remote_preflight(&worker_config)
    {
        if explicit_manifest_root.is_some() {
            cargo_manifest::manifest_preflight_projection(
                &sync_plan,
                &raw_sync_roots,
                topology_policy,
            )?
        } else {
            sync_plan.iter().cloned().enumerate().collect()
        }
    } else {
        Vec::new()
    };
    // The wait for the source folder is over, so an edit made from here on is
    // either uploaded with this build or newer than it (bd-iv12j).
    let returning_sources = async {
        if !durable_sources || sync_only {
            return Ok(Default::default());
        }
        let policy = TransferPipeline::new(
            normalized_invocation_root.clone(),
            "returning-sources".into(),
            recovery_identity.clone(),
            transfer_config.clone(),
        );
        let patterns = get_project_artifact_patterns(
            kind,
            Some(command),
            forwarded_cargo_target_dir.is_some(),
        );
        let local =
            recovery::hash_returning_sources(&policy, &normalized_invocation_root, &patterns)?;
        match clean_overlay {
            Some(spec) => spec.uploaded_hashes(local).await,
            None => Ok(local),
        }
    }
    .await
    .unwrap_or_else(|error: anyhow::Error| {
        warn!("cannot protect local edits during this build: {error:#}");
        Default::default()
    });
    for (root_index, entry) in sync_plan.iter().enumerate() {
        let root_overlay = clean_overlay
            .map(|spec| {
                if entry.is_primary {
                    Ok(spec)
                } else {
                    spec.dependencies
                        .iter()
                        .find(|(root, _)| root == &entry.local_root)
                        .map(|(_, selected)| selected)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "unbound clean-overlay dependency root {}",
                                entry.local_root.display()
                            )
                        })
                }
            })
            .transpose()?;
        let mut root_pipeline = TransferPipeline::new(
            entry.local_root.clone(),
            entry.project_id.clone(),
            entry.root_hash.clone(),
            transfer_config.clone(),
        )
        .with_color_mode(color_mode)
        .with_command_timeout(command_timeout)
        .with_compilation_config(compilation_config.clone())
        .with_compilation_kind(kind)
        .with_go_test_output(go_test_output)
        .with_go_source_closure(go_source_plan.is_some())
        .with_remote_path_override(entry.remote_root.clone())
        .with_worker_platform(WorkerPlatform::from_worker(&worker_config))
        .with_build_id(build_id)
        .with_pooled_target_prune_idle_hours(pooled_target_prune_idle_hours);
        root_pipeline.upload_root_index = trace_uploads.then_some(root_index);
        if let Some(identity) = source_identity {
            root_pipeline = root_pipeline.with_source_authority(identity.to_owned())?;
        }
        if owned_source_content_pair {
            // Acquiring the pair proved that the entire container was absent.
            // A new source tree never needs a deleting sync or a cache sweep.
            // No-delta verification still detects surplus selected entries.
            root_pipeline = root_pipeline.with_owned_source_materialization();
        }
        if let Some(spec) = root_overlay {
            root_pipeline = spec.upload_overlay_only(root_pipeline)?;
            if let Some(stable_pool) = pooled_target_dir_override.as_ref() {
                // Every selected root must become newer than the same cache
                // whose dep-info may refer to any of its source files.
                root_pipeline =
                    root_pipeline.with_remote_cargo_target_dir_override(stable_pool.clone());
            }
        }
        if entry.mode == SyncClosureMode::WorkspaceMetadata {
            root_pipeline = select_workspace_root(root_pipeline, root_overlay.is_some())
                .with_env_allowlist(effective_env_allowlist.clone());
        }
        if entry.is_primary {
            root_pipeline = root_pipeline
                .with_env_allowlist(effective_env_allowlist.clone())
                .with_cargo_profile_forwarding(forward_cargo_profile_settings)
                .with_disk_budget(execution_disk_budget)
                .with_cpu_slots(execution_cpu_slots)
                .with_memory_need(worker.memory)
                .with_room_hold(room_hold.as_ref().map(super::ssh::RoomHold::name))
                .with_overlay_pool(overlay_pool.clone())
                .with_test_thread_slots(worker.reserved_slots);
            // The primary root's pipeline runs the command, so the Layer 0
            // pack belongs here. Until bd-hoxgn it rode only on
            // workspace-metadata roots, which never execute anything.
            if !layer0_env.is_empty() {
                root_pipeline = root_pipeline.with_layer0_env(layer0_env.to_vec());
            }
            if let Some(overrides) = cargo_env_overrides.as_ref() {
                root_pipeline = root_pipeline.with_env_overrides(overrides.clone());
            }
            if let Some(name) = remote_cargo_target_dir_name_override.as_ref() {
                root_pipeline = root_pipeline.with_remote_cargo_target_dir_name(name.clone());
            }
            if let Some(stable_pool) = pooled_target_dir_override.as_ref() {
                root_pipeline =
                    root_pipeline.with_remote_cargo_target_dir_override(stable_pool.clone());
            }
        }
        if fresh_result_dirs {
            let protected = super::fresh_job_results::protected_upload_dirs(
                &normalized_invocation_root,
                result_dirs,
                &entry.local_root,
            )?;
            root_pipeline = root_pipeline.with_protected_job_result_dirs(&protected)?;
        }
        root_pipeline = apply_source_sync_integrity_policy(root_pipeline);
        if root_overlay.is_some()
            && durable_sources
            && source_pair_lock.is_some()
            && source_authority_lock.is_some()
            && pooled_target_dir_override.is_some()
        {
            // All roots share the already-granted target but receive distinct
            // repository slots. No archive cache exists in the source tree.
            root_pipeline = root_pipeline.with_clean_overlay_archive_cache(
                execution_disk_budget.map(|budget| budget.min_free_bytes),
            )?;
        }

        let prepared_source_root = if source_content_receipt {
            let mut prepared = if let Some(spec) = root_overlay {
                prepare_clean_overlay_source_content_root(root_index, entry, &root_pipeline, spec)
                    .await?
            } else {
                prepare_source_content_root(root_index, entry, &root_pipeline).await?
            };
            attach_coalesced_source_roots(
                &mut prepared,
                coalesced_source_roots.remove(&entry.local_root),
            )
            .await?;
            Some(prepared)
        } else {
            None
        };

        let authorities: Vec<_> = dependency_selection_authorities
            .iter()
            .filter(|(index, _)| *index == root_index)
            .map(|(_, authority)| authority)
            .collect();
        if !authorities.is_empty() {
            verify_selected_dependency_inputs(
                &worker_config,
                entry,
                &authorities,
                &root_pipeline,
                prepared_source_root
                    .as_ref()
                    .map(|root| root.selected_file_paths()),
            )
            .await?;
        }

        if entry.is_primary
            && let Some(plan) = &go_source_plan
        {
            let selected = go_source_files_for_transfer(
                &entry.local_root,
                &root_pipeline,
                prepared_source_root.as_ref(),
                root_overlay,
            )
            .await?;
            super::artifact_patterns::direct_compiler::verify_go_source_selection(
                plan,
                &entry.local_root,
                &selected,
                topology_policy,
            )?;
        }

        if let Some(spec) = root_overlay {
            reporter.verbose(&format!(
                "[RCH] clean-overlay transfer estimator bypassed for immutable base {}",
                spec.base_commit()
            ));
        } else if sync_only
            || exact_dependency_closure_sync
            || source_content_receipt
            || go_source_plan.is_some()
        {
            reporter.verbose(&format!(
                "[RCH] exact source sync required; bypassing transfer estimator for {}",
                entry.local_root.display()
            ));
        } else if let Some(skip_reason) = root_pipeline.should_skip_transfer(&worker_config).await {
            info!(
                "Transfer estimation indicates skip for {}: {} (worker {})",
                entry.local_root.display(),
                skip_reason,
                worker_config.id
            );
            reporter.verbose(&format!(
                "[RCH] skip transfer for {}: {}",
                entry.local_root.display(),
                skip_reason
            ));
            if entry.is_primary {
                // Primary root skip is fatal — cannot build without the main project.
                return Err(TransferError::TransferSkipped {
                    reason: skip_reason,
                }
                .into());
            }
            root_outcomes.push((
                entry.clone(),
                SyncRootOutcome::Skipped {
                    reason: skip_reason,
                },
            ));
            continue;
        }

        reporter.verbose(&format!(
            "[RCH] syncing dependency root {} to remote {}",
            entry.local_root.display(),
            entry.remote_root.as_str()
        ));
        if concurrent_uploads {
            // Finish local capture and pipeline construction before admitting
            // any receiver. In particular, receipt ordinals stay tied to the
            // selected closure, never to completion order.
            queued_uploads.push((entry.clone(), root_pipeline, prepared_source_root));
            continue;
        }
        let sync_attempt = if let Some(spec) = root_overlay {
            spec.verify_archive_attributes(&entry.local_root).await?;
            spec.verify_overlay_unchanged()?;
            let submodule_archives = spec
                .submodules
                .iter()
                .map(|submodule| (submodule.path.clone(), submodule.base_commit.clone()))
                .collect::<Vec<_>>();
            let base_materialization = match root_pipeline
                .materialize_git_archive(
                    &worker_config,
                    &entry.local_root,
                    spec.base_commit(),
                    &submodule_archives,
                    &spec.overlay_deletions,
                )
                .await
            {
                Ok(materialization) => materialization,
                Err(error) => {
                    if let Some(history) =
                        error.downcast_ref::<crate::transfer::TransferAttemptsExhausted>()
                    {
                        for attempt in &history.attempts {
                            reporter.verbose(&format!(
                                "[RCH] clean-overlay base transfer attempt {}/{} {} before remote Cargo execution: {}",
                                attempt.attempt,
                                attempt.max_attempts,
                                attempt.outcome,
                                attempt.detail
                            ));
                        }
                        if let Some(summary) = source_sync_terminal_summary(&history.attempts, true)
                        {
                            reporter.summary(&summary);
                        }
                    }
                    return Err(error.context(
                        "clean-overlay base transfer failed before remote Cargo execution",
                    ));
                }
            };
            for attempt in &base_materialization.attempts {
                reporter.verbose(&format!(
                    "[RCH] clean-overlay base transfer attempt {}/{} {} before remote Cargo execution: {}",
                    attempt.attempt, attempt.max_attempts, attempt.outcome, attempt.detail
                ));
            }
            let base_result = base_materialization.sync_result;
            spec.verify_archive_attributes(&entry.local_root).await?;
            let result = if spec.is_base_only() {
                base_result
            } else {
                let overlay_result = if sync_streaming {
                    root_pipeline
                        .sync_to_remote_streaming(&worker_config, |line| {
                            sync_progress_line(
                                upload_progress.as_mut(),
                                sync_heartbeat_state.as_ref(),
                                line,
                            );
                        })
                        .await?
                } else {
                    root_pipeline.sync_to_remote(&worker_config).await?
                };
                merge_sync_result(&base_result, &overlay_result)
            };
            spec.verify_overlay_unchanged()?;
            if source_pair_pool.is_some() {
                root_pipeline
                    .refresh_clean_overlay_source(
                        &worker_config,
                        &clean_overlay_freshness_identity(
                            clean_overlay.expect("root overlay has a selected closure"),
                        ),
                        overlay_remote_root.as_deref().context(
                            "clean-overlay freshness requires its owned retirement container",
                        )?,
                        Duration::from_millis(result.duration_ms),
                    )
                    .await?;
            }
            Ok(result)
        } else if sync_streaming {
            root_pipeline
                .sync_to_remote_streaming(&worker_config, |line| {
                    sync_progress_line(
                        upload_progress.as_mut(),
                        sync_heartbeat_state.as_ref(),
                        line,
                    );
                })
                .await
        } else {
            root_pipeline.sync_to_remote(&worker_config).await
        };
        match sync_attempt {
            Ok(root_sync_result) => {
                aggregate_sync_result = Some(match &aggregate_sync_result {
                    Some(existing) => merge_sync_result(existing, &root_sync_result),
                    None => root_sync_result,
                });
                if entry.is_primary {
                    primary_pipeline = Some(root_pipeline);
                }
                if let Some(prepared) = prepared_source_root {
                    prepared_source_roots.push(prepared);
                }
                root_outcomes.push((entry.clone(), SyncRootOutcome::Synced));
            }
            Err(e) => {
                if entry.is_primary
                    || durable_sources
                    || clean_overlay.is_some()
                    || exact_dependency_closure_sync
                    || source_content_receipt
                {
                    // Any failed owned transfer may still arrive remotely.
                    // Cancel and drain this token before another preparation;
                    // never continue into execution behind a late old writer.
                    if let Some(history) =
                        e.downcast_ref::<crate::transfer::TransferAttemptsExhausted>()
                    {
                        for attempt in &history.attempts {
                            reporter.verbose(&format!(
                                "[RCH] source sync attempt {}/{} {} before remote Cargo execution: {}",
                                attempt.attempt,
                                attempt.max_attempts,
                                attempt.outcome,
                                attempt.detail
                            ));
                        }
                        if let Some(summary) =
                            source_sync_terminal_summary(&history.attempts, false)
                        {
                            reporter.summary(&summary);
                        }
                    } else {
                        reporter.summary(&format!(
                            "[RCH] source sync failed before remote Cargo execution; remote Cargo was not started: {e}"
                        ));
                    }
                    if can_report_convergence
                        && let (Some(bid), Some(wrapper)) = (build_id, local_wrapper_id)
                    {
                        let observed: Vec<String> = root_outcomes
                            .iter()
                            .filter(|(_, o)| matches!(o, SyncRootOutcome::Synced))
                            .map(|(re, _)| {
                                rch_common::normalize_convergence_repo_path(
                                    &re.local_root.to_string_lossy(),
                                )
                            })
                            .collect();
                        let obs_set: std::collections::BTreeSet<&str> =
                            observed.iter().map(String::as_str).collect();
                        let missing: Vec<String> = convergence_required_repos
                            .iter()
                            .filter(|r| !obs_set.contains(r.as_str()))
                            .cloned()
                            .collect();
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as i64)
                            .unwrap_or_default();
                        let observation = rch_common::RepoConvergenceObservationRequest {
                            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
                            worker_id: worker_config.id.to_string(),
                            build_id: bid,
                            local_wrapper_id: wrapper.to_string(),
                            daemon_incarnation: None,
                            namespace: convergence_namespace.clone(),
                            closure_key: convergence_closure_key.clone(),
                            closure_version: convergence_closure_version.clone(),
                            required_repos: convergence_required_repos.clone(),
                            synced_count: observed.len() as u32,
                            failed_count: missing.len() as u32,
                            skipped_count: 0,
                            duration_ms: aggregate_sync_result
                                .as_ref()
                                .map_or(0, |r| r.duration_ms),
                            failure: Some(format!("source sync failed: {e}")),
                            observed_repos: observed,
                            missing_repos: missing,
                            observed_at_unix_ms: now_ms,
                            report_seq: 2,
                        };
                        let _ = super::daemon_ipc::report_repo_convergence_observation(
                            socket_path,
                            &observation,
                        )
                        .await;
                    }
                    return Err(e);
                }
                // Dependency root failure is non-fatal (fail-open for deps).
                warn!(
                    "Dependency root sync failed for {} (non-fatal): {}",
                    entry.local_root.display(),
                    e
                );
                reporter.verbose(&format!(
                    "[RCH] dependency root sync failed (fail-open): {} — {}",
                    entry.local_root.display(),
                    e
                ));
                root_outcomes.push((
                    entry.clone(),
                    SyncRootOutcome::Failed {
                        error: e.to_string(),
                    },
                ));
            }
        }
    }

    if !queued_uploads.is_empty() {
        let identity = source_identity.context("concurrent uploads require their source grant")?;
        let roots: Vec<_> = queued_uploads
            .iter()
            .map(|(entry, _, _)| entry.remote_root.clone())
            .collect();
        reporter.verbose(&format!(
            "[RCH] syncing {} exact source roots with at most {} independent receivers",
            roots.len(),
            MAX_CONCURRENT_SOURCE_UPLOADS
        ));
        let upload_started = std::time::Instant::now();
        let results = {
            // The callback holds this mutex only while rendering one line;
            // no lock guard crosses an await or hides heartbeat progress.
            let progress = Mutex::new(&mut upload_progress);
            run_bounded_source_uploads(&roots, MAX_CONCURRENT_SOURCE_UPLOADS, |index| {
                let pipeline = &queued_uploads[index].1;
                let progress = &progress;
                let heartbeat = sync_heartbeat_state.as_ref();
                let worker = &worker_config;
                async move {
                    pipeline
                        .sync_to_remote_concurrent(worker, identity, |line| {
                            let mut progress = progress
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            sync_progress_line(progress.as_mut(), heartbeat, line);
                        })
                        .await
                }
            })
            .await
        };
        let duration_ms = u64::try_from(upload_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut errors = Vec::new();
        let mut completed = Vec::with_capacity(results.len());
        for (index, result) in results {
            match result {
                Ok(result) => completed.push((index, result)),
                Err(error) => {
                    reporter.summary(&format!(
                        "[RCH] source sync failed for {} before remote Cargo execution; remote Cargo was not started: {error:#}",
                        queued_uploads[index].0.local_root.display()
                    ));
                    errors.push(error);
                }
            }
        }
        if let Some(error) = combine_source_upload_errors(errors, worker_config.id.as_str()) {
            // run_bounded_source_uploads has drained every admitted transfer.
            // Only now may the outer recovery path cancel this grant and
            // establish that no late receiver can race another preparation.
            if can_report_convergence
                && let (Some(bid), Some(wrapper)) = (build_id, local_wrapper_id)
            {
                let mut observed: Vec<String> = root_outcomes
                    .iter()
                    .filter(|(_, o)| matches!(o, SyncRootOutcome::Synced))
                    .map(|(re, _)| {
                        rch_common::normalize_convergence_repo_path(
                            &re.local_root.to_string_lossy(),
                        )
                    })
                    .collect();
                for (index, _) in &completed {
                    observed.push(rch_common::normalize_convergence_repo_path(
                        &queued_uploads[*index].0.local_root.to_string_lossy(),
                    ));
                }
                observed.sort();
                observed.dedup();
                let obs_set: std::collections::BTreeSet<&str> =
                    observed.iter().map(String::as_str).collect();
                let missing: Vec<String> = convergence_required_repos
                    .iter()
                    .filter(|r| !obs_set.contains(r.as_str()))
                    .cloned()
                    .collect();
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or_default();
                let observation = rch_common::RepoConvergenceObservationRequest {
                    schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
                    worker_id: worker_config.id.to_string(),
                    build_id: bid,
                    local_wrapper_id: wrapper.to_string(),
                    daemon_incarnation: None,
                    namespace: convergence_namespace.clone(),
                    closure_key: convergence_closure_key.clone(),
                    closure_version: convergence_closure_version.clone(),
                    required_repos: convergence_required_repos.clone(),
                    synced_count: observed.len() as u32,
                    failed_count: missing.len() as u32,
                    skipped_count: 0,
                    duration_ms,
                    failure: Some(format!("concurrent source sync failed: {error}")),
                    observed_repos: observed,
                    missing_repos: missing,
                    observed_at_unix_ms: now_ms,
                    report_seq: 2,
                };
                let _ = super::daemon_ipc::report_repo_convergence_observation(
                    socket_path,
                    &observation,
                )
                .await;
            }
            return Err(error);
        }
        anyhow::ensure!(
            completed.len() == queued_uploads.len(),
            "source upload scheduler returned an incomplete closure"
        );
        for ((entry, pipeline, prepared), (_, result)) in queued_uploads.into_iter().zip(completed)
        {
            aggregate_sync_result = Some(match &aggregate_sync_result {
                Some(existing) => merge_sync_result(existing, &result),
                None => result,
            });
            if entry.is_primary {
                primary_pipeline = Some(pipeline);
            }
            if let Some(prepared) = prepared {
                prepared_source_roots.push(prepared);
            }
            root_outcomes.push((entry, SyncRootOutcome::Synced));
        }
        if let Some(result) = &mut aggregate_sync_result {
            // Summing receiver durations would overstate the elapsed sync
            // phase once independent roots overlap.
            result.duration_ms = duration_ms;
        }
    }

    // Measure the gap directly. Transfer statistics can aggregate concurrent
    // roots and do not account for every step in the upload loop.
    let uploads_finished = Instant::now();
    // Emit structured partial-sync diagnostics when any dependency roots had issues.
    let failed_count = root_outcomes
        .iter()
        .filter(|(_, o)| !matches!(o, SyncRootOutcome::Synced))
        .count();
    crate::transfer::upload_evidence::synced(root_outcomes.len() - failed_count);
    if failed_count > 0 {
        warn!(
            "Partial sync: {}/{} closure roots had issues",
            failed_count,
            sync_plan.len()
        );
        for (entry, outcome) in &root_outcomes {
            match outcome {
                SyncRootOutcome::Synced => {}
                SyncRootOutcome::Skipped { reason } => {
                    info!(
                        "  dependency root skipped: {} — {}",
                        entry.local_root.display(),
                        reason
                    );
                }
                SyncRootOutcome::Failed { error } => {
                    info!(
                        "  dependency root failed: {} — {}",
                        entry.local_root.display(),
                        error
                    );
                }
            }
        }
    }
    let sync_result = aggregate_sync_result
        .ok_or_else(|| anyhow::anyhow!("dependency sync produced no transfer result"))?;
    let convergence_ctx = if can_report_convergence
        && let (Some(bid), Some(wrapper)) = (build_id, local_wrapper_id)
    {
        Some(ConvergenceBuildContext {
            socket_path,
            worker_id: worker_config.id.as_str(),
            build_id: bid,
            local_wrapper_id: wrapper,
            namespace: &convergence_namespace,
            closure_key: &convergence_closure_key,
            closure_version: &convergence_closure_version,
            required_repos: &convergence_required_repos,
        })
    } else {
        None
    };
    if let Some(mut session) = source_sync_session.take() {
        let report = match completed_source_sync_report(&sync_plan, &root_outcomes) {
            Ok(report) => report,
            Err(err) => {
                if let Some(ctx) = convergence_ctx.as_ref() {
                    emit_sync_plan_convergence_observation(
                        ctx,
                        &root_outcomes,
                        sync_result.duration_ms,
                        Some(&err.to_string()),
                    )
                    .await;
                }
                return Err(err);
            }
        };
        if exact_dependency_closure_sync
            && let Err(err) = verify_uploaded_cargo_closure(
                &worker_config,
                &root_outcomes,
                &raw_sync_roots,
                explicit_manifest_root.is_some(),
                topology_policy,
                reporter,
                source_identity,
            )
            .await
        {
            if let Some(ctx) = convergence_ctx.as_ref() {
                emit_sync_plan_convergence_observation(
                    ctx,
                    &root_outcomes,
                    sync_result.duration_ms,
                    Some(&err.to_string()),
                )
                .await;
            }
            return Err(err);
        }
        if let Some(ctx) = convergence_ctx.as_ref() {
            emit_sync_plan_convergence_observation(
                ctx,
                &root_outcomes,
                sync_result.duration_ms,
                None,
            )
            .await;
        }
        source_authority_lock
            .as_mut()
            .context("source-only preparation lost its admitted source grant")?
            .ensure_held()?;
        // Every upload has settled. Persist that distinct operation boundary
        // BEFORE release: recovery can finish the exact existing grant even
        // if the release reply or local checkpoint is lost.
        session.source_sync_uploaded(&report)?;
        source_authority_lock
            .take()
            .context("source-only preparation lost its admitted source grant")?
            .release()
            .await?;
        session.sources_released()?;
        session.returned(0)?;
        session.retired()?;
        if let Some(progress) = &mut upload_progress {
            progress.apply_summary(sync_result.bytes_transferred, sync_result.files_transferred);
            progress.finish();
        }
        if let Some(loop_ref) = heartbeat_loop.take() {
            // The daemon must never infer compiler execution from this job.
            loop_ref
                .finish(
                    BuildHeartbeatPhase::SyncUp,
                    Some("source_sync_complete".into()),
                )
                .await;
        }
        return Ok(RemoteExecutionResult {
            supervisor_wait: None,
            worker_timing: None,
            deadline_triggered: false,
            exit_code: 0,
            collection_failure: None,
            stderr: String::new(),
            duration_ms: 0,
            timing: CommandTimingBreakdown {
                pre_sync: Some(pre_sync),
                sync_up: Some(Duration::from_millis(sync_result.duration_ms)),
                ..Default::default()
            },
            transfer: transfer_counts(&sync_result, None, &[]),
            result_dirs: Vec::new(),
            disk_roots: mutable_source_authority_roots,
            disk_peak_output_bytes: None,
            disk_raised_growth_bytes: None,
            disk_observation: None,
            largest_process_bytes: None,
            build_memory_bytes: None,
            cargo_stdout: None,
            source_sync: Some(report),
        });
    }
    let pipeline = primary_pipeline.ok_or_else(|| {
        anyhow::anyhow!(
            "dependency sync did not include primary project root {}",
            normalized_project_root.display()
        )
    })?;
    let pipeline =
        if clean_overlay.is_some() || normalized_project_root != normalized_invocation_root {
            invocation_execution_pipeline(
                pipeline,
                &normalized_invocation_root,
                &remote_invocation_root,
            )
        } else {
            pipeline
        };
    let pipeline = pipeline.with_cargo_disk_cache(command, &worker_config.id);
    let pipeline = if let Some(base) = selected_managed_cargo_cache_base(
        worker,
        &transfer_config,
        topology_policy,
        clean_overlay.is_some() || source_content_receipt,
    ) {
        pipeline.with_cargo_disk_cache_base(base)?
    } else {
        pipeline
    };
    let owned_command = if owned_source_content_pair {
        Some(validate_owned_source_content_closure(
            &prepared_source_roots,
            overlay_remote_root
                .as_deref()
                .context("missing owned source container")?,
            &normalized_project_root,
            explicit_manifest_root.as_deref(),
            command,
            topology_policy,
        )?)
    } else {
        None
    };
    let owned_freshness_identity = owned_source_content_pair
        .then(|| owned_source_content_freshness_identity(&prepared_source_roots))
        .transpose()?;
    let managed_target = (clean_overlay_cargo || owned_source_content_pair)
        .then(|| pipeline.remote_cargo_target_dir());
    let command_plan = super::cargo_target_dir::ManagedCargoCommand::new(
        owned_command.as_deref().unwrap_or(command),
        managed_target.as_deref(),
    )?;
    // Capture output semantics BEFORE build-dir binding and source stamping.
    // Both inject quoted Cargo configuration, which is deliberately outside
    // the classifier's publication grammar. They must not widen archive-only
    // delivery or disable its zero-archive gate (#86, bd-3kskq).
    let policy_command = if owned_source_content_pair {
        caller_command
    } else {
        command_plan.policy_command()
    };
    let owned_target_command = if owned_source_content_pair {
        Some(super::cargo_target_dir::bind_owned_cargo_target_dir(
            command_plan.execution_command(),
            managed_target
                .as_deref()
                .context("owned Cargo has no granted target")?,
        )?)
    } else {
        None
    };
    let command = owned_target_command
        .as_deref()
        .unwrap_or_else(|| command_plan.execution_command());
    let target_bound_command = forwarded_cargo_target_dir
        .as_ref()
        .map(|_| {
            super::cargo_target_dir::bind_remote_cargo_target_environment(
                command,
                &pipeline.remote_cargo_target_dir(),
            )
        })
        .transpose()?;
    let command = target_bound_command.as_deref().unwrap_or(command);
    let mut recovery_session =
        if !worker_is_windows && !super::ssh::should_skip_remote_preflight(&worker_config) {
            durable_lease
                .map(|writer| {
                    recovery::RecoverySession::prepare(
                        writer,
                        &worker_config,
                        &pipeline,
                        mutable_source_authority_roots.clone(),
                        source_pair_lock
                            .as_ref()
                            .and_then(|lock| lock.pair_token())
                            .map(|token| {
                                (
                                    overlay_remote_root.clone().expect("paired root"),
                                    token.to_owned(),
                                )
                            }),
                        overlay_remote_root.clone(),
                        retained_source_root.clone(),
                        transfer_config.clone(),
                        normalized_invocation_root.clone(),
                        forwarded_cargo_target_dir.as_deref(),
                        kind,
                        policy_command,
                        result_dirs,
                        recovery_identity.clone(),
                    )
                })
                .transpose()?
        } else {
            None
        };
    if let Some(destination) = result_destination {
        recovery_session
            .as_mut()
            .context("--result-dest requires guarded, recoverable result publication")?
            .set_result_destination(destination)?;
    }
    if let Some(request) = &fresh_results_request {
        recovery_session
            .as_mut()
            .context("fresh results lost their durable preparation owner")?
            .require_fresh_job_results(request)?;
    }
    if let Some(environment) = go_build_environment.as_ref() {
        let session = recovery_session
            .as_mut()
            .context("Go output delivery has no admitted recovery session")?;
        session.require_go_outputs(environment.output_contract())?;
        if let Some(capture) = environment.coverage_capture() {
            session.require_go_coverage(capture)?;
        }
    }
    if let Some(compilation) = go_compilation_only {
        recovery_session
            .as_mut()
            .context("Go compilation-only execution has no admitted recovery session")?
            .require_go_compilation_only(compilation.clone())?;
    }
    if kind == Some(CompilationKind::Rustc)
        && let Some(session) = recovery_session.as_mut()
        && let Some(discovery) =
            super::artifact_patterns::direct_compiler::RustcOutputDiscovery::for_command(
                policy_command,
            )
    {
        let names = pipeline
            .discover_compiler_outputs(&worker_config, discovery.query(), toolchain)
            .await?;
        session.require_native_outputs(discovery.resolve(&names)?)?;
    }
    if let Some(session) = recovery_session.as_mut()
        && let Some(discovery) =
            super::artifact_patterns::direct_compiler::NativeOutputDiscovery::for_command(
                kind,
                policy_command,
            )
    {
        let target = pipeline
            .discover_compiler_outputs(&worker_config, discovery.query(), toolchain)
            .await?;
        if let Some(contract) = discovery.resolve(&target)? {
            session.require_native_outputs(contract)?;
        }
    }
    if let Some(session) = recovery_session.as_mut() {
        session.keep_edits_to(returning_sources)?;
    }
    let mut pipeline = match recovery_session.as_ref() {
        Some(session) => session.completion_pipeline(pipeline),
        None => pipeline,
    };
    // Only the durable POSIX path can retain complete, identity-bound Cargo
    // records across a wrapper disconnect. Validate the caller's original
    // command before adding the execution-only JSON option to a managed one.
    if reporter.cargo_json_stdout
        && let Some(session) = recovery_session.as_mut()
    {
        session.capture_for_caller_json(kind, policy_command)?;
    }
    let cargo_output_capture = recovery_session
        .as_ref()
        .and_then(recovery::RecoverySession::cargo_output_capture)
        .cloned();
    if reporter.cargo_json_stdout {
        anyhow::ensure!(
            cargo_output_capture
                .as_ref()
                .is_some_and(CargoOutputCapture::caller_json_supported),
            "caller Cargo JSON lost its admitted named-output capture"
        );
    }
    let captured_command = cargo_output_capture
        .as_ref()
        .map(|capture| capture.execution_command(command));
    let command = captured_command.as_deref().unwrap_or(command);
    info!(
        "Sync complete: {} files, {} bytes in {}ms",
        sync_result.files_transferred, sync_result.bytes_transferred, sync_result.duration_ms
    );
    // Opportunistically reclaim *abandoned* per-job target dirs for this project
    // on the chosen worker. Only siblings with no file activity past the threshold
    // are removed, so any dir still in active use is preserved and this never races
    // a concurrent build on the same project. The heavy removal is detached on the
    // worker (a backgrounded rm); only a quick SSH dispatch is awaited here.
    // Best-effort; gated to the forwarded-CARGO_TARGET_DIR mode that makes per-job dirs.
    if clean_overlay.is_none() && !owned_source_content_pair && forwarded_cargo_target_dir.is_some()
    {
        // Cheap, current-project-only reap: only this build's own repo dir is
        // swept for abandoned sibling per-job dirs. The durable cross-project
        // GC (every repo under the worker's sync-root) now runs OFF this
        // per-dispatch path in the background daemon sweep
        // (`rchd::stale_target_reap`), so this stays a single `cd` + glob loop.
        pipeline
            .reap_stale_sibling_per_job_target_dirs(&worker_config, stale_target_reap_idle_hours())
            .await;
    }
    reporter.verbose(&format!(
        "[RCH] sync done: {} files, {} bytes in {}ms",
        sync_result.files_transferred, sync_result.bytes_transferred, sync_result.duration_ms
    ));
    if let Some(progress) = &mut upload_progress {
        progress.apply_summary(sync_result.bytes_transferred, sync_result.files_transferred);
        progress.finish();
    }
    if let Some(loop_ref) = heartbeat_loop.as_ref() {
        loop_ref.update_phase(
            BuildHeartbeatPhase::Execute,
            Some("remote_exec_start".to_string()),
        );
        loop_ref.flush().await;
    }

    if exact_dependency_closure_sync
        && let Err(err) = verify_uploaded_cargo_closure(
            &worker_config,
            &root_outcomes,
            &raw_sync_roots,
            explicit_manifest_root.is_some(),
            topology_policy,
            reporter,
            source_identity,
        )
        .await
    {
        if let Some(ctx) = convergence_ctx.as_ref() {
            emit_sync_plan_convergence_observation(
                ctx,
                &root_outcomes,
                sync_result.duration_ms,
                Some(&err.to_string()),
            )
            .await;
        }
        return Err(err);
    }
    if let Some(ctx) = convergence_ctx.as_ref() {
        emit_sync_plan_convergence_observation(ctx, &root_outcomes, sync_result.duration_ms, None)
            .await;
    }

    let dependency_request = source_content_build_id
        .map(|build_id| {
            prepare_dependency_request(
                &prepared_source_roots,
                &pipeline.remote_path(),
                kind,
                build_id,
                &recovery_identity,
                source_identity.unwrap_or_default(),
                caller_command,
            )
        })
        .transpose()?
        .flatten();
    if let Some(request) = dependency_request.as_ref() {
        recovery_session
            .as_mut()
            .context("qualified dependency preparation requires durable recovery ownership")?
            .require_prepared_dependencies(request)?;
        let timeout = rch_common::timing::scale_duration(Duration::from_secs(180));
        let script = pipeline.inspect_prepared_dependencies_script(request, timeout)?;
        let output = super::ssh::run_offload_ssh_command_with_stdin(
            &worker_config,
            "sh -s",
            script.as_bytes(),
            timeout,
        )
        .await?;
        anyhow::ensure!(
            output.status.success(),
            "retained dependency verification failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let state: Option<rch_common::prepared_dependencies::PreparedDependencyState> =
            serde_json::from_slice(&output.stdout)
                .context("worker returned an invalid retained dependency inventory")?;
        if let Some(state) = state.as_ref() {
            attach_prepared_state(&mut prepared_source_roots, request, state).await?;
        }
    }

    if source_content_build_id.is_some() {
        if prepared_source_roots.len() != sync_plan.len() {
            anyhow::bail!(
                "source-content proof prepared {} of {} planned roots",
                prepared_source_roots.len(),
                sync_plan.len()
            );
        }
        // Admission check immediately before Cargo opens the isolated source
        // tree. The same roots are verified again after Cargo exits, and only
        // then is the single receipt emitted.
        if owned_source_content_pair {
            source_authority_lock
                .as_mut()
                .context("owned source freshness requires its full source grant")?
                .ensure_held()?;
            source_pair_lock
                .as_mut()
                .context("owned source freshness requires its source/target pair")?
                .ensure_held()?;
            verify_owned_source_content_roots(
                &worker_config,
                &prepared_source_roots,
                source_identity,
                false,
            )
            .await?;
            let source_container = overlay_remote_root
                .as_deref()
                .context("owned source freshness has no source container")?;
            let control = source_freshness_control
                .as_deref()
                .context("owned source freshness has no granted metadata directory")?;
            // One ledger covers the whole materialized closure. Refreshing
            // metadata ancestors and their descendants separately can assign
            // conflicting timestamps to the same source file.
            pipeline
                .clone()
                .with_remote_path_override(source_container.to_owned())
                .refresh_owned_source_closure(
                    &worker_config,
                    owned_freshness_identity
                        .as_deref()
                        .context("owned source freshness has no captured identity")?,
                    source_container,
                    control,
                    &recovery_identity,
                    Duration::from_millis(sync_result.duration_ms),
                )
                .await?;
            verify_owned_source_content_roots(
                &worker_config,
                &prepared_source_roots,
                source_identity,
                true,
            )
            .await?;
        } else {
            verify_source_content_roots(&worker_config, &prepared_source_roots, source_identity)
                .await?;
        }
    }
    if let Some(request) = dependency_request.as_ref() {
        reporter.verbose("[RCH] preparing and verifying frozen Node dependencies");
        let (phase, timeout) = pipeline.dependency_preparation_phase()?;
        let script = phase.install_prepared_dependencies_script(request, timeout)?;
        let started = std::time::Instant::now();
        let output = super::ssh::run_offload_ssh_command_with_stdin(
            &worker_config,
            "sh -s",
            script.as_bytes(),
            timeout,
        )
        .await
        .context(crate::transfer::RemoteExecutionUnconfirmed)?;
        let mut result = rch_common::CommandResult {
            exit_code: output
                .status
                .code()
                .context(crate::transfer::RemoteExecutionUnconfirmed)?,
            stdout: String::from_utf8(output.stdout)
                .context("dependency attestation is not UTF-8")?,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        // The complete phase receipt is outside the bounded SSH preview. It
        // cannot be confused with the workload's independently named receipt.
        if let Some(receipt) = phase.read_remote_disk_receipt(&worker_config).await? {
            result.stderr.push_str(&receipt);
        }
        let growth_bytes = phase.confirm_dependency_preparation(&result)?;
        let attestation: rch_common::prepared_dependencies::PreparedDependencyAttestation =
            serde_json::from_str(&result.stdout)
                .context("worker returned an invalid completed dependency attestation")?;
        attach_prepared_attestation(&mut prepared_source_roots, request, &attestation).await?;
        // This barrier detects installer writes anywhere in the source root,
        // including unselected configuration outside the admitted runtime set.
        verify_source_content_roots(&worker_config, &prepared_source_roots, source_identity)
            .await?;
        pipeline.accept_prepared_dependencies(request, &attestation, growth_bytes)?;
        recovery_session
            .as_mut()
            .context("prepared dependencies lost their recovery owner")?
            .accept_prepared_dependencies(request, &attestation)?;
    }
    if let Some(lock) = source_authority_lock.as_mut() {
        lock.ensure_held()?;
    }
    if let Some(lock) = source_pair_lock.as_mut() {
        lock.ensure_held()?;
    }

    let fresh_receipt = if let Some(request) = &fresh_results_request {
        source_authority_lock
            .as_mut()
            .context("fresh results require an exclusive source-authority grant")?
            .ensure_held()?;
        // Recheck the caller's source index after upload: a newly tracked
        // result subtree cannot become authority to move source on the worker.
        super::fresh_job_results::validate_local_sources(&normalized_invocation_root, result_dirs)
            .await?;
        reporter.verbose(&format!(
            "[RCH] preparing fresh job outputs; prior directories retained at {}",
            request.retention_root
        ));
        let receipt = super::fresh_job_results::prepare(
            &worker_config,
            request,
            source_identity.context("fresh results have no source activity identity")?,
        )
        .await?;
        recovery_session
            .as_mut()
            .context("fresh results lost their durable preparation owner")?
            .accept_fresh_job_results(&receipt)?;
        source_authority_lock
            .as_mut()
            .context("fresh results lost their source-authority holder")?
            .ensure_held()?;
        Some(receipt)
    } else {
        None
    };

    let stamped_command = if let Some(before) = build_source_before.as_deref() {
        let after = capture_build_source_stamp(dependency_entry_root, clean_overlay).await;
        let stamp = reconcile_build_source_stamps(before, &after);
        Some(super::cargo_target_dir::bind_build_source_stamp(
            command, &stamp,
        )?)
    } else {
        None
    };
    // Only execution consumes the stamp. `policy_command` still names the
    // original contract already persisted in the recovery recipe above.
    let command = stamped_command.as_deref().unwrap_or(command);
    let guarded_go_command = if let Some(environment) = go_build_environment.as_ref() {
        let runtime = pipeline
            .managed_go_runtime_environment()
            .context("Go execution lost its granted runtime environment")?;
        Some(
            super::artifact_patterns::direct_compiler::go_build_execution_command(
                command,
                environment,
                Some(&runtime),
            )
            .context("Go build lost its validated file output contract")?,
        )
    } else if let Some(plan) = &go_source_plan {
        let runtime = pipeline
            .managed_go_runtime_environment()
            .context("Go source closure lost its granted runtime environment")?;
        Some(
            super::artifact_patterns::direct_compiler::go_source_execution_command(
                command,
                &normalized_invocation_root,
                &normalized_project_root,
                plan,
                &runtime,
            )?,
        )
    } else {
        None
    };
    let command = guarded_go_command.as_deref().unwrap_or(command);
    let command = bounded_native_command.as_deref().unwrap_or(command);

    // Step 2: Execute command remotely with streaming output
    // Mask sensitive data (API keys, tokens, passwords) before logging
    let masked_command = mask_sensitive_command(command);
    info!("Executing command remotely: {}", masked_command);
    reporter.verbose(&format!("[RCH] exec start: {}", masked_command));

    // Capture stderr for toolchain failure detection
    //
    // `std::env::set_var` is unsafe in Rust 2024, but reading env is fine. For streaming,
    // we need shared mutable state across stdout/stderr callbacks; use `Rc<RefCell<_>>`
    // to avoid borrow-checker conflicts between the two closures.
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    let stderr_capture_cell = Rc::new(RefCell::new(String::new()));
    let deadline_triggered = Rc::new(Cell::new(false));
    let launch_unconfirmed = Rc::new(Cell::new(false));
    let disk_failure = Rc::new(RefCell::new(None));
    let disk_guardian = Rc::new(RefCell::new(None));
    let cpu_failure = Rc::new(RefCell::new(None));
    let cpu_failure_conflict = Rc::new(Cell::new(false));
    let disk_usage = Rc::new(RefCell::new(DiskUsageCapture::default()));

    // Only kinds without a report of their own: the display draws over the
    // terminal that a test or benchmark report is printed on.
    let use_compile_progress = progress_enabled
        && matches!(
            kind,
            Some(
                CompilationKind::CargoBuild
                    | CompilationKind::CargoCheck
                    | CompilationKind::CargoClippy
                    | CompilationKind::CargoDoc
            )
        );
    let ui_state = Rc::new(RefCell::new(CompileUiState::new(if use_compile_progress {
        Some(CompilationProgress::new(
            output_ctx,
            worker_config.id.as_str().to_string(),
            reporter.visibility == OutputVisibility::None,
        ))
    } else {
        None
    })));

    // Add per-worker CARGO_HOME isolation to prevent cache lock contention
    let guarded_command = if owned_source_content_pair {
        Some(guard_owned_source_content_cargo_config(
            command,
            &prepared_source_roots,
        )?)
    } else {
        clean_overlay_cargo
            .then(|| {
                super::cargo_target_dir::guard_clean_overlay_cargo_config(
                    command,
                    &primary_remote_source_root,
                )
            })
            .transpose()?
    };
    // The declared targets only decide whether the exact release of a floating
    // channel is complete, so an unreadable toolchain file declares none.
    let declared_targets = if toolchain.is_some_and(|tc| tc.release.is_some()) {
        crate::toolchain::detect_declared_targets(&normalized_invocation_root).unwrap_or_default()
    } else {
        Vec::new()
    };
    let launched_command = launch_command(
        &pipeline,
        command,
        guarded_command.as_deref(),
        build_source_aliases.as_ref(),
        &worker_config.id,
        toolchain,
        &declared_targets,
    );

    let command_with_telemetry = wrap_command_with_telemetry(&launched_command, &worker_config.id);
    let ui_state_stdout = Rc::clone(&ui_state);
    let ui_state_stderr = Rc::clone(&ui_state);
    let stderr_capture_stderr = Rc::clone(&stderr_capture_cell);
    let deadline_triggered_stderr = Rc::clone(&deadline_triggered);
    let launch_unconfirmed_stderr = Rc::clone(&launch_unconfirmed);
    let disk_failure_stderr = Rc::clone(&disk_failure);
    let disk_guardian_stderr = Rc::clone(&disk_guardian);
    let cpu_failure_stderr = Rc::clone(&cpu_failure);
    let cpu_failure_conflict_stderr = Rc::clone(&cpu_failure_conflict);
    let disk_usage_stderr = Rc::clone(&disk_usage);
    let deadline_pipeline = pipeline.clone();
    let process_setup_marker = pipeline.remote_process_setup_marker();
    let heartbeat_state_stdout = heartbeat_loop
        .as_ref()
        .map(BuildHeartbeatLoop::shared_state);
    let heartbeat_state_stderr = heartbeat_loop
        .as_ref()
        .map(BuildHeartbeatLoop::shared_state);
    let mut suppress_telemetry = false;
    let defer_cargo_stdout = reporter.cargo_json_stdout;
    let program_stdout = reporter.program_stdout;
    let mut stdout_open = true;
    let go_coverage_stderr = go_build_environment
        .as_ref()
        .and_then(|environment| environment.coverage_capture());

    // Dependency preparation can reduce the disk budget. Bind the filter
    // to the same final reservation the live stderr callback will validate.
    if defer_cargo_stdout {
        recovery_session
            .as_mut()
            .context("caller Cargo JSON has no admitted recovery session")?
            .request_caller_json(
                &pipeline,
                Path::new(&primary_remote_source_root),
                &normalized_project_root,
                super::artifact_patterns::cargo_bins::caller_packages(kind, caller_command)?,
            )?;
    }
    pipeline.ensure_prepared_execution_time()?;
    if let Some(session) = recovery_session.as_mut() {
        session.verify_publication_suitability().await?;
        session.starting_execution()?;
    }
    let test_evidence =
        is_test_kind(kind).then(|| Rc::new(RefCell::new(TestRunEvidence::default())));
    let test_stdout = test_evidence.clone();
    let test_stderr = test_evidence.clone();
    let pre_exec = uploads_finished.elapsed();
    // Heap-pinned: the streaming execution future is large (bd-uz82c).
    let result = Box::pin(pipeline.execute_remote_streaming(
        &worker_config,
        &command_with_telemetry,
        toolchain,
        move |line| {
            if suppress_telemetry {
                return;
            }
            // The marker shares a line with the end of the program's output
            // when that has no final newline.
            let line = match line
                .trim_end_matches(['\r', '\n'])
                .strip_suffix(PIGGYBACK_MARKER)
            {
                Some(output) => {
                    suppress_telemetry = true;
                    if output.is_empty() {
                        return;
                    }
                    output
                }
                None => line,
            };
            if let Some(evidence) = &test_stdout {
                evidence.borrow_mut().observe(kind, line);
            }
            if let Some(state) = heartbeat_state_stdout.as_ref() {
                mark_heartbeat_progress(state);
            }
            // Do not publish worker paths or a successful terminal record
            // before delivery. The complete supervisor log supplies stdout
            // later; the streamer's bounded preview is not artifact authority.
            if defer_cargo_stdout {
                return;
            }
            if cargo_output_capture
                .as_ref()
                .is_some_and(|capture| capture.suppress_stdout_line(line))
            {
                return;
            }

            let mut state = ui_state_stdout.borrow_mut();
            if let Some(progress) = state.progress.as_mut() {
                progress.update_from_line(line);
            }
            if program_stdout {
                stdout_open = stdout_open && HookReporter::stream_stdout(line);
            } else if state.progress.is_none() {
                HookReporter::stream_stderr(line);
            } else if !state.output_truncated {
                const MAX_OUTPUT_BYTES: usize = 256 * 1024;
                if state.output.len() + line.len() <= MAX_OUTPUT_BYTES {
                    state.output.push_str(line);
                } else {
                    state.output_truncated = true;
                }
            }
        },
        move |line| {
            // Capture the attempt-bound control receipts before any bounded
            // output/UI buffer can discard a late disk failure.
            if deadline_pipeline.is_cpu_budget_marker(line)
                && deadline_pipeline.parse_cpu_budget_marker(line).is_none()
            {
                cpu_failure_conflict_stderr.set(true);
                ui_state_stderr.borrow_mut().capture_stderr(
                    line,
                    &mut stderr_capture_stderr.borrow_mut(),
                    true,
                    HookReporter::stream_stderr,
                );
                return;
            }
            if let Some(failure) = capture_cpu_budget_diagnostic(
                &deadline_pipeline,
                line,
                &mut ui_state_stderr.borrow_mut(),
                &mut stderr_capture_stderr.borrow_mut(),
                HookReporter::stream_stderr,
            ) {
                let mut captured = cpu_failure_stderr.borrow_mut();
                if captured
                    .as_ref()
                    .is_some_and(|previous| previous != &failure)
                {
                    cpu_failure_conflict_stderr.set(true);
                }
                *captured = Some(failure);
                return;
            }
            if let Some(event) = capture_disk_guardian_diagnostic(
                &deadline_pipeline,
                line,
                &mut ui_state_stderr.borrow_mut(),
                &mut stderr_capture_stderr.borrow_mut(),
                HookReporter::stream_stderr,
            ) {
                *disk_guardian_stderr.borrow_mut() = Some(event);
                return;
            }
            if let Some(failure) = capture_disk_budget_diagnostic(
                &deadline_pipeline,
                line,
                &mut ui_state_stderr.borrow_mut(),
                &mut stderr_capture_stderr.borrow_mut(),
                HookReporter::stream_stderr,
            ) {
                *disk_failure_stderr.borrow_mut() = Some(failure);
                return;
            }
            if disk_usage_stderr
                .borrow_mut()
                .capture(&deadline_pipeline, line)
            {
                return;
            }
            if deadline_pipeline.is_deadline_marker(line) {
                deadline_triggered_stderr.set(true);
                return;
            }
            if line.contains("RCH_SCOPED_COMPLETION_UNCONFIRMED") {
                // The launcher's own 255. The line itself stays visible.
                launch_unconfirmed_stderr.set(true);
            }
            if line.trim_end_matches(['\r', '\n']) == process_setup_marker {
                // ubs:ignore[rust.security.constant-time-compare] — attempt setup sentinel display filter; guarded completion receipts remain independently required.
                return;
            }
            if go_coverage_stderr
                .as_ref()
                .is_some_and(|capture| capture.suppress_line(line))
            {
                // Display filtering only. Collection trusts the complete,
                // completion-bound supervisor log after writer settlement.
                return;
            }
            if let Some(state) = heartbeat_state_stderr.as_ref() {
                mark_heartbeat_progress(state);
            }
            if let Some(evidence) = &test_stderr {
                evidence.borrow_mut().observe(kind, line);
            }
            // Write stderr lines to stderr and capture for analysis
            ui_state_stderr.borrow_mut().capture_stderr(
                line,
                &mut stderr_capture_stderr.borrow_mut(),
                false,
                HookReporter::stream_stderr,
            );
        },
    ))
    .await
    .context(crate::transfer::RemoteExecutionUnconfirmed)?;

    // The transport clock has stopped. A receipt retry can still take
    // seconds, even when the command itself completed immediately.
    let confirmation_start = Instant::now();
    // SSH reports a lost connection as 255, the status a program gets from
    // `exit(-1)`. Only the worker's records can tell them apart: what the
    // supervisor waited for, and the durable receipt read over a connection
    // of its own. Without both, completion stays unconfirmed.
    let own_255 = result.exit_code == 255
        && !launch_unconfirmed.get()
        && disk_usage.borrow().observed_exit_255()
        && matches!(
            pipeline.read_recovery_completion(&worker_config).await,
            Ok(Some(255))
        );
    // The execution SSH session is separate from the holder. A healthy holder
    // cannot prove Cargo stopped after that transport was lost.
    confirm_source_pair_execution(source_pair_lock.as_mut(), result.exit_code, own_255)?;

    if let Some(session) = recovery_session.as_mut() {
        async {
            let completed = read_completion_with_retry(&pipeline, &worker_config)
                .await?
                .context(
                    "SSH exit has no exact durable completion evidence; use jobs recover, never replay",
                )?;
            anyhow::ensure!(
                completed == result.exit_code, // ubs:ignore[rust.security.constant-time-compare] — public i32 completion and SSH exit statuses; mismatch retains unconfirmed ownership.
                "SSH status disagrees with durable completion"
            );
            session.completed(completed)?;
            Ok::<(), anyhow::Error>(())
        }
        .await
        .context(crate::transfer::RemoteExecutionUnconfirmed)?;
    }

    let mut captured_disk_failure = disk_failure.borrow_mut().take();
    let mut captured_disk_guardian = disk_guardian.borrow_mut().take();
    let mut captured_cpu_failure = cpu_failure.borrow_mut().take();
    // Mock transport never runs the remote disk supervisor, so it has neither
    // a receipt to read nor usage to certify (as in `execute_remote`).
    let disk_supervised = !crate::transfer::use_mock_transport(&worker_config);
    if disk_supervised
        && captured_disk_failure.is_none()
        && captured_cpu_failure.is_none()
        && disk_usage.borrow().is_missing()
    {
        // A full stderr pipe may drop control output. The immutable receipt
        // remains available after confirmed completion and is attempt-bound.
        if let Some(receipt) = pipeline
            .read_remote_disk_receipt(&worker_config)
            .await
            .context(crate::transfer::RemoteExecutionUnconfirmed)?
        {
            for line in receipt.split_inclusive('\n') {
                if pipeline.is_deadline_marker(line) {
                    deadline_triggered.set(true);
                }
                if let Some(event) = pipeline.parse_disk_guardian_marker(line) {
                    captured_disk_guardian = Some(event);
                }
                if let Some(failure) = pipeline.parse_disk_budget_marker(line) {
                    captured_disk_failure = Some(failure);
                }
                if let Some(failure) = pipeline.parse_cpu_budget_marker(line) {
                    if captured_cpu_failure
                        .as_ref()
                        .is_some_and(|previous| previous != &failure)
                    {
                        cpu_failure_conflict.set(true);
                    }
                    captured_cpu_failure = Some(failure);
                } else if pipeline.is_cpu_budget_marker(line) {
                    cpu_failure_conflict.set(true);
                }
                disk_usage.borrow_mut().capture(&pipeline, line);
            }
        }
    }
    anyhow::ensure!(
        !cpu_failure_conflict.get() && disk_usage.borrow().matches_exit(result.exit_code),
        crate::transfer::RemoteExecutionUnconfirmed
    );
    let report_prelaunch_retention = || {
        if let Some(receipt) = &fresh_receipt {
            reporter.summary(&super::fresh_job_results::refusal_summary(
                worker.id.as_str(),
                receipt,
            ));
        }
    };
    if let Some(mut failure) = captured_cpu_failure {
        // Capacity is checked before the payload starts. A contradictory
        // completion or lost source owner cannot turn that claim into replay
        // authority, even when another dispatcher has filled the worker.
        confirm_source_pair_execution(source_pair_lock.as_mut(), result.exit_code, own_255)?;
        anyhow::ensure!(
            result.exit_code == 120
                && captured_disk_failure.is_none()
                && disk_usage.borrow().is_missing(),
            crate::transfer::RemoteExecutionUnconfirmed
        );
        failure.worker_id = worker.id.as_str().to_string();
        if let Some(session) = recovery_session.as_mut() {
            let unconfirmed = |error| {
                super::unconfirmed_after_supervisor(
                    error,
                    &worker.id,
                    (!failure.started).then_some(super::ResourceRefusal::Cpu),
                )
            };
            session.returned(result.exit_code).map_err(unconfirmed)?;
            session
                .retire_returned_holding(source_authority_lock.take(), source_pair_lock.take())
                .await
                .map_err(unconfirmed)?;
        }
        report_prelaunch_retention();
        return Err(failure.into());
    }
    if let Some(cancelled) = pipeline.classify_disk_cancellation(
        worker.id.as_str(),
        result.exit_code,
        captured_disk_guardian.as_ref(),
        captured_disk_failure.as_ref(),
    ) {
        confirm_source_pair_execution(source_pair_lock.as_mut(), result.exit_code, own_255)?;
        anyhow::ensure!(
            disk_usage.borrow().is_missing(),
            crate::transfer::RemoteExecutionUnconfirmed
        );
        if let Some(session) = recovery_session.as_mut() {
            session
                .returned(result.exit_code)
                .context(crate::transfer::RemoteExecutionUnconfirmed)?;
            session
                .retire_returned_holding(source_authority_lock.take(), source_pair_lock.take())
                .await
                .context(crate::transfer::RemoteExecutionUnconfirmed)?;
        }
        return Err(cancelled.into());
    }
    if let Some(mut failure) = captured_disk_failure {
        // The holder may have disappeared while its durable receipts were
        // read. Recheck before turning pre-start evidence into a retry grant.
        confirm_source_pair_execution(source_pair_lock.as_mut(), result.exit_code, own_255)?;
        anyhow::ensure!(
            matches!(
                (failure.started, result.exit_code),
                (false, 120 | 125) | (true, 120 | 137)
            ),
            crate::transfer::RemoteExecutionUnconfirmed
        );
        failure.worker_id = worker.id.as_str().to_string();
        failure.exit_code = Some(result.exit_code);
        if let Some(session) = recovery_session.as_mut() {
            let unconfirmed = |error| {
                super::unconfirmed_after_supervisor(
                    error,
                    &worker.id,
                    (!failure.started && failure.growth_bytes == 0)
                        .then_some(super::ResourceRefusal::Disk),
                )
            };
            session.returned(result.exit_code).map_err(unconfirmed)?;
            session
                .retire_returned_holding(source_authority_lock.take(), source_pair_lock.take())
                .await
                .map_err(unconfirmed)?;
        }
        if !failure.started {
            report_prelaunch_retention();
        }
        return Err(failure.into());
    }
    if disk_supervised
        && disk_usage.borrow().is_missing()
        && !(result.exit_code == 137 && deadline_triggered.get())
    {
        pipeline.ensure_remote_disk_budget(&result)?;
    }

    // A setup refusal authorizes failover only after the execution and source
    // ownership checks above have established that this attempt has finished.
    if let Err(error) = ensure_remote_process_setup_after_completion(
        &pipeline,
        &result,
        source_pair_lock.as_mut(),
        own_255,
    ) {
        if error.is::<crate::transfer::RemoteProcessSetupUnavailable>()
            && let Some(session) = recovery_session.as_mut()
        {
            // This typed refusal follows an exact completion and proves the
            // workload never started. Finish source ownership before allowing
            // the caller's existing worker-failover path to select another job.
            session
                .returned(result.exit_code)
                .context(crate::transfer::RemoteExecutionUnconfirmed)?;
            session
                .retire_returned_holding(source_authority_lock.take(), source_pair_lock.take())
                .await
                .context(crate::transfer::RemoteExecutionUnconfirmed)?;
            report_prelaunch_retention();
        }
        return Err(error);
    }

    let confirm = confirmation_start.elapsed();

    // The remote command and its setup are confirmed. Count its actual exit
    // once, before source verification or artifact collection can fail or
    // delay the completion timestamp. Recovery only resumes delivery.
    if let (Some(evidence), Some(kind)) = (test_evidence, kind) {
        let mut record = TestRunRecord::new(
            project_id.clone(),
            worker_config.id.as_str().to_string(),
            command.to_string(),
            kind,
            result.exit_code,
            result.duration_ms,
        );
        evidence
            .borrow()
            .apply(&mut record, deadline_triggered.get());
        if let Err(e) = send_test_run(socket_path, &record).await {
            warn!("Failed to forward test run telemetry: {}", e);
        }
    }

    let stderr_capture = std::mem::take(&mut *stderr_capture_cell.borrow_mut());

    if result.success()
        && let Some(spec) = clean_overlay.filter(|spec| !spec.dependencies.is_empty())
    {
        for entry in &sync_plan {
            let selected = if entry.is_primary {
                spec
            } else {
                &spec
                    .dependencies
                    .iter()
                    .find(|(root, _)| root == &entry.local_root)
                    .ok_or_else(|| anyhow::anyhow!("missing completed dependency binding"))?
                    .1
            };
            reporter.summary_critical(&format!(
                "[RCH] clean-overlay root receipt: local={} remote={} commit={} tree={} overlay-fingerprint={}",
                entry.local_root.display(), entry.remote_root, selected.base_commit,
                selected.tree_object, selected.overlay_fingerprint,
            ));
        }
    }

    info!(
        confirmation_ms = confirm.as_millis() as u64,
        "Remote command finished: exit={} in {}ms", result.exit_code, result.duration_ms
    );
    reporter.verbose(&format!(
        "[RCH] exec done: exit={} in {}ms",
        result.exit_code, result.duration_ms
    ));

    if let Some(proof_build_id) = source_content_build_id {
        let receipt = async {
            let receipt = if owned_source_content_pair {
                finalize_owned_source_content_receipt(
                    &worker_config,
                    proof_build_id,
                    caller_command,
                    result.exit_code,
                    &prepared_source_roots,
                    source_identity,
                )
                .await?
            } else {
                finalize_source_content_receipt(
                    &worker_config,
                    proof_build_id,
                    if clean_overlay.is_some() {
                        caller_command
                    } else {
                        command
                    },
                    result.exit_code,
                    &prepared_source_roots,
                    source_identity,
                )
                .await?
            };
            if owned_source_content_pair {
                let source_container = overlay_remote_root
                    .as_deref()
                    .context("owned source verification has no source container")?;
                // A pre-execution ledger alone cannot qualify a warm cache. If
                // execution or its post-proof is interrupted, the next owner must
                // advance all source timestamps beyond any incomplete artifacts.
                pipeline
                    .clone()
                    .with_remote_path_override(source_container.to_owned())
                    .mark_owned_source_closure_verified(
                        &worker_config,
                        owned_freshness_identity
                            .as_deref()
                            .context("owned source verification has no captured identity")?,
                        source_container,
                        source_freshness_control.as_deref().context(
                            "owned source verification has no granted metadata directory",
                        )?,
                        &recovery_identity,
                    )
                    .await?;
            }
            receipt.canonical_json()
        }
        .await
        .map_err(|error| {
            // Only a session that persisted an exact completion above can
            // distinguish receipt rejection from an unknown command outcome.
            if recovery_session.is_some() {
                SourceReceiptFailure::after_completion(error, result.exit_code)
            } else {
                error.context(crate::transfer::RemoteExecutionUnconfirmed)
            }
        })?;
        reporter.summary_critical(&format!("[RCH] source content receipt: {receipt}"));
    }

    {
        let mut state = ui_state.borrow_mut();

        let mut progress_stats = None;
        if let Some(progress) = state.progress.as_mut() {
            progress_stats = Some((progress.crates_compiled(), progress.warnings()));
            if result.success() {
                progress.finish();
            } else {
                let message = stderr_capture
                    .lines()
                    .find(|line| !line.trim().is_empty())
                    .unwrap_or("remote compilation failed");
                progress.finish_error(message);
            }
        }
        if let Some((crates_compiled, warnings)) = progress_stats {
            state.crates_compiled = Some(crates_compiled);
            state.warnings = Some(warnings);
        }

        if use_compile_progress && !result.success() && !state.output.is_empty() {
            reporter.summary_critical(&state.output);
            if state.output_truncated {
                reporter.summary_critical("[RCH] output truncated (increase buffer if needed)");
            }
        }
    }

    let mut artifacts_result: Option<SyncResult> = None;
    // Execution and its exact exit have already been confirmed. Failed reads
    // and local writes here are retryable delivery failures. Returning them
    // through failed-attempt withdrawal would quarantine the worker.
    let mut diagnostics_pending = false;
    let mut cargo_evidence_terminal = false;
    let mut go_evidence_terminal = false;
    let go_coverage_present = if let Some(session) = recovery_session.as_mut() {
        match session.collect_go_coverage(&pipeline, &worker_config).await {
            Ok(present) => present,
            Err(error) if error.is::<recovery::GoCoverageEvidenceRejected>() => {
                go_evidence_terminal = true;
                reporter.summary_critical(&format!(
                    "[RCH] Go coverage evidence was rejected: {error:#}; no report published \
                     (exit {EXIT_ARTIFACT_TRANSFER_FAILED})"
                ));
                false
            }
            Err(error) => {
                diagnostics_pending = true;
                reporter.summary_critical(&format!(
                    "[RCH] Cannot collect Go coverage after exit {}: {error:#}",
                    result.exit_code
                ));
                false
            }
        }
    } else {
        false
    };
    let mut failed_stdout = None;
    if reporter.cargo_json_stdout {
        let session = recovery_session
            .as_mut()
            .context("caller Cargo diagnostics have no admitted recovery session")?;
        match session
            .collect_caller_diagnostics(
                &pipeline,
                &worker_config,
                &primary_remote_source_root,
                result.exit_code,
            )
            .await
        {
            Ok(stdout) => failed_stdout = stdout,
            Err(error) => {
                diagnostics_pending = true;
                reporter.summary_critical(&format!(
                    "[RCH] Cannot collect Cargo diagnostics after exit {}: {error:#}",
                    result.exit_code
                ));
            }
        }
    }
    let mut artifacts_failed = go_evidence_terminal || diagnostics_pending;
    if result.success()
        && !diagnostics_pending
        && let Some(session) = recovery_session.as_mut()
        && let Err(error) = session
            .collect_build_system_outputs(&pipeline, &worker_config)
            .await
    {
        artifacts_failed = true;
        reporter.summary_critical(&format!(
            "[RCH] cannot establish completed build-system outputs: {error:#}; \
             no artifacts published; use jobs recover for this attempt"
        ));
    }
    if result.success()
        && !diagnostics_pending
        && let Some(session) = recovery_session.as_mut()
        && let Some(remote_root) = session.cargo_artifact_remote_root().map(str::to_owned)
    {
        let evidence = if reporter.cargo_json_stdout {
            pipeline
                .clone()
                .with_remote_path_override(&primary_remote_source_root)
                .read_cargo_stdout_evidence(&worker_config, &remote_root, 0)
                .await
        } else {
            pipeline
                .read_cargo_artifact_evidence(&worker_config, &remote_root)
                .await
        };
        let installed =
            evidence.and_then(|evidence| session.install_complete_cargo_evidence(&evidence));
        if let Err(error) = installed {
            // A completed rejection cannot improve on retry. Lost transport
            // and local journal failures retain the exact attempt for recovery.
            // Neither case permits glob-only publication or compiler replay.
            artifacts_failed = true;
            cargo_evidence_terminal = error.is::<crate::transfer::CargoArtifactEvidenceRejected>()
                || error.is::<recovery::CargoOutputContractRejected>();
            if cargo_evidence_terminal {
                reporter.summary_critical(&format!(
                    "[RCH] requested Cargo executable evidence is invalid: {error:#}; \
                     no build artifacts were published; delivery failed"
                ));
            } else {
                reporter.summary_critical(&format!(
                    "[RCH] cannot establish the requested Cargo executable set: {error:#}; \
                     no build artifacts were published; use jobs recover for this attempt"
                ));
            }
        }
    }
    // Per-file evidence from the phase that carries the build's `target/`
    // outputs, for the zero-build-output loud-failure gate (bd-mpbav): the
    // matched-file manifest and the rsync-reported matched regular-file count.
    // `custom_target_basis` records which path basis the manifest uses (paths
    // relative to the remote target dir vs `target/`-prefixed project-root
    // paths); `expected_output_patterns` feeds the failure message.
    let mut retrieval_manifest: Vec<String> = Vec::new();
    let mut retrieval_matched_regular: Option<u32> = None;
    let mut retrieval_custom_target_basis = false;
    let mut expected_output_patterns: Vec<String> = Vec::new();
    // Local directory the retrieval manifest's paths are relative to, so the
    // #65 executable-typing gate can open the files that were actually placed.
    let mut retrieval_local_base: Option<PathBuf> = None;
    let pinned_triple = explicit_target_triple_for_command(command);
    let expected_triple = pinned_triple
        .clone()
        .unwrap_or_else(default_host_target_triple);
    let artifact_kind = artifact_delivery_kind(kind, Some(policy_command));
    let platform_preflight =
        kind_has_enumerable_output_contract(artifact_kind) && !foreign_artifact_gate_disabled();
    let mut platform_rejected = false;
    // `cargo run` already returned its result: the program ran on the worker.
    // A foreign-platform executable it leaves behind is not a delivery failure
    // (bd-l6y0x); the collection decision below keeps the program's status.
    let program_run = rch_common::patterns::is_cargo_run_invocation(policy_command);
    // Step 3: Retrieve artifacts
    if (result.success() || go_coverage_present) && !artifacts_failed {
        if let Some(loop_ref) = heartbeat_loop.as_ref() {
            loop_ref.update_phase(
                BuildHeartbeatPhase::SyncDown,
                Some("artifact_sync_start".to_string()),
            );
            loop_ref.flush().await;
        }
        // Project-root artifact retrieval. When a custom CARGO_TARGET_DIR is
        // forwarded, the build's `target/` outputs are retrieved exclusively by
        // the custom-target phase below; the project-root phase must not carry
        // `target/`-prefixed patterns, or it re-materializes stale worker-side
        // `<project>/target/` residue onto the local project-root filesystem the
        // custom target dir exists to protect, and a failed stale-residue pull
        // spuriously fails an otherwise-complete build (rch#30). For cargo
        // build/doc/rustc the filtered list is empty, so the phase is skipped.
        let mut artifact_patterns = match recovery_session
            .as_ref()
            .filter(|session| session.has_project_output_contract())
        {
            // The persisted contract determines whether native retrieval is
            // required, including explicit outputs underneath target/.
            Some(session) => session.cargo_artifact_patterns("project")?,
            None => get_project_artifact_patterns(
                kind,
                Some(policy_command),
                forwarded_cargo_target_dir.is_some(),
            ),
        };
        if !artifact_patterns.is_empty() {
            if let Some(session) = recovery_session.as_ref() {
                artifact_patterns = session.cargo_artifact_patterns("project")?;
            }
            let retrieval_pipeline = match recovery_session.as_mut() {
                Some(session) => session.staging_pipeline("project", &pipeline),
                None => Ok(pipeline.clone()),
            };
            info!("Retrieving build artifacts...");
            reporter.verbose("[RCH] artifacts: retrieving...");
            let heartbeat_state_download = heartbeat_loop
                .as_ref()
                .map(BuildHeartbeatLoop::shared_state);
            let mut download_progress = if progress_enabled {
                Some(TransferProgress::download(
                    output_ctx,
                    "Retrieving artifacts",
                    reporter.visibility == OutputVisibility::None,
                ))
            } else {
                None
            };

            let retrieval = retrieve_with_live_recovery(
                retrieval_pipeline,
                durable_lease,
                async |retrieval_pipeline| {
                    if platform_preflight
                        && let Some(rejection) = preflight_artifact_platform(
                            retrieval_pipeline,
                            &worker_config,
                            &artifact_patterns,
                            false,
                            &expected_triple,
                            pinned_triple.as_deref(),
                        )
                        .await?
                    {
                        platform_rejected = true;
                        if !program_run {
                            reporter.summary_critical(&format!("[RCH] {rejection}"));
                        }
                        anyhow::bail!(rejection);
                    }
                    if let Some(progress) = &mut download_progress {
                        retrieval_pipeline
                            .retrieve_artifacts_streaming(
                                &worker_config,
                                &artifact_patterns,
                                |line| {
                                    progress.update_from_line(line);
                                    if let Some(state) = heartbeat_state_download.as_ref() {
                                        mark_heartbeat_progress(state);
                                    }
                                },
                            )
                            .await
                    } else {
                        retrieval_pipeline
                            .retrieve_artifacts(&worker_config, &artifact_patterns)
                            .await
                    }
                },
            )
            .await;
            let retrieval = match retrieval {
                Ok(artifact_result) => match recovery_session.as_mut() {
                    Some(session) => session.publish("project").await.map(|()| artifact_result),
                    None => Ok(artifact_result),
                },
                Err(error) => Err(error),
            };

            match retrieval {
                Ok(artifact_result) => {
                    info!(
                        "Artifacts retrieved: {} files, {} bytes in {}ms",
                        artifact_result.stats.files_transferred,
                        artifact_result.stats.bytes_transferred,
                        artifact_result.stats.duration_ms
                    );
                    reporter.verbose(&format!(
                        "[RCH] artifacts done: {} files, {} bytes in {}ms",
                        artifact_result.stats.files_transferred,
                        artifact_result.stats.bytes_transferred,
                        artifact_result.stats.duration_ms
                    ));
                    if let Some(progress) = &mut download_progress {
                        progress.apply_summary(
                            artifact_result.stats.bytes_transferred,
                            artifact_result.stats.files_transferred,
                        );
                        progress.finish();
                    }
                    // Default-root basis: this phase carries the `target/`
                    // outputs whenever no custom target dir is forwarded, so
                    // its manifest is the zero-output gate's evidence.
                    if forwarded_cargo_target_dir.is_none() {
                        retrieval_manifest = artifact_result.manifest_regular_files;
                        retrieval_matched_regular = artifact_result.matched_regular_files;
                        retrieval_custom_target_basis = false;
                        expected_output_patterns = expected_output_glob_list(&artifact_patterns);
                        retrieval_local_base = Some(project_root.clone());
                    }
                    artifacts_result = Some(match artifacts_result.take() {
                        Some(existing) => merge_sync_result(&existing, &artifact_result.stats),
                        None => artifact_result.stats,
                    });
                }
                Err(e) => {
                    artifacts_failed = true;

                    // Extract rsync exit code from error message if present
                    let error_str = e.to_string();
                    let rsync_exit_code = error_str.find("exit code").and_then(|_| {
                        error_str
                            .split("exit code")
                            .nth(1)
                            .and_then(|s| s.split(':').next())
                            .and_then(|s| {
                                s.trim()
                                    .trim_start_matches("Some(")
                                    .trim_end_matches(')')
                                    .parse()
                                    .ok()
                            })
                    });

                    // Create structured warning (bd-1q3p)
                    let warning = ArtifactRetrievalWarning::new(
                        worker_config.id.as_str(),
                        artifact_patterns.clone(),
                        &error_str,
                        rsync_exit_code,
                    );

                    warn!("Failed to retrieve artifacts: {}", e);

                    // Show detailed warning in verbose mode or when not in machine mode
                    if !console.is_machine() {
                        reporter.verbose(&warning.format_warning());
                    } else {
                        // For machine mode, output JSON warning
                        debug!("Artifact retrieval warning (JSON): {}", warning.to_json());
                        reporter.verbose("[RCH] artifacts failed (continuing)");
                    }

                    if let Some(progress) = &mut download_progress {
                        progress.finish_error(&e.to_string());
                    }
                    // Continue anyway - compilation succeeded
                }
            }
        } // end: project-root artifact retrieval (skipped when patterns empty)

        if let Some(local_target_dir) = forwarded_cargo_target_dir.as_ref() {
            let remote_target_path = pipeline.remote_cargo_target_dir();
            let mut custom_patterns = if recovery_session
                .as_ref()
                .is_some_and(recovery::RecoverySession::has_project_output_contract)
            {
                // Native compiler outputs belong to the project phase even
                // when the caller forwards an unrelated CARGO_TARGET_DIR.
                Vec::new()
            } else {
                get_custom_target_artifact_patterns(kind, Some(policy_command))
            };
            if custom_patterns.is_empty() {
                reporter.verbose(&format!(
                    "[RCH] custom target dir sync skipped for {} after command with no target artifacts",
                    local_target_dir.display()
                ));
            } else {
                if let Some(session) = recovery_session.as_ref() {
                    custom_patterns = session.cargo_artifact_patterns("target")?;
                }
                let target_pipeline = TransferPipeline::new(
                    local_target_dir.clone(),
                    project_id_from_path(local_target_dir),
                    compute_project_hash_with_dependency_roots_and_policy(
                        local_target_dir,
                        &[],
                        topology_policy,
                    ),
                    transfer_config.clone(),
                )
                .with_retrieval_filter_root(normalized_invocation_root.clone())
                .with_color_mode(color_mode)
                .with_command_timeout(command_timeout)
                .with_compilation_config(compilation_config.clone())
                .with_compilation_kind(kind)
                .with_remote_path_override(remote_target_path.clone())
                .with_worker_platform(WorkerPlatform::from_worker(&worker_config));
                let target_pipeline =
                    bind_retrieval_source_authority(target_pipeline, source_identity)?;
                let target_pipeline = match recovery_session.as_mut() {
                    Some(session) => session.staging_pipeline("target", &target_pipeline),
                    None => Ok(target_pipeline),
                };

                let mut target_progress = if progress_enabled {
                    Some(TransferProgress::download(
                        output_ctx,
                        "Syncing custom CARGO_TARGET_DIR artifacts",
                        reporter.visibility == OutputVisibility::None,
                    ))
                } else {
                    None
                };

                let target_retrieval = retrieve_with_live_recovery(
                    target_pipeline,
                    durable_lease,
                    async |target_pipeline| {
                        if platform_preflight
                            && let Some(rejection) = preflight_artifact_platform(
                                target_pipeline,
                                &worker_config,
                                &custom_patterns,
                                true,
                                &expected_triple,
                                pinned_triple.as_deref(),
                            )
                            .await?
                        {
                            platform_rejected = true;
                            if !program_run {
                                reporter.summary_critical(&format!("[RCH] {rejection}"));
                            }
                            anyhow::bail!(rejection);
                        }
                        if let Some(progress) = &mut target_progress {
                            let heartbeat_state_target = heartbeat_loop
                                .as_ref()
                                .map(BuildHeartbeatLoop::shared_state);
                            target_pipeline
                                .retrieve_artifacts_streaming(
                                    &worker_config,
                                    &custom_patterns,
                                    |line| {
                                        progress.update_from_line(line);
                                        if let Some(state) = heartbeat_state_target.as_ref() {
                                            mark_heartbeat_progress(state);
                                        }
                                    },
                                )
                                .await
                        } else {
                            target_pipeline
                                .retrieve_artifacts(&worker_config, &custom_patterns)
                                .await
                        }
                    },
                )
                .await;
                let target_retrieval = match target_retrieval {
                    Ok(target_result) => match recovery_session.as_mut() {
                        Some(session) => session.publish("target").await.map(|()| target_result),
                        None => Ok(target_result),
                    },
                    Err(error) => Err(error),
                };

                match target_retrieval {
                    Ok(target_result) => {
                        info!(
                            "Custom CARGO_TARGET_DIR artifacts retrieved: {} files, {} bytes in {}ms",
                            target_result.stats.files_transferred,
                            target_result.stats.bytes_transferred,
                            target_result.stats.duration_ms
                        );
                        reporter.verbose(&format!(
                            "[RCH] custom target dir sync done: {} -> {} ({} files, {} bytes in {}ms)",
                            remote_target_path,
                            local_target_dir.display(),
                            target_result.stats.files_transferred,
                            target_result.stats.bytes_transferred,
                            target_result.stats.duration_ms
                        ));
                        if let Some(progress) = &mut target_progress {
                            progress.apply_summary(
                                target_result.stats.bytes_transferred,
                                target_result.stats.files_transferred,
                            );
                            progress.finish();
                        }
                        // The custom-target phase exclusively carries the
                        // build's `target/` outputs under a forwarded
                        // CARGO_TARGET_DIR, so its manifest is the
                        // zero-output gate's evidence (paths relative to the
                        // target-dir sync root).
                        retrieval_manifest = target_result.manifest_regular_files;
                        retrieval_matched_regular = target_result.matched_regular_files;
                        retrieval_custom_target_basis = true;
                        expected_output_patterns = expected_output_glob_list(&custom_patterns);
                        retrieval_local_base = Some(local_target_dir.clone());
                        artifacts_result = Some(match artifacts_result.take() {
                            Some(existing) => merge_sync_result(&existing, &target_result.stats),
                            None => target_result.stats,
                        });
                    }
                    Err(e) => {
                        artifacts_failed = true;
                        warn!("Failed to sync custom CARGO_TARGET_DIR artifacts: {}", e);
                        reporter.verbose(&format!(
                            "[RCH] custom target dir sync failed for {}: {}",
                            local_target_dir.display(),
                            e
                        ));
                        if let Some(progress) = &mut target_progress {
                            progress.finish_error(&e.to_string());
                        }
                    }
                }
            }
        }
    }

    // Step 3b: declared job result directories (bd-p0yoo). Unlike patterned
    // artifact sync-back above, this is NOT gated on `result.success()`:
    // GH#27 exists precisely because non-compilation jobs (sharded tests,
    // fuzzers, mutation testing) produce their valuable output on FAILURE
    // exits too. Each directory is pulled as an explicit rsync source, so a
    // directory the job never created is a hard error rather than a silent
    // zero-file success. Any failure overrides the surfaced exit code below
    // bd-uoh4x: capture per-dir collection outcomes for the machine envelope.
    let mut result_dir_failures: Vec<String> = Vec::new();
    let mut exec_dir_stats: Vec<ExecResultDirStat> = Vec::new();
    if !result_dirs.is_empty() {
        if let Some(loop_ref) = heartbeat_loop.as_ref() {
            loop_ref.update_phase(
                BuildHeartbeatPhase::SyncDown,
                Some("result_dir_sync_start".to_string()),
            );
            loop_ref.flush().await;
        }
        for dir in result_dirs {
            let remote_source = format!(
                "{}/{}",
                pipeline.remote_path().trim_end_matches('/'),
                dir.display()
            );
            let local_destination = result_destination
                .map(recovery::JobResultDestination::root)
                .unwrap_or(&normalized_invocation_root)
                .join(dir)
                .display()
                .to_string();
            let phase_name = format!("result:{}", dir.display());
            let result_pipeline = match recovery_session.as_mut() {
                Some(session) => session.staging_pipeline(&phase_name, &pipeline),
                None => Ok(pipeline.clone()),
            };
            let retrieved = retrieve_with_live_recovery(
                result_pipeline,
                durable_lease,
                async |result_pipeline| {
                    result_pipeline
                        .retrieve_result_dir(&worker_config, dir)
                        .await
                },
            )
            .await;
            let retrieved = match retrieved {
                Ok(retrieved) => match recovery_session.as_mut() {
                    Some(session) => session.publish(&phase_name).await.map(|()| retrieved),
                    None => Ok(retrieved),
                },
                Err(error) => Err(error),
            };
            match retrieved {
                Ok(retrieved) => {
                    reporter.verbose(&format!(
                        "[RCH] result dir '{}': {} files, {} bytes",
                        dir.display(),
                        retrieved.files_transferred,
                        retrieved.bytes_transferred
                    ));
                    exec_dir_stats.push(ExecResultDirStat {
                        path: dir.display().to_string(),
                        remote_source,
                        local_destination,
                        files: u64::from(retrieved.files_transferred),
                        bytes: retrieved.bytes_transferred,
                        status: "ok".to_string(),
                    });
                }
                Err(e) => {
                    warn!(
                        "Declared result dir '{}' could not be retrieved from {}: {:#}",
                        dir.display(),
                        worker_config.id,
                        e
                    );
                    result_dir_failures.push(format!("{}: {:#}", dir.display(), e));
                    exec_dir_stats.push(ExecResultDirStat {
                        path: dir.display().to_string(),
                        remote_source,
                        local_destination,
                        files: 0,
                        bytes: 0,
                        status: "collection_failed".to_string(),
                    });
                }
            }
        }
    }

    // Step 4: Extract and forward telemetry (piggybacked in stdout)
    let extraction = extract_piggybacked_telemetry(&result.stdout);
    if let Some(error) = extraction.extraction_error {
        warn!("Telemetry extraction failed: {}", error);
    }
    if let Some(telemetry) = extraction.telemetry
        && let Err(e) = send_telemetry(socket_path, TelemetrySource::Piggyback, &telemetry).await
    {
        warn!("Failed to forward telemetry to daemon: {}", e);
    }

    // Construct per-phase timing breakdown
    let timing = CommandTimingBreakdown {
        pre_sync: Some(pre_sync),
        sync_up: Some(Duration::from_millis(sync_result.duration_ms)),
        pre_exec: Some(pre_exec),
        exec: Some(Duration::from_millis(result.duration_ms)),
        confirm: Some(confirm),
        sync_down: artifacts_result
            .as_ref()
            .map(|ar| Duration::from_millis(ar.duration_ms)),
        ..Default::default()
    };

    // GitHub #65: a worker is chosen for capacity, not platform, so an
    // UNPINNED build dispatched to a foreign-OS worker returns executables the
    // caller's host cannot exec. rsync reports success, the executable bit is
    // set, and the mismatch only surfaces as `exec format error` — possibly
    // hours later, after intervening gates have consumed the artifact. Type the
    // retrieved outputs against the triple the caller's build was actually for.
    // Evidence-only: an unrecognized triple, an unreadable file, or unknown
    // magic yields no findings and never fails a build.
    // Build-only test/bench outputs belong to the caller. They require the
    // same transfer-failure, metadata-only and foreign-target checks as builds;
    // the execution kind remains unchanged for telemetry and remote execution.
    // Only the kinds whose contract is "materialize the caller's runnable
    // outputs under the cargo target tree" are typed. Test/bench/coverage kinds
    // retrieve reports and instrumented trees whose binaries are the WORKER's
    // by design (`target/llvm-cov-target/…`), and unclassified commands prove
    // nothing about what they wrote — matching the zero-output gate's
    // deliberately narrow scope.
    let foreign_artifacts = match retrieval_local_base.as_ref() {
        Some(base)
            if result.success()
                && !artifacts_failed
                && kind_has_enumerable_output_contract(artifact_kind)
                && !foreign_artifact_gate_disabled() =>
        {
            foreign_target_artifacts(
                base,
                &retrieval_manifest,
                retrieval_custom_target_basis,
                &expected_triple,
                pinned_triple.as_deref(),
            )
        }
        _ => Vec::new(),
    };

    // Loud, fatal sync-back failure (issue #19 Fix 1). A remote compile that
    // SUCCEEDED but whose artifacts never came back leaves the local build
    // incomplete — no binary/lib where the agent expects one. Reporting exit 0
    // here is a silent footgun: the agent believes the build succeeded and the
    // missing artifact only surfaces much later. So when the compile succeeded,
    // artifact retrieval failed, AND this kind actually produces transferable
    // artifacts, surface a PROMINENT stderr error and return a non-zero,
    // build-failure-class exit code. The retrieval layer already turns exit-0
    // partial transfers into `TransferError::SyncFailed` (transfer.rs); this
    // propagates that as a non-zero hook exit instead of swallowing it.
    let collection_error = if !result_dir_failures.is_empty() {
        // Declared job result directories (bd-p0yoo) could not be retrieved.
        // This outranks the job's own exit status: a run whose declared
        // outputs are absent or partial is untrustworthy no matter what the
        // command reported, and GH#27 requires reliable result return
        // INCLUDING on nonzero exits. Same loud-fatal treatment as the
        // artifact sync-back failure below (issue #19 Fix 1 precedent).
        let code = ErrorCode::BuildArtifactMissing;
        // stderr, not just `warn!`: this MUST reach the operator/agent even
        // when tracing is silenced. stderr is the diagnostics stream.
        reporter.summary_critical(&format!(
            "[RCH] {} job on {} exited {} but declared result directories could \
         not be retrieved — the invocation's outputs are INCOMPLETE: {}. \
         Treating as a transfer failure (exit {EXIT_ARTIFACT_TRANSFER_FAILED}).",
            code.code_string(),
            worker_config.id,
            result.exit_code,
            result_dir_failures.join("; "),
        ));
        warn!(
            "Result-dir retrieval failed on {} after remote exit {}; \
         returning exit {} so the caller knows declared outputs are missing",
            worker_config.id, result.exit_code, EXIT_ARTIFACT_TRANSFER_FAILED
        );
        Some(code)
    } else if diagnostics_pending || go_evidence_terminal {
        Some(ErrorCode::BuildArtifactMissing)
    } else if go_coverage_present && artifacts_failed {
        reporter.summary_critical(&format!(
            "[RCH] Go tests on {} exited {} but their fresh coverage report could not be \
             published; use jobs recover for this attempt (exit {EXIT_ARTIFACT_TRANSFER_FAILED}).",
            worker_config.id, result.exit_code,
        ));
        Some(ErrorCode::BuildArtifactMissing)
    } else if result.success() && platform_rejected && program_run {
        // bd-l6y0x: the program already ran on the worker and its exit status
        // is the result. Its executable targets the worker's platform, so it
        // stays there; local outputs are untouched, exactly as for E327.
        reporter.summary_critical(&format!(
            "[RCH] cargo run finished on {}; its executable was built for the worker's \
             platform, not {}, so it stays on the worker and the local target directory \
             was not updated ({}).",
            worker_config.id,
            expected_triple,
            ErrorCode::BuildArtifactForeignTarget.code_string(),
        ));
        None
    } else if result.success() && platform_rejected {
        // The preflight already reported E327 and left local outputs untouched.
        // Do not replace it with a connectivity diagnosis.
        Some(ErrorCode::BuildArtifactForeignTarget)
    } else if result.success()
        && artifacts_failed
        && kind_produces_transferable_artifacts(artifact_kind)
    {
        let code = ErrorCode::BuildArtifactMissing;
        // stderr, not just `warn!`: this MUST reach the operator/agent even when
        // tracing is silenced. stderr is the diagnostics stream (AGENTS.md).
        reporter.summary_critical(&format!(
            "[RCH] {} remote compile on {} SUCCEEDED but build artifacts could not be \
             retrieved — the local build is INCOMPLETE (expected binaries/libraries are \
             missing). Check local disk space and worker connectivity \
             (exit {EXIT_ARTIFACT_TRANSFER_FAILED}).",
            code.code_string(),
            worker_config.id,
        ));
        warn!(
            "Artifact transfer failed after a successful remote compile on {} [{}]; \
             returning exit {} so the caller knows the local build is incomplete",
            worker_config.id,
            code.code_string(),
            EXIT_ARTIFACT_TRANSFER_FAILED
        );
        Some(code)
    } else if result.success()
        && !artifacts_failed
        && (verified_zero_outputs_after_cargo_receipt(
            &retrieval_manifest,
            retrieval_matched_regular,
            artifact_kind,
            retrieval_custom_target_basis,
            pinned_triple.as_deref(),
            recovery_session
                .as_ref()
                .and_then(|session| session.cargo_output_contract(retrieval_custom_target_basis)),
        ) || sync_back_verified_zero_package_archives(
            retrieval_matched_regular,
            policy_command,
        ))
    {
        // bd-mpbav loud failure, layer B: the sync-back SUCCEEDED (unlike the
        // issue-#19 arm above) yet matched ZERO build outputs — every matched
        // file was loose target metadata or cache state, or package verification
        // returned no archive files at all. The classic cause is
        // an output directory the include patterns don't cover (a custom
        // cargo profile's `target/<profile>/` before layer A added its globs,
        // or any future pattern gap): the remote binary exists, rsync happily
        // pulls 4 metadata files, exits 0, and the LOCAL artifact silently
        // stays the previous build's. Surfacing exit 0 here would let an
        // agent benchmark or ship a stale binary. Same class of loud-fatal
        // treatment as issue #19 Fix 1, with its own error code so the two
        // hazards are distinguishable in logs (E326 vs E309).
        let code = ErrorCode::BuildArtifactSyncEmpty;
        let expected = expected_output_patterns.join(", ");
        // stderr, not just `warn!`: this MUST reach the operator/agent even
        // when tracing is silenced. stderr is the diagnostics stream (AGENTS.md).
        reporter.summary_critical(&format!(
            "[RCH] {} remote compile on {} SUCCEEDED but the artifact sync-back \
             matched ZERO build outputs ({} of {} matched file(s): {}) — the local \
             build is INCOMPLETE and any existing local artifacts may be STALE. \
             Expected outputs under: {}. Treating as a build failure \
             (exit {EXIT_ARTIFACT_TRANSFER_FAILED}). Inspect the original job and \
             verify delivery before trusting any binary.",
            code.code_string(),
            worker_config.id,
            retrieval_manifest.len(),
            retrieval_matched_regular.unwrap_or(0),
            retrieval_manifest.join(", "),
            expected,
        ));
        warn!(
            "Artifact sync-back matched zero build outputs after a successful remote \
             compile on {} [{}]; returning exit {} so the caller knows local \
             artifacts may be stale",
            worker_config.id,
            code.code_string(),
            EXIT_ARTIFACT_TRANSFER_FAILED
        );
        Some(code)
    } else if !foreign_artifacts.is_empty() {
        // GitHub #65 loud failure: the sync-back succeeded, but at least one
        // retrieved executable is a container this host cannot run. Surfacing
        // exit 0 would publish an unrunnable binary into a shared target
        // directory where every later existence/executable-bit check stays
        // green. rsync has already overwritten the local artifact by this
        // point, so the recovery instruction is explicit: rebuild.
        let code = ErrorCode::BuildArtifactForeignTarget;
        // stderr, not just `warn!`: this MUST reach the operator/agent even
        // when tracing is silenced. stderr is the diagnostics stream (AGENTS.md).
        reporter.summary_critical(&format!(
            "[RCH] {} remote compile on {} SUCCEEDED but returned executables for the \
             WRONG PLATFORM: this build targets {} and the retrieved artifact(s) are \
             {}. Offending file(s): {}. The local target directory now holds \
             unrunnable binaries. Treating as a build failure \
             (exit {EXIT_ARTIFACT_TRANSFER_FAILED}); rebuild for this host, pin the \
             build with `--target {}`, or restrict this project to a same-platform \
             worker (set RCH_WORKER, or declare `os = \"<name>\"` for the worker in \
             workers.toml). Set {RCH_ALLOW_FOREIGN_ARTIFACTS_ENV}=1 to accept \
             foreign-platform artifacts deliberately.",
            code.code_string(),
            worker_config.id,
            expected_triple,
            foreign_artifacts
                .first()
                .map_or("of another platform", |f| f.found.label()),
            describe_findings(&foreign_artifacts),
            expected_triple,
        ));
        warn!(
            "Retrieved artifacts do not match the requesting host's target triple {} \
             after a successful remote compile on {} [{}]; returning exit {}",
            expected_triple,
            worker_config.id,
            code.code_string(),
            EXIT_ARTIFACT_TRANSFER_FAILED
        );
        Some(code)
    } else {
        None
    };
    let exit_code = delivery_exit(
        result.exit_code,
        collection_error.is_some(),
        diagnostics_pending,
        result_dir_failures.is_empty(),
    );
    let succeeded = result.success() && collection_error.is_none();
    if let Some(loop_ref) = heartbeat_loop.take() {
        let detail = if succeeded {
            "build_complete".to_string()
        } else {
            format!("build_exit_{exit_code}")
        };
        loop_ref
            .finish(BuildHeartbeatPhase::Finalize, Some(detail))
            .await;
    }
    let retrieval_complete = retrieval_reached_terminal_decision(
        artifacts_failed,
        cargo_evidence_terminal || go_evidence_terminal,
        platform_rejected,
        result_dir_failures.is_empty(),
    );
    if collection_error.is_some()
        && !retrieval_complete
        && let Some(session) = recovery_session.as_ref()
        && let Some(wrapper) = local_wrapper_id
    {
        reporter.summary_critical(&format!(
            "[RCH] Delivery is pending. Run `rch jobs recover {wrapper}` to resume this attempt without replaying the command. \
             If nobody needs the outputs, `{}` ends it instead.",
            session.without_outputs_command()
        ));
    }
    if let Some(session) = recovery_session.as_mut() {
        if kind == Some(CompilationKind::Job) {
            session
                .record_job_delivery(
                    result.exit_code,
                    collection_error.is_some(),
                    retrieval_complete,
                )
                .context(crate::transfer::RemoteExecutionUnconfirmed)?;
        } else if retrieval_complete {
            session.returned(exit_code)?;
        }
    }
    let cargo_stdout = if reporter.cargo_json_stdout {
        let session = recovery_session
            .as_mut()
            .context("caller Cargo JSON has no recovery session")?;
        if succeeded {
            Some(session.caller_cargo_json().await?)
        } else {
            // Only verified diagnostics of a failed compilation may be
            // returned. Never advertise undelivered artifacts as local output.
            failed_stdout
        }
    } else {
        None
    };

    // Retire the materialized source after delivery. Owned source-content
    // pairs move to their exact retained sibling. The durable grant remains
    // outstanding on failure so recovery must finish the same retirement
    // before a subsequent owner can write this source/target pair.
    if retrieval_complete && let Some(overlay_remote_root) = overlay_remote_root.as_deref() {
        if let Some(lock) = source_authority_lock.as_mut() {
            lock.ensure_held()?;
        }
        if let Some(lock) = source_pair_lock.as_mut() {
            lock.ensure_held()?;
        }
        let retirement = if let Some(session) = recovery_session.as_mut() {
            session.retire_source_tree(&pipeline).await
        } else {
            anyhow::ensure!(
                retained_source_root.is_none(),
                "owned source retention requires its persisted recovery session"
            );
            pipeline
                .reap_remote_tree(&worker_config, overlay_remote_root)
                .await
        };
        match retirement {
            Ok(()) => {
                if let Some(retained) = retained_source_root.as_deref() {
                    reporter.verbose(&format!("[RCH] source tree retained at {retained}"));
                } else {
                    reporter.verbose(&format!(
                        "[RCH] clean-overlay remote root {overlay_remote_root} reaped"
                    ));
                }
            }
            Err(error) => {
                return Err(
                    error.context("remote tree retirement remains pending; use jobs recover")
                );
            }
        }
    }
    if retrieval_complete
        && overlay_remote_root.is_none()
        && let Some(session) = recovery_session.as_mut()
    {
        session.tree_retired()?;
    }
    if retrieval_complete && let Some(lock) = source_pair_lock.take() {
        // The explicit acknowledgment also verifies that the root is gone.
        // Never release this lease from an error/Drop path: a remote process
        // or transfer may still be alive after its client disconnects.
        lock.release().await?;
        if let Some(session) = recovery_session.as_mut() {
            session.pair_released()?;
        }
    }
    if retrieval_complete && let Some(lock) = source_authority_lock.take() {
        lock.release().await?;
        if let Some(session) = recovery_session.as_mut() {
            session.sources_released()?;
        }
    }
    if retrieval_complete && let Some(session) = recovery_session.as_mut() {
        session.retire_returned().await?;
    }

    if clean_overlay_cargo
        && result.exit_code == 113
        && stderr_capture.contains("RCH-E413 clean-overlay unselected Cargo configuration")
    {
        return Err(clean_overlay_source_policy_failure(
            &normalized_project_root,
            &worker_config.id.to_string(),
            "Worker refused unselected Cargo home or ancestor configuration before starting Cargo"
                .to_owned(),
            true,
        )
        .into());
    }

    // Machine mode also records successful builds for timing comparisons.
    // Wait for required outputs and retirement before recording success.
    if feedback_visible {
        render_compile_summary(
            &console,
            output_ctx,
            worker,
            build_id,
            &sync_result,
            result.duration_ms,
            artifacts_result.as_ref(),
            // A `cargo run` executable left on the worker was skipped, not lost.
            (artifacts_failed && !(platform_rejected && program_run)) || collection_error.is_some(),
            cache_hit(&sync_result),
            succeeded,
        );
    }
    if succeeded {
        let artifacts_summary = artifacts_result.as_ref().map(|artifact| ArtifactSummary {
            files: u64::from(artifact.files_transferred),
            bytes: artifact.bytes_transferred,
        });
        let summary = {
            let state = ui_state.borrow();
            CelebrationSummary::new(project_id.clone(), result.duration_ms)
                .worker(worker_config.id.as_str())
                .crates_compiled(state.crates_compiled)
                .artifacts(artifacts_summary)
                .cache_hit(Some(cache_hit(&sync_result)))
                .target(detect_target_label(command, &state.output))
                .quiet(reporter.visibility == OutputVisibility::None)
        };
        CompletionCelebration::new(summary).record_and_render(output_ctx);
    }

    let mut disk_roots: Vec<String> = sync_plan
        .iter()
        .map(|entry| entry.remote_root.clone())
        .collect();
    disk_roots.push(pipeline.remote_cargo_target_dir());
    disk_roots.sort();
    disk_roots.dedup();
    let (disk_peak_output_bytes, disk_observation) = disk_usage.borrow().learning_measurements();
    let worker_timing = {
        let usage = disk_usage.borrow();
        usage
            .worker_timing
            .filter(|_| usage.supervisor_wait.is_some() && usage.matches_exit(result.exit_code))
    };
    Ok(RemoteExecutionResult {
        supervisor_wait: disk_usage.borrow().supervisor_wait,
        worker_timing,
        deadline_triggered: result.exit_code == 137 && deadline_triggered.get(),
        exit_code,
        collection_failure: collection_error.map(|code| CollectionFailure {
            code,
            payload_exit_code: result.exit_code,
        }),
        stderr: stderr_capture,
        duration_ms: result.duration_ms,
        timing,
        transfer: transfer_counts(&sync_result, artifacts_result.as_ref(), &exec_dir_stats),
        result_dirs: exec_dir_stats,
        disk_roots,
        disk_peak_output_bytes,
        disk_raised_growth_bytes: disk_usage.borrow().finished_growth(),
        disk_observation,
        largest_process_bytes: disk_usage.borrow().largest_process_bytes,
        build_memory_bytes: disk_usage.borrow().build_memory_bytes,
        cargo_stdout,
        source_sync: None,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_run_reason_uses_returned_evidence_and_never_guesses_from_cargo_101() {
        use super::*;
        use rch_telemetry::protocol::TestRunReason::*;

        for (exit, deadline, lines, expected, code) in [
            (0, false, "error[E0425]: ignored example", Passed, None),
            (
                101,
                false,
                "test result: FAILED. 3 passed; 1 failed; 0 ignored",
                TestsFailed,
                None,
            ),
            (
                100,
                false,
                "  Summary [   0.081s] 4 tests run: 3 passed, 1 failed, 0 skipped",
                TestsFailed,
                None,
            ),
            (
                101,
                false,
                "\x1b[1m\x1b[91merror[E0425]\x1b[0m: cannot find value `n` in this scope",
                BuildFailed,
                None,
            ),
            (
                101,
                false,
                "error: could not compile `app` (lib test) due to 1 previous error",
                BuildFailed,
                None,
            ),
            (
                74,
                false,
                "RCH_SOURCE_FRESHNESS_UNAVAILABLE: worker requires update",
                WorkerRefused,
                Some("RCH_SOURCE_FRESHNESS_UNAVAILABLE"),
            ),
            (
                120,
                false,
                "[RCH] RCH-E330: admission",
                WorkerRefused,
                Some("RCH-E330"),
            ),
            (124, false, "", TimedOut, None),
            (137, true, "", TimedOut, None),
            (137, false, "", Killed, None),
            (143, false, "", Killed, None),
            (
                101,
                false,
                "Summary [0.20s] 5 tests run: 5 passed, 0 failed\nRCH_SOURCE_RETAINED",
                Failed,
                None,
            ),
            (
                101,
                false,
                "error: test failed\nRCH-E3300: unknown\nexample RCH-E301",
                Failed,
                None,
            ),
            (255, false, "", Failed, None),
        ] {
            let mut observed = TestRunEvidence::default();
            for line in lines.lines() {
                observed.observe(Some(CompilationKind::CargoTest), line);
            }
            let mut record = TestRunRecord::new(
                "p".into(),
                "w".into(),
                "cargo test".into(),
                CompilationKind::CargoTest,
                exit,
                5,
            );
            observed.apply(&mut record, deadline);
            let parsed = TestRunRecord::from_json(&record.to_json().unwrap()).unwrap();
            assert_eq!(parsed.reason, Some(expected), "{lines}");
            assert_eq!(parsed.rch_code.as_deref(), code, "{lines}");
        }
    }

    /// bd-wr7tc: workers built with their own default toolchain, because the
    /// shells around Cargo hid it from the code that hands the toolchain over.
    #[cfg(unix)]
    #[test]
    fn selected_toolchain_reaches_cargo_through_each_wrapper() {
        use super::*;

        // Not the default temp dir: the clean-overlay guard refuses a Cargo
        // configuration in any ancestor, and rch puts TMPDIR in the project.
        let root = tempfile::Builder::new()
            .prefix("rch-toolchain-launch-")
            .tempdir_in("/tmp")
            .unwrap();
        for (name, content) in [
            (
                "rustup",
                "#!/bin/sh\ncase \"$1 $2\" in\n\
                 'which rustc') echo \"/toolchains/${RUSTUP_TOOLCHAIN:-nightly}/bin/rustc\" ;;\n\
                 'which --toolchain') echo \"/toolchains/$3/bin/rustc\" ;;\n\
                 *) exit 2 ;;\nesac\n",
            ),
            (
                "cargo",
                "#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \
                 \"${RUSTUP_TOOLCHAIN-unset}\" \"${GIT_COMMIT-unset}\" \
                 \"$CARGO_UNSTABLE_GC $CARGO_CACHE_GLOBAL_CLEAN_MAX_SRC_AGE\
                 \x20$CARGO_CACHE_GLOBAL_CLEAN_MAX_GIT_CO_AGE\
                 \x20$CARGO_CACHE_GLOBAL_CLEAN_MAX_GIT_DB_AGE\" \"$*\"\n",
            ),
        ] {
            let path = root.path().join(name);
            std::fs::write(&path, content).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let worker = WorkerId::new("toolchain-launch");
        let command = "cargo check --locked";
        let pipeline = TransferPipeline::new(
            root.path().to_path_buf(),
            "toolchain-launch".into(),
            "abc123".into(),
            TransferConfig::default(),
        )
        .with_cargo_disk_cache(command, &worker);
        assert!(pipeline.uses_managed_cargo_cache());
        let clean = super::super::cargo_target_dir::guard_clean_overlay_cargo_config(
            command,
            root.path().to_str().unwrap(),
        )
        .unwrap();
        let owned = guard_owned_source_content_cargo_config(command, &[]).unwrap();
        let aliases = std::collections::HashMap::from([("GIT_COMMIT".into(), "0123abc".into())]);
        let dated = ToolchainInfo::new("nightly", Some("2026-08-31".into()), "nightly-2026-08-31");
        let own = ToolchainInfo::new("nightly", None, "nightly");
        for guarded in [None, Some(clean.as_str()), Some(owned.as_str())] {
            for (aliases, commit) in [(None, "unset"), (Some(&aliases), "0123abc")] {
                for (toolchain, expected) in [
                    (Some(&dated), "nightly-2026-08-31"),
                    // What the worker selects itself needs no handover.
                    (Some(&own), "unset"),
                    (None, "unset"),
                ] {
                    let launched = launch_command(
                        &pipeline,
                        command,
                        guarded,
                        aliases,
                        &worker,
                        toolchain,
                        &[],
                    );
                    let output = std::process::Command::new("/bin/sh")
                        .args(["-c", &launched])
                        .current_dir(root.path())
                        .env_clear()
                        .env("PATH", format!("{}:/usr/bin:/bin", root.path().display()))
                        .env("RCH_CH_BASE", root.path())
                        .output()
                        .unwrap();
                    assert!(output.status.success(), "{launched}: {output:?}");
                    assert_eq!(
                        String::from_utf8_lossy(&output.stdout),
                        format!("{expected}|{commit}|true 14days 14days 14days|check --locked\n"),
                        "{launched}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_run_reason_matches_the_selected_harness_and_ignores_lookalikes() {
        use super::*;
        use CompilationKind::{BunTest, CargoNextest, CargoTest, GoTest};
        use rch_telemetry::protocol::TestRunReason::*;

        for (kind, lines, expected) in [
            (
                GoTest,
                "--- FAIL: TestRead/subcase (0.01s)\nFAIL",
                TestsFailed,
            ),
            (GoTest, "FAIL\texample.org/pkg [build failed]", BuildFailed),
            (
                GoTest,
                r#"{"Action":"fail","Package":"example.org/pkg","Test":"TestRead"}"#,
                TestsFailed,
            ),
            (
                GoTest,
                r#"{"Action":"fail","Package":"pkg","FailedBuild":"other"}"#,
                BuildFailed,
            ),
            (
                GoTest,
                r#"{"Action":"build-fail","ImportPath":"pkg"}"#,
                BuildFailed,
            ),
            (GoTest, r#"{"Action":"fail","Package":"pkg"}"#, Failed),
            (
                GoTest,
                r#"{"Action":"output","Output":"--- FAIL: TestRead (0.01s)"}"#,
                Failed,
            ),
            (
                GoTest,
                "--- FAIL: example\nFAIL\nerror[E0308]: example",
                Failed,
            ),
            (
                BunTest,
                " 0 pass\n 2 skip\n 1 todo\n \x1b[31m1 fail\x1b[0m",
                TestsFailed,
            ),
            (BunTest, "1 pass\n0 fail", Failed),
            (BunTest, "1 pass\nsample output\n1 fail", Failed),
            (BunTest, "1 fail\ntest result: FAILED. 1 failed", Failed),
            (
                CargoTest,
                r#"{"reason":"build-finished","success":false}"#,
                BuildFailed,
            ),
            (
                CargoTest,
                r#"{"reason":"compiler-message","message":{"level":"error"}}"#,
                BuildFailed,
            ),
            (
                CargoTest,
                r#"{"reason":"compiler-message","message":{"level":"warning","message":"error"}}"#,
                Failed,
            ),
            (
                CargoNextest,
                r#"{"type":"test","event":"failed","name":"read"}"#,
                TestsFailed,
            ),
            (
                CargoTest,
                r#"{"type":"suite","event":"failed","failed":1}"#,
                TestsFailed,
            ),
            (
                CargoTest,
                r#"{"type":"suite","event":"failed","failed":0}"#,
                Failed,
            ),
            (
                CargoTest,
                r#"{"reason":"build-finished","success":"false"}"#,
                Failed,
            ),
            (
                CargoTest,
                r#"{"reason":"build-finished","success":false"#,
                Failed,
            ),
            (
                CargoTest,
                "0 pass\n1 fail\n--- FAIL: TestRead (0.01s)",
                Failed,
            ),
            (CargoTest, "test result: FAILEDNESS", Failed),
        ] {
            let mut observed = TestRunEvidence::default();
            for line in lines.lines() {
                observed.observe(Some(kind), line);
            }
            for (exit, deadline, verdict) in [
                (1, false, expected),
                (0, false, Passed),
                (143, false, Killed),
                (137, true, TimedOut),
            ] {
                let mut record =
                    TestRunRecord::new("p".into(), "w".into(), "test".into(), kind, exit, 5);
                observed.apply(&mut record, deadline);
                assert_eq!(record.reason, Some(verdict), "{kind:?} {lines}");
                assert_eq!(record.exit_code, exit);
                assert!(record.rch_code.is_none());
            }
        }
    }

    #[test]
    fn source_only_success_requires_every_original_root_and_mode() {
        use super::*;

        let entry = |name: &str, mode| SyncClosurePlanEntry {
            local_root: PathBuf::from(format!("/caller/{name}")),
            project_id: name.to_owned(),
            root_hash: format!("hash-{name}"),
            remote_root: format!("/worker/{name}"),
            is_primary: name == "app",
            mode,
        };
        let plan = vec![
            entry("workspace", SyncClosureMode::WorkspaceMetadata),
            entry("app", SyncClosureMode::Full),
            entry("dependency", SyncClosureMode::Full),
        ];
        let complete: Vec<_> = plan
            .iter()
            .rev()
            .cloned()
            .map(|entry| (entry, SyncRootOutcome::Synced))
            .collect();
        let report = completed_source_sync_report(&plan, &complete).unwrap();
        assert_eq!(report, source_sync_report(plan.iter()));
        assert_eq!(report.roots.len(), 3);
        assert_eq!(report.roots[2].mode, "workspace_metadata");
        assert!(completed_source_sync_report(&plan, &complete[..2]).is_err());
        for outcome in [
            SyncRootOutcome::Skipped {
                reason: "transfer estimate".into(),
            },
            SyncRootOutcome::Failed {
                error: "receiver disconnected".into(),
            },
        ] {
            let mut partial = complete.clone();
            partial[0].1 = outcome;
            assert!(completed_source_sync_report(&plan, &partial).is_err());
        }
        let mut duplicate = complete.clone();
        duplicate.push(complete[0].clone());
        assert!(completed_source_sync_report(&plan, &duplicate).is_err());
        let mut remapped = complete.clone();
        remapped[0].0.remote_root = "/worker/unadmitted".into();
        assert!(completed_source_sync_report(&plan, &remapped).is_err());
        let mut wrong_mode = complete;
        wrong_mode[0].0.mode = SyncClosureMode::WorkspaceMetadata;
        assert!(completed_source_sync_report(&plan, &wrong_mode).is_err());
        assert!(completed_source_sync_report(&[], &[]).is_err());
    }

    fn staging_worker(remote_base: Option<&str>) -> super::SelectedWorker {
        super::SelectedWorker {
            id: super::WorkerId::new("staging-worker"),
            host: "must-not-connect.invalid".into(),
            user: "builder".into(),
            identity_file: "/unused/key".into(),
            remote_base: remote_base.map(str::to_owned),
            slots_available: 8,
            reserved_slots: Some(2),
            selection_us: None,
            queue_timing_v1: None,
            speed_score: 90.0,
            declared_os: Some("macos".into()),
            project_lane: 0,
            memory: None,
            disk_budget: None,
        }
    }

    #[test]
    fn selected_remote_base_is_scoped_to_the_worker_and_isolated_attempt() {
        use super::*;

        let controller = PathTopologyPolicy::default();
        let original = TransferConfig::default();
        let mac = staging_worker(Some("/Users/builder/.cache/rch"));
        let linux = staging_worker(Some("/srv/build/rch"));
        let mac_attempt = selected_transfer_config(&mac, original.clone(), &controller, true)
            .expect("selected POSIX staging base");
        let linux_attempt = selected_transfer_config(&linux, original.clone(), &controller, true)
            .expect("retry resolves its own worker independently");
        assert_eq!(mac_attempt.remote_base, "/Users/builder/.cache/rch");
        assert_eq!(linux_attempt.remote_base, "/srv/build/rch");
        assert_eq!(original.remote_base, "/data/tmp/rch");
        assert_eq!(
            selected_managed_cargo_cache_base(&mac, &mac_attempt, &controller, true),
            Some("/Users/builder/.cache/rch")
        );
        assert_eq!(
            selected_managed_cargo_cache_base(&linux, &linux_attempt, &controller, true),
            Some("/srv/build/rch"),
            "a retry's managed cache follows the newly selected worker"
        );
        assert_eq!(
            selected_managed_cargo_cache_base(&mac, &original, &controller, false),
            None,
            "shared mirrors retain the existing worker cache-base discovery"
        );
        assert_eq!(
            selected_managed_cargo_cache_base(&staging_worker(None), &original, &controller, true,),
            None,
            "isolated workers without an override retain the existing cache policy"
        );
        let literal = staging_worker(Some("/Volumes/build disk/builder's rch/"));
        let literal_attempt =
            selected_transfer_config(&literal, original.clone(), &controller, true).unwrap();
        assert_eq!(
            selected_managed_cargo_cache_base(&literal, &literal_attempt, &controller, true),
            Some("/Volumes/build disk/builder's rch"),
            "the cache uses the normalized literal root frozen for this attempt"
        );
        assert_eq!(
            selected_worker_to_config(&mac).remote_base,
            Some(mac_attempt.remote_base.clone())
        );
        assert_eq!(
            selected_transfer_config(&mac, original.clone(), &controller, false)
                .unwrap()
                .remote_base,
            original.remote_base,
            "shared mirrors do not silently gain staging semantics"
        );
        assert_eq!(
            selected_transfer_config(&staging_worker(None), original.clone(), &controller, true)
                .unwrap()
                .remote_base,
            original.remote_base,
            "workers without an override retain the global staging base"
        );

        for (clean_overlay, source_content_receipt) in [(true, false), (false, true), (true, true)]
        {
            let roots = [
                PathBuf::from(format!("{}/source/job/app", mac_attempt.remote_base)),
                PathBuf::from(format!("{}/source/job/dependency", mac_attempt.remote_base)),
            ];
            let preflight = super::super::ssh::remote_preflight_topology_policy(
                &controller,
                clean_overlay,
                source_content_receipt,
                &mac_attempt.remote_base,
                &roots,
            )
            .unwrap();
            assert_eq!(
                preflight.canonical_root(),
                Path::new(&mac_attempt.remote_base)
            );
            assert_eq!(preflight.alias_root(), preflight.canonical_root());
            let escaped = [roots[0].clone(), PathBuf::from("/data/projects/dependency")];
            assert!(
                super::super::ssh::remote_preflight_topology_policy(
                    &controller,
                    clean_overlay,
                    source_content_receipt,
                    &mac_attempt.remote_base,
                    &escaped,
                )
                .is_err(),
                "every dependency must share the selected worker's staging root"
            );
        }
        let endpoint = selected_worker_to_config(&mac);
        assert_eq!(
            pooled_store_base_for(&endpoint, None, true, &mac_attempt.remote_base),
            Some("/Users/builder/.cache/rch")
        );
        assert_eq!(
            pooled_store_base_for(
                &endpoint,
                Some("/Volumes/build/rch-pools"),
                true,
                &mac_attempt.remote_base
            ),
            Some("/Volumes/build/rch-pools"),
            "an explicit target-store policy remains authoritative"
        );
    }

    #[test]
    fn selected_remote_base_maps_offroot_closure_and_project_lanes() {
        use super::*;

        let controller = PathTopologyPolicy::new(
            PathBuf::from("/scratch/controller"),
            PathBuf::from("/scratch/controller.rch-alias"),
        )
        .with_off_root(true);
        let worker = staging_worker(Some("/Users/builder/.cache/rch"));
        let transfer =
            selected_transfer_config(&worker, TransferConfig::default(), &controller, false)
                .expect("off-root source mode uses worker staging automatically");
        assert_eq!(
            selected_managed_cargo_cache_base(&worker, &transfer, &controller, false),
            Some("/Users/builder/.cache/rch"),
            "off-root source mode routes managed caches through the same worker base"
        );
        let mut roots = Vec::new();
        for name in ["app", "dependency"] {
            let remote = super::super::dependency_closure::map_offroot_sync_root_to_remote_root(
                &controller.canonical_root().join(name),
                name,
                &controller,
                &transfer.remote_base,
            )
            .unwrap();
            let remote = project_lane_remote_root(&remote, 2);
            assert!(remote.starts_with("/Users/builder/.cache/rch/offroot/"));
            assert!(remote.ends_with(&format!("/{name}.rch-lane-2")));
            roots.push(PathBuf::from(remote));
        }
        let preflight = super::super::ssh::remote_preflight_topology_policy(
            &controller,
            false,
            false,
            &transfer.remote_base,
            &roots,
        )
        .unwrap();
        assert_eq!(preflight.canonical_root(), Path::new(&transfer.remote_base));
        assert_eq!(preflight.alias_root(), preflight.canonical_root());
    }

    #[test]
    fn selected_remote_base_rejects_unsafe_or_windows_overrides_before_ssh() {
        use super::*;

        let controller = PathTopologyPolicy::default();
        for invalid in [
            "/",
            "/tmp",
            "~/.cache/rch",
            "/tmp/rch/../other",
            "C:/rch",
            "/tmp/rch\n",
        ] {
            assert!(
                selected_transfer_config(
                    &staging_worker(Some(invalid)),
                    TransferConfig::default(),
                    &controller,
                    true
                )
                .is_err(),
                "invalid selected staging base {invalid:?}"
            );
        }
        let mut windows = staging_worker(Some("/Users/builder/.cache/rch"));
        windows.declared_os = Some("windows".into());
        assert!(
            selected_transfer_config(&windows, TransferConfig::default(), &controller, true)
                .is_err()
        );
        windows.remote_base = None;
        assert!(
            selected_transfer_config(&windows, TransferConfig::default(), &controller, true)
                .is_ok()
        );
    }

    fn disk_usage_capture_fixture() -> (super::TransferPipeline, serde_json::Value) {
        use super::*;

        let pipeline = TransferPipeline::new(
            PathBuf::from("/tmp/disk-usage-capture"),
            "disk-usage-capture".into(),
            "abc123".into(),
            TransferConfig::default(),
        )
        .with_disk_budget(Some(rch_common::BuildDiskBudget {
            max_growth_bytes: 8 << 20,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: 1 << 20,
            warm_policy: None,
        }));
        let pool = rch_common::BuildDiskPool {
            identity: [1; 32],
            state: [2; 32],
            retained_bytes: 10 << 20,
        };
        let usage = serde_json::json!({
            "max_growth_bytes": 8 << 20, "min_free_bytes": 1 << 20,
            "peak_output_bytes": 30 << 20, "peak_growth_bytes": 1 << 20,
            "output_complete": true, "complete": true, "exit_code": 0,
            "incremental": rch_common::BuildDiskObservation {
                version: rch_common::BuildDiskObservation::VERSION,
                baseline_output_bytes: 10 << 20,
                peak_added_output_bytes: 1 << 20,
                peak_free_drop_bytes: 1 << 20,
                baseline_pool: pool,
                final_pool: rch_common::BuildDiskPool {
                    state: [3; 32],
                    retained_bytes: 11 << 20,
                    ..pool
                },
            },
        });
        (pipeline, usage)
    }

    fn disk_usage_capture_line(
        pipeline: &super::TransferPipeline,
        usage: &serde_json::Value,
    ) -> String {
        let setup_marker = pipeline.remote_process_setup_marker();
        let deadline = setup_marker.strip_suffix("_IDENTITY_UNAVAILABLE").unwrap();
        format!("{deadline}_DISK_USAGE:{usage}\n")
    }

    #[test]
    fn worker_timing_requires_a_consistent_wait_without_changing_completion() {
        use super::*;
        use serde_json::json;
        let (pipeline, mut usage) = disk_usage_capture_fixture();
        let timing = json!({"request": 91, "admission_ns": 10, "execution_ns": 30});
        usage["worker_timing_v1"] = timing.clone();
        let mut no_wait = DiskUsageCapture::default();
        assert!(no_wait.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
        assert!(no_wait.worker_timing.is_none());
        usage["wait_v1"] = json!({"exited": 0});
        let good = disk_usage_capture_line(&pipeline, &usage);
        for damaged in [
            json!(null),
            json!({"request": 91, "admission_ns": 10, "execution_ns": -1}),
            json!({"request": 92, "admission_ns": 10, "execution_ns": 30}),
        ] {
            let mut observed = DiskUsageCapture::default();
            assert!(observed.capture(&pipeline, &good));
            assert!(observed.capture(&pipeline, &good));
            assert_eq!(observed.worker_timing.unwrap().execution_ns, 30);
            usage["worker_timing_v1"] = damaged;
            assert!(observed.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
            assert!(observed.capture(&pipeline, &good));
            assert!(observed.worker_timing.is_none());
            assert!(observed.supervisor_wait.is_some());
            assert!(observed.matches_exit(0));
        }
    }

    #[test]
    fn wait_receipts_need_matching_exit_and_consistent_evidence_across_replay() {
        use super::*;
        use rch_common::process_identity::SupervisorWait;
        use serde_json::json;
        let (pipeline, mut usage) = disk_usage_capture_fixture();
        usage["exit_code"] = json!(137);
        for (raw, expected) in [
            (json!({"exited":137}), Some(SupervisorWait::Exited(137))),
            (json!({"signaled":9}), Some(SupervisorWait::Signaled(9))),
            (json!({"signaled":4}), None),
            (json!({"exited":138}), None),
            (json!({"exited":137,"signaled":9}), None),
            (json!({"unknown":137}), None),
            (json!(null), None),
        ] {
            let mut captured = DiskUsageCapture::default();
            usage["wait_v1"] = raw;
            let line = disk_usage_capture_line(&pipeline, &usage);
            assert!(captured.capture(&pipeline, &line));
            assert!(captured.capture(&pipeline, &line));
            assert!(captured.matches_exit(137));
            assert_eq!(captured.supervisor_wait, expected);
            usage["wait_v1"] = json!({"exited":137});
            assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
            assert!(captured.capture(&pipeline, &line));
            assert_eq!(
                captured.supervisor_wait,
                expected.filter(|w| matches!(w, SupervisorWait::Exited(_)))
            );
        }
    }

    /// bd-rm713: `exit(-1)` is 255, the status SSH uses for a lost connection.
    #[test]
    fn only_a_supervised_exit_255_counts_as_the_programs_own() {
        use super::*;
        use serde_json::json;
        let (pipeline, mut usage) = disk_usage_capture_fixture();
        // No receipt at all, as after a connection that broke during the run.
        assert!(!DiskUsageCapture::default().observed_exit_255());
        for (exit_code, wait, own) in [
            (255, json!({"exited":255}), true),
            // A worker too old to record what it waited for.
            (255, json!(null), false),
            // The build ended with 0, then its launcher or the connection failed.
            (0, json!({"exited":0}), false),
            (137, json!({"signaled":9}), false),
        ] {
            usage["exit_code"] = json!(exit_code);
            usage["wait_v1"] = wait;
            let mut captured = DiskUsageCapture::default();
            assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
            assert_eq!(captured.observed_exit_255(), own, "{usage}");
            // A second, different receipt makes both worthless.
            usage["exit_code"] = json!(1);
            usage["wait_v1"] = json!({"exited":1});
            assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
            assert!(!captured.observed_exit_255());
        }
        for (exit_code, own_255, confirmed) in [
            (0, false, true),
            (254, false, true),
            (255, false, false),
            (255, true, true),
            (-1, false, false),
            (-1, true, false),
        ] {
            let result = confirm_source_pair_execution(None, exit_code, own_255);
            assert_eq!(result.is_ok(), confirmed, "{exit_code} {own_255}");
            assert!(
                result
                    .err()
                    .is_none_or(|error| error.is::<crate::transfer::RemoteExecutionUnconfirmed>())
            );
        }
    }

    #[test]
    fn partial_disk_scans_confirm_completion_without_teaching_smaller_budgets() {
        use super::*;

        for output_complete in [Some(true), Some(false), None] {
            for status in [0, 37] {
                let (pipeline, mut usage) = disk_usage_capture_fixture();
                usage["exit_code"] = status.into();
                match output_complete {
                    Some(complete) => usage["output_complete"] = complete.into(),
                    None => {
                        usage.as_object_mut().unwrap().remove("output_complete");
                    }
                }
                if output_complete == Some(false) {
                    usage["incremental"] = serde_json::Value::Null;
                }
                let line = disk_usage_capture_line(&pipeline, &usage);
                let mut captured = DiskUsageCapture::default();
                assert!(captured.capture(&pipeline, &line));
                // Re-reading an identical durable receipt preserves the
                // same completion as the streamed receipt.
                assert!(captured.capture(&pipeline, &line));
                assert!(!captured.is_missing());
                assert!(captured.matches_exit(status));
                assert!(!captured.matches_exit(137));
                assert_eq!(captured.peak_output_bytes, Some(30 << 20));
                let expected = if output_complete == Some(true) {
                    (
                        Some(30 << 20),
                        Some(serde_json::from_value(usage["incremental"].clone()).unwrap()),
                    )
                } else {
                    (None, None)
                };
                assert_eq!(captured.learning_measurements(), expected);
                assert!(
                    pipeline
                        .ensure_remote_disk_budget(&rch_common::CommandResult {
                            exit_code: status,
                            stderr: line,
                            stdout: String::new(),
                            duration_ms: 0,
                        })
                        .is_ok()
                );
            }
        }
    }

    /// bd-xpan4.10: most large builds have no complete observation, and what
    /// they grew by must reach the daemon all the same. A raised budget changes
    /// nothing about that (bd-vc7ab).
    #[test]
    fn a_finished_build_reports_its_growth_when_nothing_else_teaches_it() {
        use super::*;

        let (mut pipeline, mut usage) = disk_usage_capture_fixture();
        pipeline = pipeline.with_disk_budget(Some(rch_common::BuildDiskBudget {
            max_growth_bytes: 8 << 20,
            uncapped_growth_bytes: None,
            growth_limit_bytes: Some(32 << 20),
            min_free_bytes: 1 << 20,
            warm_policy: None,
        }));
        let observation = usage["incremental"].clone();
        let raised = serde_json::json!(12 << 20);
        for (growth, granted) in [(5_u64 << 20, serde_json::Value::Null), (9 << 20, raised)] {
            usage["peak_growth_bytes"] = growth.into();
            usage["granted_growth_bytes"] = granted;
            for (incremental, complete, reported) in [
                (serde_json::Value::Null, true, Some(growth)),
                (observation.clone(), true, None),
                (serde_json::Value::Null, false, None),
            ] {
                usage["incremental"] = incremental;
                usage["output_complete"] = complete.into();
                let mut captured = DiskUsageCapture::default();
                let line = disk_usage_capture_line(&pipeline, &usage);
                assert!(captured.capture(&pipeline, &line));
                assert!(captured.capture(&pipeline, &line));
                assert_eq!(captured.finished_growth(), reported, "{usage}");
            }
        }
        usage["output_complete"] = true.into();
        let mut captured = DiskUsageCapture::default();
        assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
        usage["peak_growth_bytes"] = (10 << 20).into();
        assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
        assert!(captured.conflict);
        assert_eq!(captured.finished_growth(), None);
    }

    /// bd-4uo9p: the memory that a build held does not depend on its output, so
    /// nothing that spoils the disk figures may lose it.
    #[test]
    fn the_memory_of_a_build_outlasts_incomplete_disk_figures() {
        use super::*;

        let (pipeline, mut usage) = disk_usage_capture_fixture();
        let mut captured = DiskUsageCapture::default();
        // An older worker does not report it.
        assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
        let memory =
            |seen: &DiskUsageCapture| (seen.largest_process_bytes, seen.build_memory_bytes);
        assert_eq!(memory(&captured), (None, None));

        usage["largest_process_bytes"] = (24_u64 << 30).into();
        usage["build_memory_bytes"] = (40_u64 << 30).into();
        assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
        assert_eq!(memory(&captured), (Some(24 << 30), Some(40 << 30)));

        usage["largest_process_bytes"] = (3_u64 << 30).into();
        usage["build_memory_bytes"] = (4_u64 << 30).into();
        usage["output_complete"] = false.into();
        usage["incremental"] = serde_json::Value::Null;
        assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
        assert!(captured.conflict);
        assert_eq!(captured.finished_growth(), None);
        assert_eq!(memory(&captured), (Some(24 << 30), Some(40 << 30)));
    }

    #[test]
    fn disk_usage_capture_rejects_conflicting_raw_measurements_and_coverage() {
        use super::*;

        let (pipeline, usage) = disk_usage_capture_fixture();
        for (field, replacement) in [
            ("peak_output_bytes", serde_json::json!(31 << 20)),
            ("exit_code", serde_json::json!(37)),
            ("output_complete", serde_json::json!(false)),
            ("incremental", serde_json::Value::Null),
        ] {
            let mut captured = DiskUsageCapture::default();
            assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &usage)));
            let mut changed = usage.clone();
            changed[field] = replacement;
            assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &changed)));
            assert!(captured.conflict, "{field} conflict was lost");
            assert!(!captured.matches_exit(0));
            assert_eq!(captured.learning_measurements(), (None, None));
        }

        // Partial scans are still compared using their real measured peaks,
        // even though neither receipt is eligible for footprint learning.
        let mut partial = usage;
        partial["output_complete"] = false.into();
        partial["incremental"] = serde_json::Value::Null;
        let mut captured = DiskUsageCapture::default();
        assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &partial)));
        partial["peak_output_bytes"] = (31 << 20).into();
        assert!(captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &partial)));
        assert!(!captured.matches_exit(0));
        assert_eq!(captured.peak_output_bytes, Some(31 << 20));
        assert_eq!(captured.learning_measurements(), (None, None));
    }

    #[test]
    fn disk_usage_capture_requires_boolean_coverage_and_valid_completion() {
        use super::*;

        let (pipeline, usage) = disk_usage_capture_fixture();
        for invalid in [
            serde_json::Value::Null,
            serde_json::json!(1),
            serde_json::json!("true"),
        ] {
            let mut changed = usage.clone();
            changed["output_complete"] = invalid;
            let mut captured = DiskUsageCapture::default();
            assert!(!captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &changed)));
            assert!(captured.is_missing());
        }
        let mut unfinished = usage.clone();
        unfinished["complete"] = false.into();
        let mut captured = DiskUsageCapture::default();
        assert!(!captured.capture(&pipeline, &disk_usage_capture_line(&pipeline, &unfinished)));
        assert!(captured.is_missing());
        let (other, _) = disk_usage_capture_fixture();
        assert!(!captured.capture(&other, &disk_usage_capture_line(&pipeline, &usage)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_clean_overlay_selection_includes_pinned_controls_without_receipt() {
        use super::super::go_workspace::GoSourcePlan;
        use super::*;

        let storage = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
        let root = storage.join("project");
        std::fs::create_dir(&root).unwrap();
        let manifest = "module example.invalid/selection\n\ngo 1.23\n";
        std::fs::write(root.join("go.mod"), manifest).unwrap();
        std::fs::write(root.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        std::fs::write(root.join("removed.txt"), "selected deletion\n").unwrap();
        git_output(&root, &["init", "-q", "-b", "main"])
            .await
            .unwrap();
        git_output(&root, &["add", "."]).await.unwrap();
        git_output(
            &root,
            &[
                "-c",
                "user.name=RCH Test",
                "-c",
                "user.email=rch-test@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "-q",
                "--no-gpg-sign",
                "-m",
                "selected Go base",
            ],
        )
        .await
        .unwrap();
        std::fs::write(
            root.join("main.go"),
            "package main\nfunc main() { println(1) }\n",
        )
        .unwrap();
        std::fs::rename(
            root.join("removed.txt"),
            storage.join("retained-removed.txt"),
        )
        .unwrap();
        std::fs::write(root.join("ambient.go"), "unselected working-tree input\n").unwrap();
        let spec = prepare_clean_overlay_spec(
            &root,
            Some("HEAD".into()),
            true,
            vec![PathBuf::from("main.go"), PathBuf::from("removed.txt")],
            false,
        )
        .await
        .unwrap()
        .unwrap();
        let pipeline = spec
            .upload_overlay_only(TransferPipeline::new(
                root.clone(),
                "go-selection".into(),
                "selection-hash".into(),
                TransferConfig::default(),
            ))
            .unwrap();
        let overlay_only = pipeline
            .enumerate_source_content_selection()
            .await
            .unwrap()
            .0;
        assert_eq!(overlay_only, vec![PathBuf::from("main.go")]);
        let selected = go_source_files_for_transfer(&root, &pipeline, None, Some(&spec))
            .await
            .unwrap();
        assert!(selected.contains(&PathBuf::from("go.mod")));
        assert!(selected.contains(&PathBuf::from("main.go")));
        assert!(!selected.contains(&PathBuf::from("removed.txt")));
        assert!(!selected.contains(&PathBuf::from("ambient.go")));
        let plan = GoSourcePlan {
            source_root: root.clone(),
            selected_module: Some(root.join("go.mod")),
            workspace: None,
            vendor_directory: None,
            required_files: [(root.join("go.mod"), manifest.to_owned())].into(),
            absent_files: vec![root.join("go.sum")],
            workspace_edit_args: Vec::new(),
        };
        let topology = PathTopologyPolicy::new(storage.clone(), storage.join("alias"));
        super::super::artifact_patterns::direct_compiler::verify_go_source_selection(
            &plan, &root, &selected, &topology,
        )
        .unwrap();
        let base_only = prepare_clean_overlay_spec(&root, Some("HEAD".into()), true, vec![], true)
            .await
            .unwrap()
            .unwrap();
        let base_selected = go_source_files_for_transfer(&root, &pipeline, None, Some(&base_only))
            .await
            .unwrap();
        assert!(base_selected.contains(&PathBuf::from("go.mod")));
        assert!(base_selected.contains(&PathBuf::from("removed.txt")));
        assert!(!base_selected.contains(&PathBuf::from("ambient.go")));

        // Expanding the overlay image must not admit an excluded control in
        // the ordinary rsync path, nor relax byte and absent-file witnesses.
        std::fs::write(root.join(".rchignore"), "go.mod\n").unwrap();
        let ordinary = TransferPipeline::new(
            root.clone(),
            "go-selection".into(),
            "selection-hash".into(),
            TransferConfig::default(),
        );
        let ordinary_selected = go_source_files_for_transfer(&root, &ordinary, None, None)
            .await
            .unwrap();
        assert!(!ordinary_selected.contains(&PathBuf::from("go.mod")));
        assert!(
            super::super::artifact_patterns::direct_compiler::verify_go_source_selection(
                &plan,
                &root,
                &ordinary_selected,
                &topology,
            )
            .is_err()
        );
        std::fs::write(root.join("go.mod"), "module example.invalid/changed\n").unwrap();
        assert!(
            super::super::artifact_patterns::direct_compiler::verify_go_source_selection(
                &plan, &root, &selected, &topology,
            )
            .is_err()
        );
        std::fs::write(root.join("go.mod"), manifest).unwrap();
        std::fs::write(root.join("go.sum"), "newly appeared\n").unwrap();
        assert!(
            super::super::artifact_patterns::direct_compiler::verify_go_source_selection(
                &plan, &root, &selected, &topology,
            )
            .is_err()
        );
    }

    #[test]
    fn native_repository_plan_retains_full_source_authority_and_member_destinations() {
        use super::*;

        let storage = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
        let repository = storage.join("repository");
        let first = repository.join("components/first");
        let second = repository.join("components/second");
        for directory in [&first, &second, &repository.join(".git")] {
            std::fs::create_dir_all(directory).unwrap();
        }
        let topology =
            PathTopologyPolicy::new(storage.clone(), storage.join("alias")).with_off_root(true);
        let first_root =
            native_repository_source_root(&first, Some(CompilationKind::Make), &topology)
                .unwrap()
                .unwrap();
        let second_root =
            native_repository_source_root(&second, Some(CompilationKind::Gcc), &topology)
                .unwrap()
                .unwrap();
        assert_eq!(first_root, repository);
        assert_eq!(second_root, first_root);
        let mut plan =
            build_native_sync_closure_plan(&first_root, "native-hash", &topology).unwrap();
        assert_eq!(
            plan,
            build_native_sync_closure_plan(&second_root, "native-hash", &topology).unwrap(),
            "sibling invocations must overlap on their complete source authority"
        );
        plan[0].remote_root =
            super::super::dependency_closure::map_offroot_sync_root_to_remote_root(
                &plan[0].local_root,
                &plan[0].project_id,
                &topology,
                "/worker/staging",
            )
            .unwrap();
        assert!(plan[0].remote_root.starts_with("/worker/staging/offroot/"));
        assert!(plan[0].remote_root.ends_with("/repository"));
        plan[0].remote_root = project_lane_remote_root(&plan[0].remote_root, 2);
        let authority = source_namespace::build_source_roots(
            &plan,
            None,
            None,
            None,
            Some("/worker/granted/target"),
        );
        assert!(authority.contains(&plan[0].remote_root));
        assert!(authority.contains(&"/worker/granted/target".to_owned()));
        assert_eq!(authority.len(), 2);
        for invocation in [&first, &second] {
            let remote_cwd = super::super::node_workspace::remote_invocation_root(
                &plan[0].remote_root,
                &first_root,
                invocation,
            )
            .unwrap();
            assert_eq!(
                remote_cwd,
                format!(
                    "{}/{}",
                    plan[0].remote_root,
                    invocation.strip_prefix(&repository).unwrap().display()
                )
            );
            assert!(!authority.contains(&remote_cwd));
            let pipeline = TransferPipeline::new(
                first_root.clone(),
                plan[0].project_id.clone(),
                "native-hash".into(),
                TransferConfig::default(),
            )
            .with_remote_path_override(&plan[0].remote_root)
            .with_remote_cargo_target_dir_override("/worker/granted/target")
            .with_build_id(Some(42));
            let execution = invocation_execution_pipeline(pipeline, invocation, &remote_cwd);
            assert_eq!(execution.remote_path(), remote_cwd);
            assert_eq!(
                execution.remote_cargo_target_dir(),
                "/worker/granted/target"
            );
            assert_eq!(
                execution.remote_pgid_file_path(),
                Some(TransferPipeline::remote_pgid_file_path_for_root(
                    &remote_cwd,
                    42
                ))
            );
            let retrieval = execution.local_artifact_retrieval_for_test(
                &WorkerConfig::default(),
                &repository,
                &["build/**".into()],
            );
            assert_eq!(
                retrieval.as_std().get_args().last().unwrap(),
                std::ffi::OsStr::new(&format!("{}/", invocation.display()))
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_repository_source_sync_builds_fresh_siblings_without_exposing_excluded_inputs()
    {
        use super::*;
        use rch_common::test_guard;
        use tokio::process::Command;

        async fn output(command: &mut Command) -> std::process::Output {
            rch_common::ssh::capture_control_output(
                command,
                None,
                64 * 1024,
                64 * 1024,
                // Only stops a hang. On a busy worker 20 s was too short for
                // these real tools (bd-hlz1y).
                tokio::time::Instant::now() + Duration::from_secs(120),
            )
            .await
            .expect("real Git, rsync, Make and GCC must complete the native source regression")
        }

        fn make(directory: &Path) -> Command {
            let mut command = Command::new("make");
            command
                .args(["--no-print-directory", "-j1"])
                .current_dir(directory);
            for variable in [
                "MAKEFLAGS",
                "MFLAGS",
                "GNUMAKEFLAGS",
                "MAKEFILES",
                "DEPENDENCIES_OUTPUT",
                "SUNPRO_DEPENDENCIES",
            ] {
                command.env_remove(variable);
            }
            command
        }

        let _guard = test_guard!();
        let storage = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
        let repository = storage.join("native repository");
        let invocation = repository.join("components/app[1]");
        let shared = repository.join("components/shared");
        let old_root = storage.join("worker-cwd-only");
        let worker_root = storage.join("worker-repository");
        let relative = Path::new("components/app[1]");
        let old_cwd = old_root.join(relative);
        let worker_cwd = worker_root.join(relative);
        for directory in [
            invocation.join("build"),
            invocation.join("nested"),
            shared.clone(),
            old_cwd.clone(),
            worker_cwd.clone(),
            worker_root.join("components/shared"),
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        git_output(&repository, &["init", "-q"]).await.unwrap();
        let main = b"#include <stdio.h>\nint value(void); int main(void) { printf(\"%d\\n\", value()); return 0; }\n";
        std::fs::write(invocation.join("main.c"), main).unwrap();
        std::fs::write(
            invocation.join("Makefile"),
            b"include ../shared/rules.mk\nbuild/result: main.c ../shared/helper.c ../shared/value.h\n\tmkdir -p build\n\tgcc $(CPPFLAGS) main.c ../shared/helper.c -o build/result\n",
        )
        .unwrap();
        std::fs::write(shared.join("rules.mk"), b"CPPFLAGS := -I../shared\n").unwrap();
        std::fs::write(
            shared.join("helper.c"),
            b"#include \"value.h\"\nint value(void) { return VALUE; }\n",
        )
        .unwrap();
        std::fs::write(shared.join("value.h"), b"#define VALUE 37\n").unwrap();
        std::fs::write(invocation.join("build/result"), b"stale caller output\n").unwrap();
        for path in [
            invocation.join("private.txt"),
            invocation.join("config-private.txt"),
            invocation.join("nested/private.txt"),
            invocation.join("nested/key.pem"),
            shared.join("private.pem"),
            repository.join("root-private.txt"),
            repository.join(".env"),
        ] {
            std::fs::write(path, b"private fixture bytes\n").unwrap();
        }
        std::fs::write(invocation.join(".rchignore"), b"/private.txt\n*.pem\n").unwrap();
        std::fs::write(repository.join(".rchignore"), b"/root-private.txt\n").unwrap();
        let mut settings = TransferConfig::default();
        settings.exclude_patterns.push("/config-private.txt".into());
        let original = TransferPipeline::new(
            invocation.clone(),
            "native-cwd".into(),
            "native-hash".into(),
            settings.clone(),
        );
        let worker = WorkerConfig::default();
        let sent = output(&mut original.local_source_sync_for_test(&worker, &old_cwd)).await;
        assert!(sent.status.success(), "{sent:?}");
        assert!(!old_root.join("components/shared/rules.mk").exists());
        let omitted = output(&mut make(&old_cwd)).await;
        assert!(
            !omitted.status.success(),
            "cwd-only upload unexpectedly built: {omitted:?}"
        );
        assert!(!old_cwd.join("build/result").exists());

        // A populated mirror is not enough: matching size/mtime must not keep
        // obsolete sibling bytes when its repository is selected for upload.
        let stale_header = worker_root.join("components/shared/value.h");
        std::fs::write(&stale_header, b"#define VALUE 11\n").unwrap();
        let source_header = std::fs::metadata(shared.join("value.h")).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&stale_header)
            .unwrap()
            .set_modified(source_header.modified().unwrap())
            .unwrap();
        assert_eq!(
            std::fs::metadata(&stale_header).unwrap().len(),
            source_header.len()
        );
        assert_eq!(
            std::fs::metadata(&stale_header)
                .unwrap()
                .modified()
                .unwrap(),
            source_header.modified().unwrap()
        );
        let topology = PathTopologyPolicy::new(storage.clone(), storage.join("alias"));
        let selected =
            native_repository_source_root(&invocation, Some(CompilationKind::Make), &topology)
                .unwrap()
                .unwrap();
        assert_eq!(selected, repository);
        let mut plan = build_native_sync_closure_plan(&selected, "native-hash", &topology).unwrap();
        plan[0].remote_root = worker_root.to_str().unwrap().to_owned();
        let settings = super::super::node_workspace::preserve_invocation_excludes(
            settings,
            &selected,
            &invocation,
            "native-hash",
        )
        .unwrap();
        let upload = apply_source_sync_integrity_policy(
            TransferPipeline::new(
                selected.clone(),
                plan[0].project_id.clone(),
                "native-hash".into(),
                settings,
            )
            .with_remote_path_override(&plan[0].remote_root),
        );
        let sent = output(&mut upload.local_source_sync_for_test(&worker, &worker_root)).await;
        assert!(sent.status.success(), "{sent:?}");
        assert_eq!(std::fs::read(&stale_header).unwrap(), b"#define VALUE 37\n");
        assert!(!worker_root.join(".git").exists());
        for excluded in [
            ".env",
            "root-private.txt",
            "components/shared/private.pem",
            "components/app[1]/private.txt",
            "components/app[1]/config-private.txt",
            "components/app[1]/nested/key.pem",
            "components/app[1]/build/result",
        ] {
            assert!(
                !worker_root.join(excluded).exists(),
                "excluded input arrived: {excluded}"
            );
        }
        assert!(worker_cwd.join("nested/private.txt").is_file());
        let remote_cwd = super::super::node_workspace::remote_invocation_root(
            &plan[0].remote_root,
            &selected,
            &invocation,
        )
        .unwrap();
        assert_eq!(Path::new(&remote_cwd), worker_cwd);
        let execution = invocation_execution_pipeline(upload, &invocation, &remote_cwd);
        let built = output(&mut make(Path::new(&execution.remote_path()))).await;
        assert!(built.status.success(), "{built:?}");
        let produced = output(&mut Command::new(worker_cwd.join("build/result"))).await;
        assert!(produced.status.success(), "{produced:?}");
        assert_eq!(produced.stdout, b"37\n");
        let artifact = std::fs::read(worker_cwd.join("build/result")).unwrap();
        std::fs::write(
            worker_cwd.join("main.c"),
            b"worker-side source must not return\n",
        )
        .unwrap();
        let patterns =
            get_project_artifact_patterns(Some(CompilationKind::Make), Some("make -j1"), false);
        let returned = output(&mut execution.local_artifact_retrieval_for_test(
            &worker,
            &worker_cwd,
            &patterns,
        ))
        .await;
        assert!(returned.status.success(), "{returned:?}");
        assert_eq!(
            std::fs::read(invocation.join("build/result")).unwrap(),
            artifact
        );
        let delivered = output(&mut Command::new(invocation.join("build/result"))).await;
        assert!(delivered.status.success(), "{delivered:?}");
        assert_eq!(delivered.stdout, b"37\n");
        assert_eq!(std::fs::read(invocation.join("main.c")).unwrap(), main);
        assert_eq!(
            std::fs::read(invocation.join("private.txt")).unwrap(),
            b"private fixture bytes\n"
        );
        assert!(
            !repository.join("build/result").exists(),
            "artifact destination moved to repository root"
        );
    }

    /// bd-x6v60: an edit saved after one upload, but before the build of that
    /// upload started, reached the worker with its dispatcher mtime. That is
    /// older than the build's output, so the next build reused the stale
    /// output. Every family's upload lands in a mirror that some build judges
    /// by mtime: jobs, `nix develop -c` and package scripts run Cargo or Make
    /// themselves, and a Rustc or Tsc upload rewrites files that a later Cargo
    /// or Make build of the same mirror trusts (that build's own checksum
    /// upload then finds equal bytes and leaves the old mtime). Real rsync runs
    /// each family's production upload argv into a local mirror and real Make
    /// judges freshness; only SSH is absent.
    #[cfg(unix)]
    #[tokio::test]
    async fn every_family_upload_rebuilds_an_edit_made_during_an_in_flight_build() {
        use super::*;
        use rch_common::test_guard;
        use std::time::{Duration, SystemTime};
        use tokio::process::Command;

        async fn run(command: &mut Command) {
            let output = command.output().await.unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        fn make(directory: &Path) -> Command {
            let mut command = Command::new("make");
            command
                .args(["--no-print-directory", "-j1"])
                .current_dir(directory);
            for variable in ["MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES"] {
                command.env_remove(variable);
            }
            command
        }
        fn stamp(path: &Path, time: SystemTime) {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(time)
                .unwrap();
        }
        let read = |path: PathBuf| std::fs::read_to_string(path).unwrap();
        let modified = |path: PathBuf| std::fs::metadata(path).unwrap().modified().unwrap();

        let _guard = test_guard!();
        let storage = tempfile::tempdir().unwrap();
        let worker = WorkerConfig::default();
        for kind in [
            CompilationKind::Job,
            CompilationKind::NixBuild,
            CompilationKind::BunTypecheck,
            CompilationKind::Make,
            CompilationKind::Tsc,
            CompilationKind::Rustc,
        ] {
            let local = storage.path().join(format!("{kind:?}/dispatcher"));
            let mirror = storage.path().join(format!("{kind:?}/worker-mirror"));
            std::fs::create_dir_all(&local).unwrap();
            std::fs::create_dir_all(&mirror).unwrap();
            // The output lives in an excluded directory, so the deleting
            // upload keeps it, as it keeps a real build tree.
            std::fs::write(
                local.join("Makefile"),
                "build/out: input.txt\n\tmkdir -p build\n\tcp input.txt build/out\n",
            )
            .unwrap();
            std::fs::write(local.join("input.txt"), "old\n").unwrap();
            let pipeline = apply_source_sync_integrity_policy(
                TransferPipeline::new(
                    local.clone(),
                    "edit-race".into(),
                    "edit-hash".into(),
                    TransferConfig::default(),
                )
                .with_compilation_kind(Some(kind))
                .with_remote_path_override(mirror.to_str().unwrap()),
            );
            let upload = || pipeline.local_source_sync_for_test(&worker, &mirror);

            // Job A uploads the old bytes. The agent saves an edit of equal
            // length two minutes ago by the dispatcher's clock, and job A's
            // build of the old bytes started after it, a minute ago.
            run(&mut upload()).await;
            let now = SystemTime::now();
            std::fs::write(local.join("input.txt"), "new\n").unwrap();
            stamp(&local.join("input.txt"), now - Duration::from_secs(120));
            run(&mut make(&mirror)).await;
            assert_eq!(read(mirror.join("build/out")), "old\n");
            stamp(&mirror.join("build/out"), now - Duration::from_secs(60));

            // Job B uploads the edit and must build the edited bytes.
            run(&mut upload()).await;
            assert_eq!(read(mirror.join("input.txt")), "new\n");
            run(&mut make(&mirror)).await;
            assert_eq!(
                read(mirror.join("build/out")),
                "new\n",
                "the {kind:?} upload left the edit older than the stale output"
            );

            // An upload without edits rewrites and restamps nothing, so the
            // rebuilt output stays up to date.
            let edited = modified(mirror.join("input.txt"));
            run(&mut upload()).await;
            assert_eq!(modified(mirror.join("input.txt")), edited, "{kind:?}");
            run(make(&mirror).arg("--question")).await;
        }
    }

    #[test]
    fn ordinary_node_workspace_plan_owns_full_root_and_rebases_execution_and_retrieval() {
        use super::*;

        let storage = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
        let root = storage.join("workspace");
        let member = root.join("packages/app");
        let invocation = member.join("src");
        std::fs::create_dir_all(&invocation).unwrap();
        std::fs::write(
            root.join("package.json"),
            br#"{"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("package-lock.json"), "frozen").unwrap();
        std::fs::write(member.join("package.json"), br#"{"name":"app"}"#).unwrap();
        std::fs::write(invocation.join(".rchignore"), "member-private/\n").unwrap();
        let topology = PathTopologyPolicy::new(storage.clone(), storage.join("alias"));
        let kind = Some(CompilationKind::Tsc);
        let selected =
            super::super::node_workspace::source_root(&invocation, kind, &topology).unwrap();
        let runtime = build_dependency_runtime_plan(
            &selected,
            kind,
            &HookReporter::new(OutputVisibility::None),
            &topology,
        );
        assert_eq!(runtime.sync_roots, vec![root.clone()]);
        let mut plan =
            build_sync_closure_plan(&runtime.sync_roots, &selected, "workspace-hash", &topology);
        assert_eq!(plan.len(), 1);
        assert!(plan[0].is_primary);
        assert_eq!(plan[0].mode, SyncClosureMode::Full);
        assert_eq!(plan[0].local_root, root);
        plan[0].remote_root = "/worker/granted/source".into();
        let owned = source_namespace::build_source_roots(
            &plan,
            None,
            None,
            None,
            Some("/worker/granted/target"),
        );
        assert_eq!(owned, ["/worker/granted/source", "/worker/granted/target"]);
        let remote_cwd = super::super::node_workspace::remote_invocation_root(
            &plan[0].remote_root,
            &selected,
            &invocation,
        )
        .unwrap();
        let pipeline = TransferPipeline::new(
            selected,
            "workspace".into(),
            "workspace-hash".into(),
            TransferConfig::default(),
        )
        .with_remote_path_override(&plan[0].remote_root)
        .with_remote_cargo_target_dir_override("/worker/granted/target")
        .with_build_id(Some(42));
        let execution = invocation_execution_pipeline(pipeline, &invocation, &remote_cwd);
        assert_eq!(
            execution.remote_path(),
            "/worker/granted/source/packages/app/src"
        );
        assert_eq!(
            execution.remote_cargo_target_dir(),
            "/worker/granted/target"
        );
        assert_eq!(
            execution.remote_pgid_file_path(),
            Some(TransferPipeline::remote_pgid_file_path_for_root(
                &remote_cwd,
                42
            ))
        );
        let retrieval = execution.local_artifact_retrieval_for_test(
            &WorkerConfig::default(),
            &root,
            &["reports/**".into()],
        );
        let args = retrieval
            .as_std()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            args.last().unwrap().trim_end_matches('/'),
            invocation.to_str().unwrap()
        );
        assert!(args.iter().any(|arg| arg == "member-private/"));
    }

    /// bd-dxsx5: an E327 rejection must not leave the source pair waiting for a
    /// recovery that can only repeat the rejection. A transient transfer failure
    /// (the planted negative) must still hold it, or a live transfer could lose
    /// its source.
    #[test]
    fn only_final_delivery_decisions_release_the_source_pair() {
        let decide = super::retrieval_reached_terminal_decision;
        // (artifacts_failed, cargo_evidence_terminal, platform_rejected, result dirs ok)
        assert!(decide(false, false, false, true), "clean delivery");
        assert!(decide(true, false, true, true), "E327 is final");
        assert!(decide(true, true, false, true), "terminal Cargo evidence");
        assert!(
            !decide(true, false, false, true),
            "a transient transfer failure stays recoverable"
        );
        assert!(
            !decide(true, false, true, false),
            "missing result dirs still need recovery after E327"
        );
        assert!(
            !decide(false, false, false, false),
            "missing result dirs need recovery"
        );
    }

    #[test]
    fn pending_diagnostics_preserve_failures_but_never_turn_missing_outputs_green() {
        use super::delivery_exit;

        assert_eq!(delivery_exit(0, true, true, true), 102);
        for exit in [1, 17, 101, 120, 137] {
            assert_eq!(delivery_exit(exit, true, true, true), exit);
            assert_eq!(delivery_exit(exit, true, true, false), 102);
            assert_eq!(delivery_exit(exit, true, false, true), 102);
            assert_eq!(delivery_exit(exit, false, false, true), exit);
        }
    }

    #[test]
    fn concurrent_source_errors_retain_every_worker_fault() {
        use crate::transfer::{
            LiveCheckoutRefused, RemoteExecutionUnconfirmed, RemoteUploadDiskFull,
            find_remote_upload_disk_full, sync_refused_by_live_checkout,
        };

        assert!(super::combine_source_upload_errors(Vec::new(), "worker").is_none());
        let error = super::combine_source_upload_errors(
            vec![
                anyhow::anyhow!("first root transport failed"),
                anyhow::Error::new(RemoteUploadDiskFull {
                    worker_id: "worker".into(),
                    roots: vec!["/sources/b".into(), "/sources/a".into()],
                }),
                anyhow::Error::new(LiveCheckoutRefused("live checkout".into())),
                anyhow::Error::new(RemoteUploadDiskFull {
                    worker_id: "worker".into(),
                    roots: vec!["/sources/b".into(), "/sources/c".into()],
                }),
                anyhow::Error::new(RemoteUploadDiskFull {
                    worker_id: "other-worker".into(),
                    roots: vec!["/unrelated".into()],
                }),
            ],
            "worker",
        )
        .unwrap();
        assert!(sync_refused_by_live_checkout(&error));
        let disk = find_remote_upload_disk_full(&error).unwrap();
        assert_eq!(disk.worker_id, "worker");
        assert_eq!(disk.roots, ["/sources/a", "/sources/b", "/sources/c"]);
        assert!(format!("{error:#}").contains("first root transport failed"));

        // Recovery uncertainty remains authoritative over observed worker
        // faults; the outer dispatch adds this context only after all local
        // upload futures have drained and cancellation cannot be confirmed.
        let unconfirmed = error.context(RemoteExecutionUnconfirmed);
        assert!(super::super::is_remote_execution_unconfirmed(&unconfirmed));
        assert!(find_remote_upload_disk_full(&unconfirmed).is_some());
        assert!(sync_refused_by_live_checkout(&unconfirmed));
    }

    #[test]
    fn admitted_execution_disk_budget_preserves_reservation_and_floor() {
        use rch_common::BuildDiskBudget;
        let gib = BuildDiskBudget::GIB;
        let legacy =
            super::admitted_execution_disk_budget(None, "cargo test --workspace", 100, Some(20.0))
                .unwrap()
                .unwrap();
        assert_eq!(legacy.max_growth_bytes, 100 * gib);
        assert_eq!(legacy.min_free_bytes, 20 * gib);
        let returned = super::admitted_execution_disk_budget(
            Some(BuildDiskBudget {
                max_growth_bytes: 80 * gib,
                uncapped_growth_bytes: None,
                growth_limit_bytes: None,
                min_free_bytes: 30 * gib,
                warm_policy: None,
            }),
            "cargo test --workspace",
            100,
            Some(20.0),
        )
        .unwrap()
        .unwrap();
        assert_eq!(returned.max_growth_bytes, 80 * gib);
        assert_eq!(returned.min_free_bytes, 30 * gib);
        let cold =
            super::admitted_execution_disk_budget(None, "cargo test --workspace", 0, Some(20.0))
                .unwrap()
                .unwrap();
        assert_eq!(
            cold.max_growth_bytes,
            BuildDiskBudget::cold_for_command("cargo test --workspace")
                .unwrap()
                .max_growth_bytes
        );
        assert_eq!(cold.min_free_bytes, 20 * gib);
        assert!(
            super::admitted_execution_disk_budget(None, "echo hello", 0, Some(20.0))
                .unwrap()
                .is_none()
        );
        for invalid in [f64::NAN, f64::INFINITY, -1.0] {
            assert!(
                super::admitted_execution_disk_budget(None, "cargo test", 100, Some(invalid))
                    .is_err()
            );
        }
    }

    #[test]
    fn unguarded_source_modes_require_cold_admission_before_preparation() {
        use rch_common::{BuildDiskBudget, BuildDiskPool, BuildDiskWarmPolicy, WorkerId};
        let gib = BuildDiskBudget::GIB;
        let pool = BuildDiskPool {
            identity: [1; 32],
            state: [2; 32],
            retained_bytes: 80 * gib,
        };
        let warm = BuildDiskBudget {
            max_growth_bytes: 3 * gib,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: 10 * gib,
            warm_policy: Some(BuildDiskWarmPolicy {
                cold_growth_bytes: 103 * gib,
                pools: [Some(pool), None, None, None, None, None, None, None],
            }),
        };
        let worker = WorkerId::new("source-mode-worker");
        super::require_guarded_warm_source_mode(&worker, Some(warm), true).unwrap();
        let error =
            super::require_guarded_warm_source_mode(&worker, Some(warm), false).unwrap_err();
        let refusal = error
            .downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
            .unwrap();
        assert!(!refusal.started);
        assert_eq!(refusal.reason, "cold_required");
        assert_eq!(refusal.worker_id, worker.as_str());
        assert_eq!(refusal.required_growth_bytes, Some(103 * gib));
        assert_eq!(refusal.max_growth_bytes, 3 * gib);
        assert!(
            refusal.peak_output_bytes.is_none(),
            "no source or output scan occurred"
        );
        let cold = BuildDiskBudget {
            max_growth_bytes: 103 * gib,
            warm_policy: None,
            ..warm
        };
        super::require_guarded_warm_source_mode(&worker, Some(cold), false).unwrap();
        super::require_guarded_warm_source_mode(&worker, None, false).unwrap();
    }

    use super::clean_overlay_remote_project_hash;
    use super::clean_overlay_source_pair_pool_name;
    use super::foreign_artifact_gate_disabled_from_value;
    use super::{CleanOverlaySpec, clean_overlay_freshness_identity};
    use std::path::PathBuf;

    #[cfg(unix)]
    async fn retained_direct_submodule_fixture(target: &str) -> (PathBuf, PathBuf) {
        use super::super::git_output;

        let fixture = tempfile::Builder::new()
            .prefix("rch-direct-submodule-")
            .tempdir()
            .unwrap()
            .keep();
        let app = fixture.join("app");
        let upstream = fixture.join("upstream");
        for root in [&app, &upstream] {
            std::fs::create_dir(root).unwrap();
            git_output(root, &["init", "-q", "-b", "main"])
                .await
                .unwrap();
            for (key, value) in [
                ("user.name", "RCH Test"),
                ("user.email", "rch-test@example.invalid"),
                ("core.hooksPath", "/dev/null"),
            ] {
                git_output(root, &["config", key, value]).await.unwrap();
            }
        }
        std::fs::write(upstream.join("data.txt"), "pinned submodule bytes\n").unwrap();
        std::os::unix::fs::symlink(target, upstream.join("value")).unwrap();
        git_output(&upstream, &["add", "."]).await.unwrap();
        git_output(
            &upstream,
            &["commit", "-q", "--no-gpg-sign", "-m", "selected pin"],
        )
        .await
        .unwrap();
        std::fs::write(
            app.join("main.rs"),
            "fn main() { print!(\"{}\", include_str!(\"vendor/dep/value\")); }\n",
        )
        .unwrap();
        git_output(
            &app,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                upstream.to_str().unwrap(),
                "vendor/dep",
            ],
        )
        .await
        .unwrap();
        git_output(&app, &["add", "."]).await.unwrap();
        git_output(
            &app,
            &["commit", "-q", "--no-gpg-sign", "-m", "select submodule"],
        )
        .await
        .unwrap();
        let module = app.join("vendor/dep");
        (app, module)
    }

    #[cfg(unix)]
    async fn run_direct_overlay_rustc(root: &std::path::Path) -> Vec<u8> {
        let output = root.join("selected-bin");
        let compile = tokio::process::Command::new("rustc")
            .current_dir(root)
            .args(["main.rs", "--crate-name", "selected_submodule"])
            .arg("-o")
            .arg(&output)
            .output()
            .await
            .unwrap();
        assert!(compile.status.success(), "{compile:?}");
        let execution = tokio::process::Command::new(&output)
            .output()
            .await
            .unwrap();
        assert!(execution.status.success(), "{execution:?}");
        execution.stdout
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_clean_overlay_compiles_pinned_symlink_despite_dirty_checkout() {
        use super::super::prepare_clean_overlay_spec;
        use super::{TransferPipeline, validate_clean_overlay_source_inputs};

        let (app, module) = retained_direct_submodule_fixture("data.txt").await;
        // A direct compiler has no Cargo manifest to trigger metadata validation.
        assert!(!app.join("Cargo.toml").exists());
        let spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
            .await
            .unwrap()
            .unwrap();
        std::fs::write(module.join("data.txt"), "unselected local bytes\n").unwrap();
        std::fs::rename(module.join("value"), module.join("parked-value")).unwrap();
        std::os::unix::fs::symlink("/unselected/ambient-input", module.join("value")).unwrap();
        validate_clean_overlay_source_inputs(&app, &spec, "rustc main.rs", false)
            .await
            .unwrap();

        let selected = spec
            .submodules
            .iter()
            .map(|module| (module.path.clone(), module.base_commit.clone()))
            .collect::<Vec<_>>();
        let archive = TransferPipeline::create_selected_git_archive(
            &app,
            spec.base_commit(),
            &selected,
            &spec.overlay_deletions,
        )
        .await
        .unwrap();
        let delivered = tempfile::tempdir().unwrap().keep();
        tar::Archive::new(archive.reopen().unwrap())
            .unpack(&delivered)
            .unwrap();
        assert_eq!(
            run_direct_overlay_rustc(&delivered).await,
            b"pinned submodule bytes\n"
        );
        assert_eq!(
            std::fs::read_link(delivered.join("vendor/dep/value")).unwrap(),
            std::path::Path::new("data.txt")
        );
        assert_eq!(
            std::fs::read_to_string(module.join("data.txt")).unwrap(),
            "unselected local bytes\n"
        );
        assert_eq!(
            std::fs::read_link(module.join("value")).unwrap(),
            std::path::Path::new("/unselected/ambient-input")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_clean_overlay_rejects_escaping_missing_and_cyclic_pinned_links() {
        use super::super::prepare_clean_overlay_spec;
        use super::validate_clean_overlay_source_inputs;

        for (target, diagnostic) in [
            ("/unselected/ambient-input", "absolute path"),
            ("../../../ambient-input", "escapes the selected root"),
            ("missing.txt", "missing selected path"),
            ("value", "symlink cycle"),
        ] {
            let (app, _) = retained_direct_submodule_fixture(target).await;
            let spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
                .await
                .unwrap()
                .unwrap();
            let error = validate_clean_overlay_source_inputs(&app, &spec, "rustc main.rs", false)
                .await
                .expect_err("direct compiler admission must validate the selected namespace");
            assert!(
                format!("{error:#}").contains(diagnostic),
                "target {target}: {error:#}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_clean_overlay_namespace_honors_explicit_sibling_sources() {
        use super::super::{
            bind_clean_overlay_dependencies, git_output, prepare_clean_overlay_spec,
        };
        use super::{TransferPipeline, validate_clean_overlay_source_inputs};

        let (app, _) = retained_direct_submodule_fixture("../../../shared/data.txt").await;
        let mut spec = prepare_clean_overlay_spec(&app, Some("HEAD".into()), true, vec![], true)
            .await
            .unwrap()
            .unwrap();
        assert!(
            validate_clean_overlay_source_inputs(&app, &spec, "rustc main.rs", false)
                .await
                .is_err()
        );
        // The source validator uses the same combined layout as Cargo's explicit
        // sibling selection; it must not apply a smaller per-archive boundary.
        let sibling = app.parent().unwrap().join("shared");
        std::fs::create_dir(&sibling).unwrap();
        git_output(&sibling, &["init", "-q", "-b", "main"])
            .await
            .unwrap();
        std::fs::write(sibling.join("data.txt"), "selected sibling bytes\n").unwrap();
        git_output(&sibling, &["add", "."]).await.unwrap();
        git_output(
            &sibling,
            &[
                "-c",
                "user.name=RCH Test",
                "-c",
                "user.email=rch-test@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "-q",
                "--no-gpg-sign",
                "-m",
                "select sibling file",
            ],
        )
        .await
        .unwrap();
        bind_clean_overlay_dependencies(&app, &mut spec, &["../shared=HEAD".into()])
            .await
            .unwrap();
        validate_clean_overlay_source_inputs(&app, &spec, "rustc main.rs", false)
            .await
            .unwrap();
        let delivered = tempfile::tempdir().unwrap().keep();
        for (root, selected_spec, relative) in [
            (&app, &spec, "app"),
            (&sibling, &spec.dependencies[0].1, "shared"),
        ] {
            let selected = selected_spec
                .submodules
                .iter()
                .map(|module| (module.path.clone(), module.base_commit.clone()))
                .collect::<Vec<_>>();
            let archive = TransferPipeline::create_selected_git_archive(
                root,
                selected_spec.base_commit(),
                &selected,
                &selected_spec.overlay_deletions,
            )
            .await
            .unwrap();
            tar::Archive::new(archive.reopen().unwrap())
                .unpack(delivered.join(relative))
                .unwrap();
        }
        assert_eq!(
            run_direct_overlay_rustc(&delivered.join("app")).await,
            b"selected sibling bytes\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn custom_target_retrieval_retains_exact_source_activity() {
        use super::*;
        use rch_common::ssh::OwnedProcessGroup;
        use sha2::{Digest as _, Sha256};
        use std::os::unix::fs::PermissionsExt;

        const IDENTITY: &str = "a124a124a124a124a124a124a124a124";
        const OTHER: &str = "b124b124b124b124b124b124b124b124";
        const CHILD: &str = "RCH_CUSTOM_TARGET_ACTIVITY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let fixture = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let rsync = rch_common::rsync_flavor::resolve_rsync(None).unwrap();
            let ssh = fixture.path().join("ssh");
            // The only transport substitution is SSH. Execute its remote
            // command with real flock, shell and rsync, translating the
            // worker's registry into this fixture's private filesystem.
            std::fs::write(
                &ssh,
                r#"#!/bin/sh
set -eu
found=0
while [ "$#" -gt 0 ]; do
    arg=$1
    shift
    if [ "$arg" = "fixture.invalid" ] || [ "$arg" = "worker@fixture.invalid" ]; then
        found=1
        break
    fi
done
[ "$found" -eq 1 ] || exit 99
raw_cmd=$(IFS=' '; printf '%s' "$*")
orig="/var/tmp/rch-source-authority-locks/claims-v1"
reg="$RCH_CUSTOM_TARGET_REGISTRY"
replace_literal() {
    RCH_OLD="$orig" RCH_NEW="$reg" awk '
        BEGIN { old = ENVIRON["RCH_OLD"]; new = ENVIRON["RCH_NEW"]; olen = length(old) }
        {
            line = $0; out = ""
            while ((pos = index(line, old)) > 0) {
                out = out substr(line, 1, pos - 1) new
                line = substr(line, pos + olen)
            }
            printf "%s\n", out line
        }'
}
cmd=$(printf '%s\n' "$raw_cmd" | replace_literal)
id_found=0
case "$cmd" in
    *"$RCH_CUSTOM_TARGET_IDENTITY"*) id_found=1 ;;
esac
if [ "$cmd" = "sh -s" ]; then
    tmp_in="$(dirname "$RCH_CUSTOM_TARGET_REGISTRY")/stdin.$$"
    replace_literal > "$tmp_in"
    if LC_ALL=C grep -aFq -- "$RCH_CUSTOM_TARGET_IDENTITY" "$tmp_in"; then
        id_found=1
    fi
    exec 0<"$tmp_in"
    rm -f "$tmp_in"
fi
if [ "$id_found" -eq 1 ]; then
    printf '%s\n' "$$" >> "$RCH_CUSTOM_TARGET_STARTED"
fi
exec sh -c "$cmd"
"#,
            )
            .unwrap();
            std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
            command
                .arg("custom_target_retrieval_retains_exact_source_activity")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env(CHILD, "1")
                .env("RCH_MOCK_SSH", "0")
                .env(
                    "RCH_WKR_BIN",
                    crate::transfer::native_control_worker_for_test(),
                )
                .env("RCH_CUSTOM_TARGET_ROOT", fixture.path())
                .env(
                    "RCH_CUSTOM_TARGET_REGISTRY",
                    fixture.path().join("registry"),
                )
                .env("RCH_CUSTOM_TARGET_STARTED", fixture.path().join("started"))
                .env("RCH_CUSTOM_TARGET_IDENTITY", IDENTITY)
                .env("RCH_CUSTOM_TARGET_RSYNC", &rsync.path)
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        fixture.path().display(),
                        std::env::var("PATH").unwrap()
                    ),
                )
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = OwnedProcessGroup::spawn(&mut command).unwrap();
            let mut stdout = child.take_stdout().unwrap();
            let mut stderr = child.take_stderr().unwrap();
            let mut out = Vec::new();
            let mut err = Vec::new();
            let (status, output, error) = tokio::time::timeout(Duration::from_secs(45), async {
                tokio::join!(
                    child.wait(),
                    stdout.read_to_end(&mut out),
                    stderr.read_to_end(&mut err)
                )
            })
            .await
            .expect("custom target activity fixture timed out");
            output.unwrap();
            error.unwrap();
            assert!(
                status.unwrap().success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
            return;
        }

        let root = PathBuf::from(std::env::var_os("RCH_CUSTOM_TARGET_ROOT").unwrap());
        let registry = root.join("registry");
        let source = root.join("worker-target");
        let local = root.join("local-target");
        let other_source = root.join("other-worker-target");
        let other_local = root.join("other-local-target");
        std::fs::create_dir_all(&registry).unwrap();
        std::fs::create_dir_all(source.join("debug")).unwrap();
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(other_source.join("debug")).unwrap();
        std::fs::create_dir_all(&other_local).unwrap();
        let bytes = b"exact output from the completed invocation\n";
        let other_bytes = b"a different invocation's completed output\n";
        std::fs::write(source.join("debug/tool"), bytes).unwrap();
        std::fs::write(other_source.join("debug/tool"), other_bytes).unwrap();
        let claim = format!("{}\n", source.display());
        let digest = Sha256::digest(claim.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let other_claim = format!("{}\n", other_source.display());
        let other_digest = Sha256::digest(other_claim.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let record = registry.join(format!("{IDENTITY}.{digest}.claim"));
        let other_record = registry.join(format!("{OTHER}.{other_digest}.claim"));
        std::fs::write(&other_record, &other_claim).unwrap();
        let worker = WorkerConfig {
            id: WorkerId::new("custom-target-activity"),
            host: "fixture.invalid".into(),
            user: "worker".into(),
            identity_file: "/unused/test-key".into(),
            remote_base: None,
            total_slots: 1,
            priority: 100,
            tags: Vec::new(),
            tools: Vec::new(),
        };
        let rsync = rch_common::rsync_flavor::resolve_rsync(Some(
            &std::env::var("RCH_CUSTOM_TARGET_RSYNC").unwrap(),
        ))
        .unwrap();
        let pipeline = |identity: Option<&str>, remote: &Path, destination: &Path| {
            bind_retrieval_source_authority(
                TransferPipeline::new(
                    destination.to_owned(),
                    "custom-target".into(),
                    "custom-target".into(),
                    TransferConfig {
                        max_transfer_time_ms: Some(10_000),
                        retrieval_min_free_bytes: 0,
                        retry: rch_common::RetryConfig {
                            max_attempts: 1,
                            total_timeout_ms: 10_000,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                )
                .with_rsync(rsync.clone())
                .with_remote_path_override(remote.to_str().unwrap()),
                identity,
            )
            .unwrap()
        };
        let patterns = vec!["debug/**".to_owned()];

        // Another invocation's active grant cannot authorize this invocation's
        // read. The old fresh custom-target pipeline downloads it anyway.
        let absent = pipeline(Some(IDENTITY), &source, &local)
            .retrieve_artifacts(&worker, &patterns)
            .await;
        assert!(
            absent.is_err(),
            "retrieval borrowed another invocation's grant"
        );
        assert!(!local.join("debug/tool").exists());
        assert_eq!(std::fs::read_to_string(&other_record).unwrap(), other_claim);

        std::fs::write(&record, &claim).unwrap();
        let activity = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(registry.join(format!("{IDENTITY}.activity.lock")))
            .unwrap();
        activity.lock().unwrap();
        let started = root.join("started");
        let previous = std::fs::read_to_string(&started)
            .map(|text| text.lines().count())
            .unwrap_or(0);
        let queued_pipeline = pipeline(Some(IDENTITY), &source, &local);
        let queued_worker = worker.clone();
        let queued_patterns = patterns.clone();
        let mut queued = tokio::spawn(async move {
            queued_pipeline
                .retrieve_artifacts(&queued_worker, &queued_patterns)
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let entered = std::fs::read_to_string(&started)
                    .map(|text| text.lines().count())
                    .unwrap_or(0);
                if entered > previous {
                    break;
                }
                tokio::select! {
                    result = &mut queued => panic!("retrieval bypassed its activity lock: {result:?}"),
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {},
                }
            }
        })
        .await
        .expect("retrieval never reached its remote activity admission");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut queued)
                .await
                .is_err(),
            "retrieval crossed a held activity lock"
        );

        // An unrelated admitted reader can still inspect and collect its
        // exact bytes while this invocation's activity is blocked.
        let other = pipeline(Some(OTHER), &other_source, &other_local);
        let headers = other
            .artifact_header_probe(&worker, &patterns, |path| path == "debug/tool")
            .await
            .unwrap();
        assert_eq!(
            headers,
            vec![("debug/tool".to_owned(), other_bytes.to_vec())]
        );
        other.retrieve_artifacts(&worker, &patterns).await.unwrap();
        assert_eq!(
            std::fs::read(other_local.join("debug/tool")).unwrap(),
            other_bytes
        );
        assert!(!local.join("debug/tool").exists());

        // Cancellation can arrive while a transport is queued. It must be
        // rechecked AFTER acquiring the exact activity lock, before reading
        // the target pool, including the dry-run size probe.
        std::fs::write(
            registry.join(format!("{IDENTITY}.{digest}.cancelling")),
            &claim,
        )
        .unwrap();
        drop(activity);
        let cancelled = tokio::time::timeout(Duration::from_secs(5), queued)
            .await
            .unwrap()
            .unwrap();
        assert!(
            cancelled.is_err(),
            "queued cancelled retrieval read the pool"
        );
        assert!(!local.join("debug/tool").exists());
        assert_eq!(
            std::fs::read(other_local.join("debug/tool")).unwrap(),
            other_bytes
        );
        assert_eq!(std::fs::read_to_string(&record).unwrap(), claim);
        assert_eq!(std::fs::read_to_string(&other_record).unwrap(), other_claim);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn platform_preflight_uses_real_selection_before_copying() {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        // Substitute only SSH, in an isolated process: real rsync filters,
        // header scripts and the production platform decision still execute.
        if std::env::var_os("RCH110_PREFLIGHT_CHILD").is_none() {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let ssh = root.path().join("ssh");
            std::fs::write(&ssh, concat!(
                "#!/bin/sh\n",
                "while [ $# -gt 0 ]; do\n",
                "  case \"$1\" in fixture.invalid|worker@fixture.invalid) shift; exec sh -c \"$*\";; esac\n",
                "  shift\n",
                "done\nexit 99\n",
            )).unwrap();
            std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
            child
                .arg("platform_preflight_uses_real_selection_before_copying")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("RCH110_PREFLIGHT_CHILD", "1")
                .env("RCH_MOCK_SSH", "0")
                .env(
                    "RCH_WKR_BIN",
                    crate::transfer::native_control_worker_for_test(),
                )
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        root.path().display(),
                        std::env::var("PATH").unwrap()
                    ),
                )
                .kill_on_drop(true);
            let output = tokio::time::timeout(Duration::from_secs(45), child.output())
                .await
                .unwrap()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }
        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let source = root.path().join("worker");
        let local = root.path().join("local");
        std::fs::create_dir_all(source.join("target/debug/deps")).unwrap();
        std::fs::create_dir_all(&local).unwrap();
        std::fs::write(local.join("sentinel"), b"owned local output").unwrap();
        for n in 0..1040 {
            let mut file =
                std::fs::File::create(source.join(format!("target/debug/deps/test-{n}"))).unwrap();
            std::io::Write::write_all(&mut file, b"\x7fELF").unwrap();
            file.set_len(52_000_000).unwrap();
        }
        let triple = "x86_64-unknown-linux-gnu";
        let cross = source.join(format!("target/{triple}/debug/deps/test-cross"));
        std::fs::create_dir_all(cross.parent().unwrap()).unwrap();
        std::fs::write(cross, b"\x7fELF").unwrap();
        let worker = WorkerConfig {
            id: WorkerId::new("platform-preflight"),
            host: "fixture.invalid".into(),
            user: "worker".into(),
            identity_file: "/unused/test-key".into(),
            remote_base: None,
            total_slots: 1,
            priority: 100,
            tags: Vec::new(),
            tools: Vec::new(),
        };
        for custom in [false, true] {
            let remote = if custom {
                source.join("target")
            } else {
                source.clone()
            };
            let pipeline = TransferPipeline::new(
                local.clone(),
                "platform".into(),
                "platform".into(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote.to_str().unwrap());
            let kind = Some(CompilationKind::CargoTest);
            let patterns = if custom {
                get_custom_target_artifact_patterns(kind, Some("cargo test --no-run"))
            } else {
                get_project_artifact_patterns(kind, Some("cargo test --no-run"), false)
            };
            // Retry the same owned output root, as detached recovery does.
            for _ in 0..2 {
                let rejection = preflight_artifact_platform(
                    &pipeline,
                    &worker,
                    &patterns,
                    custom,
                    "aarch64-apple-darwin",
                    None,
                )
                .await
                .unwrap()
                .expect("foreign test suite must be rejected");
                assert!(rejection.contains("RCH-E327"));
                assert!(rejection.contains("before downloading"));
            }
            assert!(
                preflight_artifact_platform(&pipeline, &worker, &patterns, custom, triple, None)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                preflight_artifact_platform(
                    &pipeline,
                    &worker,
                    &patterns,
                    custom,
                    triple,
                    Some(triple)
                )
                .await
                .unwrap()
                .is_none()
            );
            assert_eq!(std::fs::read_dir(&local).unwrap().count(), 1);
            assert_eq!(
                std::fs::read(local.join("sentinel")).unwrap(),
                b"owned local output"
            );
        }
    }

    #[test]
    fn owned_source_content_cargo_family_preserves_external_driver_receipts() {
        use rch_common::patterns::{CompilationKind, classify_command};

        let _guard = rch_common::test_guard!();
        for (command, expected_kind, supported) in [
            ("cargo build", Some(CompilationKind::CargoBuild), true),
            ("cargo b", Some(CompilationKind::CargoBuild), true),
            ("cargo test", Some(CompilationKind::CargoTest), true),
            ("cargo t", Some(CompilationKind::CargoTest), true),
            ("cargo check", Some(CompilationKind::CargoCheck), true),
            ("cargo c", Some(CompilationKind::CargoCheck), true),
            ("cargo clippy", Some(CompilationKind::CargoClippy), true),
            ("cargo doc", Some(CompilationKind::CargoDoc), true),
            ("cargo bench", Some(CompilationKind::CargoBench), true),
            ("cargo run", Some(CompilationKind::CargoBuild), true),
            ("cargo package", Some(CompilationKind::CargoBuild), true),
            (
                "cargo publish --dry-run",
                Some(CompilationKind::CargoBuild),
                true,
            ),
            (
                "env NOTE=xwin cargo +nightly build",
                Some(CompilationKind::CargoBuild),
                true,
            ),
            (
                "cargo --config=xwin build",
                Some(CompilationKind::CargoBuild),
                true,
            ),
            (
                "cargo --config xwin check",
                Some(CompilationKind::CargoCheck),
                true,
            ),
            (
                "cargo nextest run",
                Some(CompilationKind::CargoNextest),
                false,
            ),
            ("cargo-nextest nextest run", None, false),
            (
                "cargo zigbuild",
                Some(CompilationKind::CargoZigbuild),
                false,
            ),
            (
                "cargo-zigbuild zigbuild",
                Some(CompilationKind::CargoZigbuild),
                false,
            ),
            ("cargo xwin build", Some(CompilationKind::CargoBuild), false),
            ("cargo xwin check", Some(CompilationKind::CargoCheck), false),
            (
                "cargo xwin clippy",
                Some(CompilationKind::CargoClippy),
                false,
            ),
            ("cargo-xwin build", Some(CompilationKind::CargoBuild), false),
            (
                "cargo-xwin xwin check",
                Some(CompilationKind::CargoCheck),
                false,
            ),
            (
                "cargo-xwin clippy",
                Some(CompilationKind::CargoClippy),
                false,
            ),
            (
                "cargo xwin check '--target=x86_64-pc-windows-msvc'",
                Some(CompilationKind::CargoCheck),
                false,
            ),
        ] {
            let classification = classify_command(command);
            assert_eq!(classification.kind, expected_kind, "{command}");
            assert_eq!(
                super::supports_owned_source_content_cargo(classification.kind, command),
                supported,
                "{command}"
            );
        }

        // Family selection must not turn a managed-directory refusal into a
        // fallback to the legacy receipt route.
        for command in [
            "cargo build --build-dir=/unmanaged",
            "cargo --unknown-global build",
        ] {
            let classification = classify_command(command);
            assert_eq!(classification.kind, Some(CompilationKind::CargoBuild));
            assert!(super::supports_owned_source_content_cargo(
                classification.kind,
                command
            ));
            assert!(
                super::super::cargo_target_dir::managed_clean_overlay_cargo_build_dir(
                    command,
                    "/rch-managed-build-dir-validation",
                )
                .is_err(),
                "{command}"
            );
        }
    }

    /// Fast errors can recover after the old three-attempt ceiling, while
    /// missing receipts return immediately and persistent failures stay bounded.
    #[tokio::test(start_paused = true)]
    async fn completion_probe_retries_transport_errors_only() {
        use std::cell::Cell;
        let budget = std::time::Duration::from_secs(33);
        let backoff = std::time::Duration::from_secs(1);
        let calls = Cell::new(0);
        let flaky = super::retry_completion_probe(budget, backoff, async || {
            calls.set(calls.get() + 1);
            if calls.get() < 4 {
                anyhow::bail!("completion probe SSH failed")
            } else {
                Ok(Some(0))
            }
        })
        .await;
        assert_eq!(flaky.unwrap(), Some(0));
        assert_eq!(calls.get(), 4);

        calls.set(0);
        let started = tokio::time::Instant::now();
        let down = super::retry_completion_probe(budget, backoff, async || {
            calls.set(calls.get() + 1);
            anyhow::bail!("completion probe SSH failed")
        })
        .await;
        assert!(down.is_err());
        assert!(calls.get() > 3);
        assert!(started.elapsed() <= budget);

        calls.set(0);
        let absent = super::retry_completion_probe(budget, backoff, async || {
            calls.set(calls.get() + 1);
            Ok(None)
        })
        .await;
        assert_eq!(absent.unwrap(), None);
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn completion_probe_budget_includes_slow_reads_and_cancellation() {
        use std::cell::Cell;
        use std::time::Duration;
        let base = Duration::from_secs(10);
        let extended = rch_common::timing::TimingScale::try_from(2.0)
            .unwrap()
            .duration(base);
        let backoff = Duration::from_secs(1);
        async fn slow_read() -> anyhow::Result<Option<i32>> {
            tokio::time::sleep(Duration::from_secs(15)).await;
            Ok(Some(0))
        }
        assert!(
            super::retry_completion_probe(base, backoff, async || slow_read().await)
                .await
                .is_err()
        );
        assert_eq!(
            super::retry_completion_probe(extended, backoff, async || slow_read().await)
                .await
                .unwrap(),
            Some(0)
        );

        struct Dropped<'a>(&'a Cell<bool>);
        impl Drop for Dropped<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let dropped = Cell::new(false);
        let started = tokio::time::Instant::now();
        let result = super::retry_completion_probe(base, backoff, async || {
            let _reader = Dropped(&dropped);
            std::future::pending::<anyhow::Result<Option<i32>>>().await
        })
        .await;
        assert!(result.is_err());
        assert!(
            dropped.get(),
            "expired read must release its owned transport"
        );
        assert_eq!(started.elapsed(), base);
    }

    #[tokio::test(start_paused = true)]
    async fn completion_probe_refuses_expired_and_unrepresentable_budgets() {
        use std::cell::Cell;
        use std::time::Duration;
        let calls = Cell::new(0);
        let result = super::retry_completion_probe(Duration::ZERO, Duration::ZERO, async || {
            calls.set(calls.get() + 1);
            Ok(Some(0))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(calls.get(), 0, "an expired budget must not start a reader");

        let started = tokio::time::Instant::now();
        let result = super::retry_completion_probe(Duration::MAX, Duration::ZERO, async || {
            std::future::pending::<anyhow::Result<Option<i32>>>().await
        })
        .await;
        assert!(result.is_err());
        assert_eq!(started.elapsed(), rch_common::timing::MAX_CONTROL_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn completion_probe_rejects_receipt_or_absence_at_deadline() {
        use std::time::Duration;
        let budget = Duration::from_secs(10);
        for receipt in [None, Some(0), Some(17)] {
            let started = tokio::time::Instant::now();
            let result =
                super::retry_completion_probe(budget, Duration::from_secs(1), async || {
                    tokio::time::sleep(budget).await;
                    Ok(receipt)
                })
                .await;
            assert!(result.is_err(), "late receipt {receipt:?} was accepted");
            assert_eq!(started.elapsed(), budget);
        }
    }

    #[tokio::test]
    async fn completion_probe_rejects_a_non_yielding_late_reader() {
        use std::time::Duration;
        let result = super::retry_completion_probe(
            Duration::from_millis(10),
            Duration::from_millis(1),
            async || {
                // Deliberately starve the timer: a ready inner future wins
                // Tokio's poll ordering unless the caller checks elapsed time.
                std::thread::sleep(Duration::from_millis(30));
                Ok(Some(0))
            },
        )
        .await;
        assert!(
            result.is_err(),
            "a late ready reader is not timely evidence"
        );
    }

    #[test]
    fn source_pair_freshness_identity_binds_overlays_and_canonical_dependency_closure() {
        let leaf = CleanOverlaySpec {
            repository_root: PathBuf::from("/fixture"),
            invocation_directory: PathBuf::new(),
            base_commit: "a".repeat(40),
            tree_object: "b".repeat(40),
            overlay_paths: Vec::new(),
            overlay_deletions: Vec::new(),
            overlay_fingerprint: "c".repeat(64),
            overlay_copy: None,
            submodules: Vec::new(),
            dependencies: Vec::new(),
            primary_directory: None,
        };
        let mut source = leaf.clone();
        source.dependencies = vec![("/a".into(), leaf.clone()), ("/b".into(), leaf)];
        let expected = clean_overlay_freshness_identity(&source);
        source.dependencies.reverse();
        assert_eq!(clean_overlay_freshness_identity(&source), expected);
        let mut changed = source.clone();
        changed.dependencies[0].1.overlay_fingerprint = "d".repeat(64);
        assert_ne!(clean_overlay_freshness_identity(&changed), expected);
        changed = source.clone();
        changed.dependencies[0].1.base_commit = "e".repeat(40);
        assert_ne!(clean_overlay_freshness_identity(&changed), expected);
        changed = source.clone();
        changed.overlay_fingerprint = "f".repeat(64);
        assert_ne!(clean_overlay_freshness_identity(&changed), expected);
        changed = source;
        changed.dependencies[0].0 = "/different".into();
        assert_ne!(clean_overlay_freshness_identity(&changed), expected);
    }

    #[test]
    fn source_pair_pool_migrates_legacy_artifacts_and_keeps_pool_isolation() {
        let legacy = ".rch-target-worker-pool-0123456789abcdef0123456789abcdef";
        let paired = clean_overlay_source_pair_pool_name(legacy, "/tmp/rch");
        assert_ne!(paired, legacy);
        assert_eq!(
            paired,
            clean_overlay_source_pair_pool_name(legacy, "/tmp/rch/")
        );
        assert_ne!(
            paired,
            clean_overlay_source_pair_pool_name(legacy, "/data/rch")
        );
        assert!(paired.starts_with(".rch-target-worker-pool-"));
        let hash = paired.rsplit_once('-').unwrap().1;
        assert_eq!(hash.len(), 32);
        assert!(hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(
            paired,
            clean_overlay_source_pair_pool_name(
                ".rch-target-worker-pool-fedcba9876543210fedcba9876543210",
                "/tmp/rch"
            )
        );
        assert_ne!(
            paired,
            clean_overlay_source_pair_pool_name(
                ".rch-target-other-pool-0123456789abcdef0123456789abcdef",
                "/tmp/rch"
            )
        );
    }

    #[test]
    fn foreign_artifact_gate_is_on_unless_explicitly_disabled() {
        // Absent or falsey: the gate stays armed.
        assert!(!foreign_artifact_gate_disabled_from_value(None));
        for value in ["", "  ", "0", "false", "FALSE", "no", "off", "Off"] {
            assert!(
                !foreign_artifact_gate_disabled_from_value(Some(value.to_string())),
                "{value:?} must not disable the foreign-artifact gate"
            );
        }
        // Any other value is an explicit opt-out.
        for value in ["1", "true", "yes", "on", "please"] {
            assert!(
                foreign_artifact_gate_disabled_from_value(Some(value.to_string())),
                "{value:?} must disable the foreign-artifact gate"
            );
        }
    }

    #[test]
    fn clean_overlay_concurrent_jobs_use_distinct_remote_roots() {
        let base = "0123456789abcdef0123456789abcdef01234567";
        let first = std::thread::spawn(move || {
            clean_overlay_remote_project_hash(
                base,
                "first-dirty-overlay-fingerprint",
                uuid::Uuid::from_u128(1),
            )
        });
        let second = std::thread::spawn(move || {
            clean_overlay_remote_project_hash(
                base,
                "second-conflicting-overlay-fingerprint",
                uuid::Uuid::from_u128(2),
            )
        });

        let first_root = first.join().expect("first clean-overlay job panicked");
        let second_root = second.join().expect("second clean-overlay job panicked");
        assert_ne!(
            first_root, second_root,
            "concurrent clean-overlay jobs must never share a remote root"
        );

        let fixed_nonce = uuid::Uuid::from_u128(3);
        assert_ne!(
            clean_overlay_remote_project_hash(base, "first-dirty-overlay-fingerprint", fixed_nonce,),
            clean_overlay_remote_project_hash(
                "fedcba9876543210fedcba9876543210fedcba98",
                "first-dirty-overlay-fingerprint",
                fixed_nonce,
            ),
            "the immutable base must be part of the remote-root identity"
        );
        assert_ne!(
            clean_overlay_remote_project_hash(base, "first-dirty-overlay-fingerprint", fixed_nonce,),
            clean_overlay_remote_project_hash(
                base,
                "second-conflicting-overlay-fingerprint",
                fixed_nonce,
            ),
            "the dirty overlay fingerprint must be part of the remote-root identity"
        );
    }

    /// Issue #60 regression: the pooled target store must resolve to the SAME
    /// absolute path for two clean-overlay executions whose remote roots
    /// differ only by job nonce — and that path must sit OUTSIDE both
    /// (teardown-reaped) roots, while keeping the `.rch-target-…-pool-…`
    /// naming GC conventions rely on.
    #[test]
    fn clean_overlay_pooled_target_dir_is_stable_across_job_nonces() {
        use super::stable_pooled_target_dir;

        let base_commit = "0123456789abcdef0123456789abcdef01234567";
        let fingerprint = "same-overlay-fingerprint";
        let hash_a =
            clean_overlay_remote_project_hash(base_commit, fingerprint, uuid::Uuid::from_u128(10));
        let hash_b =
            clean_overlay_remote_project_hash(base_commit, fingerprint, uuid::Uuid::from_u128(11));
        assert_ne!(hash_a, hash_b, "job nonces must keep remote roots distinct");

        let remote_base = "/data/tmp/rch";
        let project_id = "myproject";
        let root_a = format!("{remote_base}/{project_id}/{hash_a}");
        let root_b = format!("{remote_base}/{project_id}/{hash_b}");

        let pooled_name = ".rch-target-w1-pool-0123456789abcdef0123456789abcdef";
        let pool_a = stable_pooled_target_dir(remote_base, project_id, pooled_name);
        let pool_b = stable_pooled_target_dir(remote_base, project_id, pooled_name);

        assert_eq!(
            pool_a, pool_b,
            "pool location must not vary with the job nonce"
        );
        assert!(
            !pool_a.starts_with(&root_a) && !pool_a.starts_with(&root_b),
            "pool must live outside every per-command root: {pool_a}"
        );
        assert!(
            pool_a.contains("/.rch-target-") && pool_a.contains("-pool-"),
            "pool must keep the GC-recognized .rch-target-…-pool-… naming: {pool_a}"
        );
        // Trailing-slash remote_base normalizes identically.
        assert_eq!(
            stable_pooled_target_dir("/data/tmp/rch/", project_id, pooled_name),
            pool_a
        );
    }

    #[test]
    fn in_place_go_runtime_uses_the_worker_volume_without_moving_the_mirror() {
        use super::*;
        use rch_common::gc_roots::{GcRootSource, derive_gc_roots};
        use rch_common::remediation_config::PooledTargetConfig;
        use rch_common::stale_target_reap::GcClass;

        let selected = staging_worker(Some("/Volumes/build disk/builder's rch/"));
        let worker = selected_worker_to_config(&selected);
        let transfer = selected_transfer_config(
            &selected,
            TransferConfig::default(),
            &PathTopologyPolicy::default(),
            false,
        )
        .unwrap();
        assert_eq!(transfer.remote_base, "/data/tmp/rch");
        let base = pooled_store_base_for(&worker, None, true, &transfer.remote_base).unwrap();
        assert_eq!(base, "/Volumes/build disk/builder's rch");
        let source = Path::new("/data/projects/service");
        let target = go_runtime_target_dir(base, "service", source, worker.id.as_str(), 0, None);
        assert!(
            target.starts_with("/Volumes/build disk/builder's rch/service/.rch-target-go-pool-")
        );

        let roots =
            derive_gc_roots(&PooledTargetConfig::default(), &[]).with_worker_remote_base(&worker);
        assert_eq!(
            roots.attribute(&target).unwrap().source,
            GcRootSource::WorkerRemoteBase
        );
        assert_eq!(GcClass::from_path(&target), GcClass::Pooled);

        let mirror = "/data/projects/service";
        let pipeline = TransferPipeline::new(
            source.into(),
            "service".into(),
            "source-hash".into(),
            transfer,
        )
        .with_remote_path_override(mirror)
        .with_remote_cargo_target_dir_override(&target);
        for kind in [
            CompilationKind::GoBuild,
            CompilationKind::GoTest,
            CompilationKind::GoVet,
        ] {
            let execution = invocation_execution_pipeline(
                pipeline
                    .clone()
                    .with_compilation_kind(Some(kind))
                    .with_go_source_closure(true),
                &source.join("cmd"),
                "/data/projects/service/cmd",
            );
            assert_eq!(execution.remote_path(), "/data/projects/service/cmd");
            assert_eq!(execution.remote_cargo_target_dir(), target);
            let runtime = execution.managed_go_runtime_environment().unwrap();
            assert_eq!(runtime["GOCACHE"], format!("{target}/.rch-go/cache"));
            assert_eq!(runtime["GOTMPDIR"], format!("{target}/.rch-tmp"));
            assert!(
                runtime
                    .values()
                    .all(|dir| Path::new(dir).starts_with(&target))
            );
        }
    }

    #[test]
    fn go_runtime_targets_reuse_only_the_same_source_worker_and_lane() {
        use super::go_runtime_target_dir;
        use std::path::Path;

        let root = Path::new("/data/projects/service");
        let base = "/data/tmp/rch";
        let shared = go_runtime_target_dir(base, "service", root, "worker-a", 0, None);
        assert_eq!(
            shared,
            go_runtime_target_dir("/data/tmp/rch/", "service", root, "worker-a", 0, None)
        );
        assert!(shared.starts_with("/data/tmp/rch/service/.rch-target-go-pool-"));
        assert!(!Path::new(&shared).starts_with(root));
        for other in [
            go_runtime_target_dir(base, "service", root, "worker-b", 0, None),
            go_runtime_target_dir(base, "service", root, "worker-a", 1, None),
            go_runtime_target_dir(
                base,
                "service",
                Path::new("/data/projects/another/service"),
                "worker-a",
                0,
                None,
            ),
            go_runtime_target_dir(base, "service", root, "worker-a", 0, Some("attempt-a")),
        ] {
            assert_ne!(shared, other);
        }
        assert_ne!(
            go_runtime_target_dir(base, "service", root, "worker-a", 0, Some("attempt-a")),
            go_runtime_target_dir(base, "service", root, "worker-a", 0, Some("attempt-b"))
        );
    }

    /// Issue #64: the default (no `store_base`, no clean overlay) keeps the
    /// pooled store inside the project mirror — nobody's paths move until the
    /// setting is written.
    /// bd-sgvod: a lane's mirror is a sibling of the canonical one, so lane 0
    /// is never touched, and a daemon that predates lanes means lane 0.
    #[test]
    fn project_lane_mirrors_are_siblings_and_old_daemons_mean_lane_zero() {
        use super::project_lane_remote_root;

        assert_eq!(
            project_lane_remote_root("/data/projects/music_theory_data_tool", 2),
            "/data/projects/music_theory_data_tool.rch-lane-2"
        );
        assert_eq!(
            project_lane_remote_root("/data/projects/mtdt/", 1),
            "/data/projects/mtdt.rch-lane-1"
        );
        let old: rch_common::SelectedWorker = serde_json::from_value(serde_json::json!({
            "id": "hz3", "host": "h", "user": "u", "identity_file": "k",
            "slots_available": 1, "speed_score": 50.0
        }))
        .unwrap();
        assert_eq!(old.project_lane, 0);
        let lane: rch_common::SelectedWorker = serde_json::from_value(serde_json::json!({
            "id": "hz3", "host": "h", "user": "u", "identity_file": "k",
            "slots_available": 1, "speed_score": 50.0, "project_lane": 2
        }))
        .unwrap();
        assert_eq!(lane.project_lane, 2);
    }

    #[test]
    fn pooled_store_stays_in_the_mirror_without_a_store_base() {
        use super::pooled_store_base_for;

        for base in [None, Some("/worker/staging")] {
            let worker = super::selected_worker_to_config(&staging_worker(base));
            assert_eq!(
                pooled_store_base_for(&worker, None, false, "/data/tmp/rch"),
                None
            );
        }
    }

    /// Issue #64: a configured `store_base` governs EVERY build, not just
    /// clean-overlay runs, and outranks `[transfer] remote_base`.
    #[test]
    fn store_base_governs_ordinary_and_clean_overlay_builds() {
        use super::pooled_store_base_for;

        let worker = super::selected_worker_to_config(&staging_worker(Some("/worker/staging")));
        assert_eq!(
            pooled_store_base_for(&worker, Some("/bigdisk/rch-pools"), false, "/data/tmp/rch"),
            Some("/bigdisk/rch-pools")
        );
        assert_eq!(
            pooled_store_base_for(&worker, Some("/bigdisk/rch-pools"), true, "/data/tmp/rch"),
            Some("/bigdisk/rch-pools")
        );
        // Trailing slashes normalize, and an empty value is treated as unset.
        assert_eq!(
            pooled_store_base_for(&worker, Some("/bigdisk/rch-pools/"), false, "/data/tmp/rch"),
            Some("/bigdisk/rch-pools")
        );
        assert_eq!(
            pooled_store_base_for(&worker, Some(""), false, "/data/tmp/rch"),
            None
        );
    }

    /// Issue #60 stays intact: without a `store_base`, a clean-overlay run
    /// still relocates its pool under `[transfer] remote_base`.
    #[test]
    fn clean_overlay_without_store_base_uses_transfer_remote_base() {
        use super::pooled_store_base_for;

        let worker = super::selected_worker_to_config(&staging_worker(None));
        assert_eq!(
            pooled_store_base_for(&worker, None, true, "/data/tmp/rch/"),
            Some("/data/tmp/rch")
        );
    }

    /// A Unix `store_base` is not a valid path on a Windows worker, which
    /// keeps its drive-letter build base.
    #[test]
    fn windows_workers_ignore_the_unix_store_base() {
        use super::pooled_store_base_for;

        let mut selected = staging_worker(None);
        selected.declared_os = Some("windows".into());
        let worker = super::selected_worker_to_config(&selected);
        assert_eq!(
            pooled_store_base_for(&worker, Some("/bigdisk/rch-pools"), false, "/data/tmp/rch"),
            None
        );
        assert_eq!(
            pooled_store_base_for(&worker, Some("/bigdisk/rch-pools"), true, "/data/tmp/rch"),
            Some(crate::transfer::WINDOWS_DEFAULT_REMOTE_BASE)
        );
    }

    /// The pooled path under a `store_base` keeps the GC-recognized basename
    /// and is per-project, so two repos cannot collide.
    #[test]
    fn store_base_pooled_paths_are_per_project_and_gc_recognized() {
        use super::stable_pooled_target_dir;

        let name = ".rch-target-w1-pool-0123456789abcdef0123456789abcdef";
        let a = stable_pooled_target_dir("/bigdisk/rch-pools", "repo-a", name);
        let b = stable_pooled_target_dir("/bigdisk/rch-pools", "repo-b", name);
        assert_eq!(
            a,
            "/bigdisk/rch-pools/repo-a/{name}".replace("{name}", name)
        );
        assert_ne!(a, b);
        assert!(a.contains("/.rch-target-") && a.contains("-pool-"));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod concurrent_upload_tests {
    use super::run_bounded_source_uploads;
    use crate::transfer::{SyncResult, TransferPipeline};
    use rch_common::ssh::OwnedProcessGroup;
    use rch_common::{TransferConfig, WorkerConfig, WorkerId};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    const CHILD: &str = "RCH_CONCURRENT_UPLOAD_CHILD";

    tokio::task_local! {
        static UPLOAD_SCOPE: &'static str;
    }

    struct Fixture {
        directory: PathBuf,
        local: Vec<PathBuf>,
        roots: Vec<String>,
        pipelines: Vec<TransferPipeline>,
        identity: String,
        worker: WorkerConfig,
    }

    impl Fixture {
        fn new(name: &str, names: &[&str], fail: Option<usize>) -> Self {
            let base = PathBuf::from(std::env::var_os("RCH_UPLOAD_FIXTURE").unwrap());
            let directory = base.join(name);
            fs::create_dir_all(&directory).unwrap();
            let roots: Vec<_> = names
                .iter()
                .map(|name| directory.join("remote source ' quoted").join(name))
                .map(|path| path.to_str().unwrap().to_owned())
                .collect();
            let identity = Sha256::digest(directory.as_os_str().as_encoded_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let mut claimed = roots.clone();
            claimed.sort();
            claimed.dedup();
            let claim = format!("{}\n", claimed.join("\n"));
            let registry = base.join("registry");
            let digest = Sha256::digest(claim.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            fs::write(registry.join(format!("{identity}.{digest}.claim")), claim).unwrap();
            let rsync = rch_common::rsync_flavor::resolve_rsync(Some(
                &std::env::var("RCH_UPLOAD_REAL_RSYNC").unwrap(),
            ))
            .unwrap();
            let mut local = Vec::new();
            let mut pipelines = Vec::new();
            let mut rules_tsv = String::new();
            for (index, root) in roots.iter().enumerate() {
                let source = directory.join(format!("local source {index}"));
                fs::create_dir_all(source.join("empty/nested")).unwrap();
                fs::create_dir_all(root).unwrap();
                fs::write(source.join("input.txt"), b"selected\n").unwrap();
                fs::write(source.join("run.sh"), b"#!/bin/sh\nexit 0\n").unwrap();
                fs::set_permissions(source.join("run.sh"), fs::Permissions::from_mode(0o755))
                    .unwrap();
                symlink("input.txt", source.join("input-link")).unwrap();
                let should_fail = if fail == Some(index) { "1" } else { "0" };
                rules_tsv.push_str(&format!(
                    "{root}\t{}\t{index}\t{should_fail}\n",
                    directory.display()
                ));
                let pipeline = TransferPipeline::new(
                    source.clone(),
                    format!("source-{index}"),
                    identity.clone(),
                    TransferConfig {
                        sync_timeout_ms: Some(20_000),
                        source_sync_silence_timeout_secs: 15,
                        max_transfer_time_ms: Some(25_000),
                        ..Default::default()
                    },
                )
                .with_rsync(rsync.clone())
                .with_remote_path_override(root.clone())
                .with_sync_checksum(true)
                .with_source_authority(identity.clone())
                .unwrap();
                local.push(source);
                pipelines.push(pipeline);
            }
            fs::write(base.join("receivers.tsv"), rules_tsv).unwrap();
            Self {
                directory,
                local,
                roots,
                pipelines,
                identity,
                worker: WorkerConfig {
                    id: WorkerId::new("concurrent-upload-loopback"),
                    host: "concurrent-upload.invalid".into(),
                    user: "worker".into(),
                    identity_file: "/unused/concurrent-upload-key".into(),
                    ..WorkerConfig::default()
                },
            }
        }

        fn marker(&self, index: usize, state: &str) -> PathBuf {
            self.directory.join(format!("{index}.{state}"))
        }

        async fn entered(&self, index: usize) {
            wait_for(&self.marker(index, "entered")).await;
        }

        fn release(&self, index: usize) {
            fs::write(self.marker(index, "release"), b"proceed\n").unwrap();
        }

        async fn upload(&self, limit: usize) -> Vec<(usize, anyhow::Result<SyncResult>)> {
            UPLOAD_SCOPE
                .scope("dispatch transport", async {
                    run_bounded_source_uploads(&self.roots, limit, |index| async move {
                        assert_eq!(UPLOAD_SCOPE.get(), "dispatch transport");
                        let mut progress_lines = 0;
                        let result = self.pipelines[index]
                            .sync_to_remote_concurrent(&self.worker, &self.identity, |_| {
                                assert_eq!(UPLOAD_SCOPE.get(), "dispatch transport");
                                progress_lines += 1;
                            })
                            .await;
                        if result.is_ok() {
                            assert!(
                                progress_lines > 0,
                                "successful upload lost progress callbacks"
                            );
                        }
                        fs::write(self.marker(index, "client-finished"), b"observed\n").unwrap();
                        result
                    })
                    .await
                })
                .await
        }

        fn assert_bytes(&self, index: usize) {
            let remote = Path::new(&self.roots[index]);
            assert_eq!(
                fs::read(remote.join("input.txt")).unwrap(),
                fs::read(self.local[index].join("input.txt")).unwrap(),
            );
            assert!(remote.join("empty/nested").is_dir());
            assert_eq!(
                fs::read_link(remote.join("input-link")).unwrap(),
                Path::new("input.txt")
            );
            assert_ne!(
                fs::metadata(remote.join("run.sh"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o111,
                0
            );
        }

        fn maximum_receivers(&self) -> usize {
            let events = fs::read_to_string(self.directory.join("receivers.log")).unwrap();
            let mut active = std::collections::BTreeSet::new();
            let mut maximum = 0;
            for line in events.lines() {
                let (event, receiver) = line.split_once(' ').unwrap();
                match event {
                    "enter" => assert!(active.insert(receiver)),
                    "exit" => assert!(active.remove(receiver)),
                    _ => panic!("unknown receiver event {line}"),
                }
                maximum = maximum.max(active.len());
            }
            assert!(
                active.is_empty(),
                "source upload returned while a receiver was live"
            );
            maximum
        }
    }

    async fn wait_for(path: &Path) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("receiver did not reach {}", path.display()));
    }

    // SSH is bridged to a local shell in an isolated child. The rsync protocol,
    // production upload supervisor, actual kernel locks, streaming runner and
    // bounded scheduler all execute. A seeded claim exercises per-activity
    // authority; the separate source-lock tests cover durable grant acquisition.
    #[tokio::test]
    async fn concurrent_source_uploads_compose_real_receivers_and_failure_drain() {
        if std::env::var_os(CHILD).is_none() {
            let fixture = tempfile::Builder::new()
                .prefix("rch-concurrent-upload-")
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            fs::create_dir(fixture.path().join("registry")).unwrap();
            let rsync = rch_common::rsync_flavor::resolve_rsync(None).unwrap();
            for (name, contents) in [("ssh", SSH), ("rsync", RECEIVER)] {
                let path = fixture.path().join(name);
                fs::write(&path, contents).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "concurrent_source_uploads_compose_real_receivers_and_failure_drain",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .env("RCH_MOCK_SSH", "0")
                .env("RCH_UPLOAD_FIXTURE", fixture.path())
                .env("RCH_UPLOAD_REAL_RSYNC", &rsync.path)
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        fixture.path().display(),
                        std::env::var("PATH").unwrap()
                    ),
                )
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = OwnedProcessGroup::spawn(&mut command).unwrap();
            let mut stdout = child.take_stdout().unwrap();
            let mut stderr = child.take_stderr().unwrap();
            let mut out = Vec::new();
            let mut err = Vec::new();
            let (status, output, error) = tokio::time::timeout(Duration::from_secs(90), async {
                tokio::join!(
                    child.wait(),
                    stdout.read_to_end(&mut out),
                    stderr.read_to_end(&mut err)
                )
            })
            .await
            .expect("concurrent upload fixture timed out");
            output.unwrap();
            error.unwrap();
            assert!(
                status.unwrap().success(),
                "stdout={}\nstderr={}\nfixture={}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err),
                fixture.path().display()
            );
            return;
        }

        let parallel = Fixture::new("parallel", &["left", "right", "third"], None);
        let control = async {
            parallel.entered(0).await;
            parallel.entered(1).await;
            assert!(
                !parallel.marker(2, "entered").exists(),
                "upload bound exceeded"
            );
            parallel.release(1);
            parallel.entered(2).await;
            assert!(!parallel.marker(0, "exited").exists());
            parallel.release(0);
            parallel.release(2);
        };
        let (result, ()) = tokio::join!(parallel.upload(2), control);
        assert_eq!(result.len(), 3);
        for (expected, (index, result)) in result.into_iter().enumerate() {
            assert_eq!(index, expected, "completion order changed source ordinals");
            result.unwrap();
            parallel.assert_bytes(index);
        }
        assert_eq!(
            parallel.maximum_receivers(),
            2,
            "disjoint receivers did not overlap"
        );

        // A warm edit that preserves rsync's quick-check metadata must still
        // refresh exact bytes through the concurrent path's checksum policy.
        let input = parallel.local[0].join("input.txt");
        let before = fs::metadata(&input).unwrap();
        fs::write(&input, b"modified\n").unwrap();
        fs::File::options()
            .write(true)
            .open(&input)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(before.modified().unwrap()))
            .unwrap();
        assert_eq!(before.len(), fs::metadata(&input).unwrap().len());
        assert_eq!(
            before.modified().unwrap(),
            fs::metadata(&input).unwrap().modified().unwrap()
        );
        parallel.pipelines[0]
            .sync_to_remote_concurrent(&parallel.worker, &parallel.identity, |_| {})
            .await
            .unwrap();
        parallel.assert_bytes(0);

        // Authority and lock keys are canonical even when an ordinary remote
        // override spells the same receiver destination with duplicate slashes.
        let raw_root = parallel.roots[0].replace("/remote source", "//remote source");
        assert_ne!(raw_root, parallel.roots[0]);
        parallel.pipelines[0]
            .clone()
            .with_remote_path_override(raw_root)
            .sync_to_remote_concurrent(&parallel.worker, &parallel.identity, |_| {})
            .await
            .unwrap();
        parallel.assert_bytes(0);

        let overlap = Fixture::new("overlap", &["parent", "parent/child"], None);
        fs::write(overlap.local[1].join("input.txt"), b"child wins\n").unwrap();
        let control = async {
            overlap.entered(0).await;
            assert!(!overlap.marker(1, "entered").exists());
            overlap.release(0);
            overlap.entered(1).await;
            assert!(overlap.marker(0, "exited").exists());
            overlap.release(1);
        };
        let (result, ()) = tokio::join!(overlap.upload(2), control);
        assert_eq!(result.len(), 2);
        for (_, result) in result {
            result.unwrap();
        }
        assert_eq!(overlap.maximum_receivers(), 1);
        overlap.assert_bytes(0);
        overlap.assert_bytes(1);

        let failure = Fixture::new("failure", &["bad", "drain", "unstarted"], Some(0));
        let control = async {
            failure.entered(0).await;
            failure.entered(1).await;
            failure.release(0);
            wait_for(&failure.marker(0, "client-finished")).await;
            assert!(!failure.marker(1, "exited").exists());
            assert!(!failure.marker(2, "entered").exists());
            failure.release(1);
        };
        let (result, ()) = tokio::join!(failure.upload(2), control);
        assert_eq!(result.len(), 2, "failure admitted an additional upload");
        assert!(result[0].1.is_err());
        assert!(result[1].1.is_ok());
        assert!(failure.marker(1, "exited").exists());
        assert!(!failure.marker(2, "entered").exists());
        assert_eq!(failure.maximum_receivers(), 2);
        failure.assert_bytes(1);
    }

    const SSH: &str = r#"#!/bin/sh
set -eu
found=0
while [ "$#" -gt 0 ]; do
    arg=$1
    shift
    if [ "$arg" = "concurrent-upload.invalid" ] || [ "$arg" = "worker@concurrent-upload.invalid" ]; then
        found=1
        break
    fi
done
[ "$found" -eq 1 ] || exit 99
raw_cmd=$(IFS=' '; printf '%s' "$*")
cmd=$(printf '%s\n' "$raw_cmd" | RCH_OLD="/var/tmp/rch-source-authority-locks/claims-v1" RCH_NEW="$RCH_UPLOAD_FIXTURE/registry" awk '
    BEGIN { old = ENVIRON["RCH_OLD"]; new = ENVIRON["RCH_NEW"]; olen = length(old) }
    {
        line = $0; out = ""
        while ((pos = index(line, old)) > 0) {
            out = out substr(line, 1, pos - 1) new
            line = substr(line, pos + olen)
        }
        printf "%s\n", out line
    }')
exec sh -c "$cmd"
"#;

    const RECEIVER: &str = r#"#!/bin/sh
set -eu
last=""
for arg in "$@"; do
    last="$arg"
done
norm=$(printf '%s' "$last" | LC_ALL=C sed 's://*:/:g; s:/$::')
tab=$(printf '\t')
found=0
while IFS="$tab" read -r r_root r_dir r_label r_fail; do
    if [ "$r_root" = "$norm" ]; then
        found=1
        break
    fi
done < "$RCH_UPLOAD_FIXTURE/receivers.tsv"
[ "$found" -eq 1 ] || { printf 'missing receiver rule for %s\n' "$norm" >&2; exit 98; }

record() {
    if command -v flock >/dev/null 2>&1; then
        (
            flock 9
            printf '%s %s\n' "$1" "$r_label" >&9
        ) 9>>"$r_dir/receivers.log"
    else
        while ! (set -C; : > "$r_dir/receivers.log.lock") 2>/dev/null; do
            sleep 0.005
        done
        printf '%s %s\n' "$1" "$r_label" >> "$r_dir/receivers.log"
        rm -f "$r_dir/receivers.log.lock"
    fi
}

recorded_exit=0
finish() {
    if [ "$recorded_exit" -eq 0 ]; then
        recorded_exit=1
        record exit
        : > "$r_dir/$r_label.exited"
    fi
}

record enter
trap finish EXIT
: > "$r_dir/$r_label.entered"
status=99
i=0
while [ ! -e "$r_dir/$r_label.release" ]; do
    if [ "$i" -ge 1500 ]; then
        printf 'fixture did not release receiver %s\n' "$r_label" >&2
        exit 97
    fi
    sleep 0.01
    i=$((i + 1))
done
if [ "$r_fail" = "1" ]; then
    printf 'injected source receiver failure\n' >&2
    status=23
else
    status=0
    "$RCH_UPLOAD_REAL_RSYNC" "$@" || status=$?
fi
exit "$status"
"#;
}
