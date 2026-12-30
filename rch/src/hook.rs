//! PreToolUse and BeforeTool hook implementation.
//!
//! Handles incoming shell hook requests, classifies commands,
//! and routes compilation commands to remote workers.

use crate::command_ledger::CommandResult;
use crate::config::load_config;
use crate::error::{ArtifactRetrievalWarning, DaemonError, TransferError};
use crate::state::primitives::atomic_write_private;
use crate::status_types::format_bytes;
use crate::toolchain::{detect_clean_checkout_toolchain, detect_toolchain, parse_channel_string};
use crate::transfer::{
    SyncResult, TransferPipeline, WorkerPlatform, clean_overlay_include_patterns,
    compute_project_hash_with_dependency_roots_and_policy, configure_clean_git_command,
    default_bun_artifact_patterns, default_c_cpp_artifact_patterns, default_rust_artifact_patterns,
    default_rust_test_artifact_patterns, default_zigbuild_artifact_patterns, project_id_from_path,
};
use crate::ui::console::RchConsole;
use anyhow::Context;
#[cfg(test)]
use rch_common::HookInput;
use rch_common::errors::catalog::ErrorCode;
pub(crate) use rch_common::hook_decision::{
    ConfigLocalPolicy, command_local_policy, config_local_policy,
};
use rch_common::hook_decision::{HOOK_INPUT_LIMIT, env_flag_enabled, inline_remote_program};
#[cfg(test)]
use rch_common::hook_decision::{
    configured_job_command, requires_remote_build as hook_requires_remote_build,
};
use rch_common::job_identity::{DurableJobLease, JobIdentity, default_job_lease_directory};
use rch_common::repo_updater_contract::{
    REPO_UPDATER_ALLOW_OVERRIDE_ENV, REPO_UPDATER_ALLOWED_HOSTS_ENV, REPO_UPDATER_ALLOWLIST_ENV,
    REPO_UPDATER_AUTH_CREDENTIAL_ID_ENV, REPO_UPDATER_AUTH_EXPIRES_AT_MS_ENV,
    REPO_UPDATER_AUTH_ISSUED_AT_MS_ENV, REPO_UPDATER_AUTH_MODE_ENV, REPO_UPDATER_AUTH_REVOKED_ENV,
    REPO_UPDATER_AUTH_SCOPES_ENV, REPO_UPDATER_AUTH_SOURCE_ENV,
    REPO_UPDATER_AUTH_VERIFIED_HOSTS_ENV, REPO_UPDATER_OVERRIDE_APPROVED_AT_MS_ENV,
    REPO_UPDATER_OVERRIDE_AUDIT_EVENT_ID_ENV, REPO_UPDATER_OVERRIDE_JUSTIFICATION_ENV,
    REPO_UPDATER_OVERRIDE_OPERATOR_ID_ENV, REPO_UPDATER_OVERRIDE_TICKET_REF_ENV,
    REPO_UPDATER_REQUIRE_HOST_IDENTITY_ENV, REPO_UPDATER_REQUIRED_SCOPES_ENV,
    REPO_UPDATER_ROTATION_MAX_AGE_SECS_ENV, REPO_UPDATER_TRUSTED_HOST_IDENTITIES_ENV,
    RepoUpdaterAuthContext, RepoUpdaterAuthMode, RepoUpdaterCredentialSource,
    RepoUpdaterOperatorOverride, RepoUpdaterTrustedHostIdentity, RepoUpdaterVerifiedHostIdentity,
};
#[cfg(all(feature = "rich-ui", unix))]
use rch_common::ui::RchTheme;
use rch_common::{
    BuildHeartbeatPhase, BuildHeartbeatRequest, Classification, ColorMode, CommandPriority,
    CommandTimingBreakdown, CompilationKind, ControlState, DependencyClosurePlan, HookOutput,
    IncidentEvent, IncidentEventType, IncidentLedger, IncidentLedgerConfig, IncidentReasonCode,
    IncidentSource, OutputVisibility, REPO_UPDATER_CANONICAL_PROJECTS_ROOT,
    RepoUpdaterAdapterCommand, RepoUpdaterAdapterContract, RepoUpdaterAdapterRequest,
    RepoUpdaterOutputFormat, RequestedWorkerFacts, RequestedWorkerOutcome, RequestedWorkerStatus,
    RequiredRuntime, SelectedMode, SelectedWorker, SelectionBlocker, SelectionReason,
    SelectionResponse, SelfHealingConfig, ToolchainInfo, TransferConfig, WorkerConfig, WorkerId,
    build_dependency_closure_plan_with_policy, build_invocation, classify_command,
    default_socket_path, evaluate_requested_worker, mock, normalize_project_path_with_policy,
    path_topology::PathTopologyPolicy,
    redaction::{redact_path, redact_secrets},
    ui::{
        ArtifactSummary, CelebrationSummary, CompilationProgress, CompletionCelebration, Icons,
        OutputContext, TransferProgress,
    },
};
use rch_telemetry::protocol::{
    PIGGYBACK_MARKER, TelemetrySource, TestRunRecord, WorkerTelemetry,
    extract_piggybacked_telemetry,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Component;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};
use tracing::{debug, info, warn};
use which::which;

mod fresh_job_results;

#[cfg(all(feature = "rich-ui", unix))]
use rich_rust::renderables::Panel;

// ============================================================================
// Exit Code Constants
// ============================================================================
//
// Cargo test (and cargo build/check/clippy) use specific exit codes:
//
// - 0:   Success (all tests passed, or build succeeded)
// - 1:   Build/compilation error (couldn't compile tests or crate)
// - 101: Test failures (tests compiled and ran, but some failed)
// - 128+N: Process killed by signal N (e.g., 137 = SIGKILL, 143 = SIGTERM)
//
// For RCH, ALL non-zero exits should deny local re-execution because:
// 1. Exit 101: Tests failed remotely, re-running locally won't help
// 2. Exit 1: Build error would occur locally too
// 3. Exit 128+N: The termination cause is unknown; local reruns may also fail
//
// The only exception is toolchain failures (missing rust version), which
// should fall back to local in case the local machine has the toolchain.

/// Exit code for successful cargo command (tests passed, build succeeded).
#[allow(dead_code)]
const EXIT_SUCCESS: i32 = 0;

/// Exit code for build/compilation error.
const EXIT_BUILD_ERROR: i32 = 1;

/// Exit code for cargo test when tests ran but some failed.
#[allow(dead_code)] // Used in run_exec
pub(crate) const EXIT_TEST_FAILURES: i32 = 101;

/// Minimum exit code indicating the process was killed by a signal.
/// Exit code = 128 + signal number (e.g., 137 = 128 + 9 = SIGKILL).
#[allow(dead_code)] // Used in run_exec
const EXIT_SIGNAL_BASE: i32 = 128;

/// Collection failures including RCH-E309 can supersede a nonzero payload
/// exit. A completed command can also return this code with full delivery.
pub(crate) const EXIT_ARTIFACT_TRANSFER_FAILED: i32 = 102;

/// A transient strict refusal can return this code. Only the original
/// attempt history can establish whether another submission is safe.
pub(crate) const EXIT_REMOTE_REQUIRED_REFUSED: i32 = 103;

/// Worker resource refusal. A completed command may return the same value.
pub(crate) const EXIT_RESOURCE_REFUSED: i32 = 120;

/// Opt-out knob for remote target-dir REUSE. When set to a truthy value the hook
/// falls back to the legacy unique-per-job remote target dir name
/// (`remote_cargo_target_dir_name`) instead of the stable pooled name, for users
/// who hit problems with the shared pool.
const RCH_DISABLE_TARGET_REUSE_ENV: &str = "RCH_DISABLE_TARGET_REUSE";

/// Validated source-tree policy for an explicit clean-overlay `rch exec` run.
///
/// The commit is resolved to an object ID before worker selection, and every
/// overlay path is normalized relative to the Git toplevel. The transfer layer
/// can therefore materialize an immutable base and upload only these paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CleanOverlaySpec {
    repository_root: PathBuf,
    invocation_directory: PathBuf,
    base_commit: String,
    tree_object: String,
    overlay_paths: Vec<PathBuf>,
    /// Absent tracked files or absent subtrees within an explicitly selected
    /// directory. Admission seals this inventory; later missing files cannot
    /// acquire deletion authority.
    overlay_deletions: Vec<PathBuf>,
    overlay_fingerprint: String,
    /// The selected files as they were at admission. None without an overlay.
    overlay_copy: Option<overlay_copy::OverlayCopy>,
    submodules: Vec<CleanOverlaySubmodule>,
    dependencies: Vec<(PathBuf, CleanOverlaySpec)>,
    primary_directory: Option<PathBuf>,
}

/// One gitlink selected by the immutable superproject tree. Paths are relative
/// to the primary repository, including for recursively nested submodules.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CleanOverlaySubmodule {
    path: PathBuf,
    base_commit: String,
    tree_object: String,
}

impl CleanOverlaySpec {
    fn invocation_root(&self) -> PathBuf {
        self.repository_root.join(&self.invocation_directory)
    }

    fn remote_invocation_root(&self, repository_root: &str) -> String {
        if self.invocation_directory.as_os_str().is_empty() {
            repository_root.to_owned()
        } else {
            format!(
                "{}/{}",
                repository_root.trim_end_matches('/'),
                self.invocation_directory.display()
            )
        }
    }

    pub(super) fn base_commit(&self) -> &str {
        &self.base_commit
    }

    pub(super) fn overlay_paths(&self) -> &[PathBuf] {
        &self.overlay_paths
    }

    pub(super) fn is_deleted(&self, path: &Path) -> bool {
        crate::transfer::clean_overlay_path_is_deleted(&self.overlay_deletions, path)
    }

    pub(super) fn live_overlay_paths(&self) -> Vec<PathBuf> {
        self.overlay_paths
            .iter()
            .filter(|path| !self.is_deleted(path))
            .cloned()
            .collect()
    }

    pub(super) fn is_base_only(&self) -> bool {
        self.overlay_paths.is_empty()
    }

    /// Turn hashes of files in the invocation folder into hashes of what this
    /// build uploads for them: the committed version, unless a file is part of
    /// the overlay. A file that is not uploaded is left out (bd-iv12j).
    pub(super) async fn uploaded_hashes(
        &self,
        local: std::collections::BTreeMap<PathBuf, UploadedFile>,
    ) -> anyhow::Result<std::collections::BTreeMap<PathBuf, UploadedFile>> {
        let mut uploaded = std::collections::BTreeMap::new();
        if local.is_empty() {
            return Ok(uploaded);
        }
        let tree = git_output_bytes(
            &self.repository_root,
            &["ls-tree", "-rz", "--full-tree", &self.base_commit],
        )
        .await?;
        let committed = parse_clean_base_tree(&tree)?
            .into_iter()
            .filter(|entry| entry.mode & 0o170000 == 0o100000)
            .map(|entry| (entry.path, entry.object_id))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut from_commit = Vec::new();
        for (relative, file) in local {
            let path = self.invocation_directory.join(&relative);
            if self
                .overlay_paths
                .iter()
                .any(|overlay| path.starts_with(overlay))
            {
                uploaded.insert(relative, file);
            } else if let Some(object_id) = committed.get(&path) {
                from_commit.push((relative, file, object_id.clone()));
            }
        }
        let object_ids = from_commit
            .iter()
            .map(|(_, _, object_id)| object_id.clone())
            .collect::<Vec<_>>();
        let blobs = git_blob_batch(&self.repository_root, &object_ids).await?;
        for (relative, file, object_id) in from_commit {
            let blob = blobs
                .get(&object_id)
                .with_context(|| format!("Git did not return {}", relative.display()))?;
            let hash = blake3::hash(blob).to_hex().to_string();
            let differed_here = hash != file.hash;
            uploaded.insert(
                relative,
                UploadedFile {
                    hash,
                    differed_here,
                },
            );
        }
        Ok(uploaded)
    }

    pub(super) fn overlay_fingerprint(&self) -> &str {
        &self.overlay_fingerprint
    }

    /// Receipt emitted only after the worker has successfully executed this
    /// immutable base plus verified overlay.
    pub(super) fn execution_receipt(&self) -> String {
        let mut receipt = format!(
            "[RCH] clean-overlay receipt: base={} overlay-fingerprint={} tree={}",
            self.base_commit, self.overlay_fingerprint, self.tree_object
        );
        if !self.invocation_directory.as_os_str().is_empty() {
            receipt.push_str(&format!(
                " invocation-directory={}",
                self.invocation_directory.display()
            ));
        }
        for submodule in &self.submodules {
            receipt.push_str(&format!(
                " submodule={}@{} submodule-tree={}",
                submodule.path.display(),
                submodule.base_commit,
                submodule.tree_object
            ));
        }
        for (root, spec) in &self.dependencies {
            receipt.push_str(&format!(
                " dependency-root={} commit={} tree={} overlay-fingerprint={}",
                root.display(),
                spec.base_commit,
                spec.tree_object,
                spec.overlay_fingerprint
            ));
            for submodule in &spec.submodules {
                receipt.push_str(&format!(
                    " dependency-submodule={}@{} submodule-tree={}",
                    root.join(&submodule.path).display(),
                    submodule.base_commit,
                    submodule.tree_object
                ));
            }
        }
        receipt
    }

    pub(super) async fn verify_archive_attributes(
        &self,
        project_root: &Path,
    ) -> anyhow::Result<()> {
        validate_clean_overlay_archive_attributes(project_root, &self.base_commit).await?;
        for submodule in &self.submodules {
            let root = clean_overlay_submodule_root(project_root, &submodule.path).await?;
            validate_clean_overlay_archive_attributes(&root, &submodule.base_commit).await?;
        }
        Ok(())
    }

    /// Where the selected files are read from: never the checkout, whose files
    /// may change while the build waits for a worker.
    pub(super) fn overlay_root(&self) -> &Path {
        self.overlay_copy
            .as_ref()
            .map_or(&*self.repository_root, overlay_copy::OverlayCopy::root)
    }

    /// Restrict `pipeline` to the selected files, taken from [`Self::overlay_root`].
    pub(super) fn upload_overlay_only(
        &self,
        pipeline: TransferPipeline,
    ) -> anyhow::Result<TransferPipeline> {
        Ok(pipeline
            .with_upload_source_root(self.overlay_root().to_path_buf())
            .with_sync_include_patterns(clean_overlay_include_patterns(
                self.overlay_root(),
                &self.live_overlay_paths(),
            )?)
            .with_clean_overlay_deletions(&self.overlay_deletions)?
            .with_sync_delete(false)
            .with_sync_checksum(true))
    }

    pub(super) fn verify_overlay_unchanged(&self) -> anyhow::Result<()> {
        let current = clean_overlay_selected_fingerprint(
            self.overlay_root(),
            &self.overlay_paths,
            &self.overlay_deletions,
            &self.submodules,
        )?;
        if current != self.overlay_fingerprint {
            anyhow::bail!(
                "clean-overlay input changed after admission (expected {}, found {}); refusing remote execution",
                self.overlay_fingerprint,
                current
            );
        }
        Ok(())
    }
}

/// Return the daemon-history identity for one execution.
///
/// Ordinary syncs retain their project-wide exclusion because they share a
/// mutable remote root. A clean-overlay job instead owns a fresh remote root,
/// so its daemon identity includes the verified source inputs and a job nonce.
/// This permits two isolated snapshots of the same project to consume separate
/// worker slots without making default-mode syncs concurrent. Builds of one
/// target `pool` still take turns on a worker, so the identity shows the pool.
fn selection_project_for_execution(
    project: &str,
    clean_overlay: Option<&CleanOverlaySpec>,
    job_nonce: uuid::Uuid,
    pool: Option<&str>,
) -> String {
    let Some(spec) = clean_overlay else {
        return project.to_string();
    };

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rch-clean-overlay-selection-project-v1\0");
    hasher.update(project.as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.base_commit().as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.overlay_fingerprint().as_bytes());
    hasher.update(b"\0invocation-directory\0");
    hasher.update(spec.invocation_directory.as_os_str().as_encoded_bytes());
    for (root, dependency) in &spec.dependencies {
        hasher.update(b"\0dependency\0");
        hasher.update(root.as_os_str().as_encoded_bytes());
        hasher.update(b"\0");
        hasher.update(dependency.base_commit.as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(job_nonce.as_bytes());
    rch_common::pooled_target_key::overlay_build_identity(project, pool, &hasher.finalize())
}

/// Name the source and target pair that a clean-overlay build has to itself on
/// a worker. The pair's directory (`source_pair_pool` in
/// `transfer_orchestration`) also depends on the worker, which two builds on
/// one worker have in common. `None` where every build gets a source and a
/// target of its own: with `reuse` switched off, and on Windows workers.
fn clean_overlay_pool(
    spec: &CleanOverlaySpec,
    toolchain: Option<&ToolchainInfo>,
    command: &str,
    reuse: bool,
) -> Option<String> {
    let windows =
        rch_common::admit_preflight::required_os_for_command(command).as_deref() == Some("windows");
    if !reuse || windows {
        return None;
    }
    let mut pool = cargo_target_dir::pooled_target_key(&spec.repository_root, toolchain, command)
        .as_str()
        .to_owned();
    for (root, _) in &spec.dependencies {
        pool.push('/');
        pool.push_str(&root.file_name().unwrap_or_default().to_string_lossy());
    }
    Some(pool)
}

/// Return a per-job selection identity for a `--source-content-receipt`
/// read-only `cargo fmt --check` run (bd-k90ud).
///
/// Like `--clean-overlay`, a receipt-backed `cargo fmt --check` materializes an
/// isolated remote source container (`source-content-<build_id>-<hash>`) rather
/// than mutating the shared mirror, and requires the worker's `rustfmt`
/// component gate in `rchd`.
fn selection_project_for_source_content_fmt_check(project: &str, job_nonce: uuid::Uuid) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rch-source-content-fmt-selection-project-v1\0");
    hasher.update(project.as_bytes());
    hasher.update(b"\0");
    hasher.update(job_nonce.as_bytes());
    rch_common::pooled_target_key::overlay_build_identity(project, None, &hasher.finalize())
}

static HOOK_MODE_PANIC_FAIL_OPEN: AtomicBool = AtomicBool::new(false);
static AUTOSTART_LOCK_SEQUENCE: AtomicU64 = AtomicU64::new(0);

use rch_common::util::mask_sensitive_command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemotePipelineFailurePolicy {
    AllowLocalFallback,
    FailClosedNoLocalFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceNamespacePreflightStage {
    NamespaceInitialization,
}

/// Issued only after the exact admitted journal durably records a failed
/// namespace preflight phase with no source intent or observed outcome. The
/// original transport error stays in the chain; it must not be confused with
/// a timeout after admission. A daemon terminal receipt determines the outcome.
#[derive(Debug, Clone, thiserror::Error)]
#[error(
    "RCH_SOURCE_NAMESPACE_PRE_ADMISSION_FAILED worker={worker_id} build={build_id} stage={stage:?}: no source or execution grant was issued"
)]
struct SourceNamespacePreflightFailure {
    local_wrapper_id: String,
    worker_id: WorkerId,
    build_id: u64,
    stage: SourceNamespacePreflightStage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceNamespacePreflightCompletion {
    Failed,
    Cancelled,
}

impl SourceNamespacePreflightCompletion {
    fn exit_code(self) -> i32 {
        match self {
            Self::Failed => EXIT_BUILD_ERROR,
            Self::Cancelled => 130,
        }
    }
}

/// A release ACK proves that the reservation is retired, but a cancellation
/// may already have supplied its terminal result. Read the exact receipt
/// before recording an outcome or retrying. A missing reply leaves exit=None
/// so owner-verified restart recovery can reconcile that same daemon receipt.
async fn confirm_source_namespace_preflight_release(
    writer: &DurableLeaseWriter,
    failure: &SourceNamespacePreflightFailure,
    release_acknowledged: bool,
    socket_path: &str,
) -> anyhow::Result<SourceNamespacePreflightCompletion> {
    let result = async {
        anyhow::ensure!(
            release_acknowledged,
            "namespace preflight reservation release is unconfirmed"
        );
        let observed = writer.snapshot();
        writer.validate_source_namespace_preflight_identity(&observed, failure)?;
        let completion =
            daemon_ipc::query_source_namespace_preflight_completion(socket_path, &observed).await?;
        writer.record_source_namespace_preflight_completion(failure, completion)?;
        Ok(completion)
    }
    .await;
    result.map_err(|error: anyhow::Error| {
        error
            .context("namespace preflight terminal receipt could not be reconciled")
            .context(crate::transfer::RemoteExecutionUnconfirmed)
    })
}

/// A typed pre-execution refusal proves that this attempt never launched its
/// command, but its release can race a daemon cancellation. Confirm the terminal
/// receipt before recording either disposition or permitting a local run.
async fn confirm_pre_execution_release(
    writer: &DurableLeaseWriter,
    release_acknowledged: bool,
    socket_path: &str,
) -> anyhow::Result<SourceNamespacePreflightCompletion> {
    let result = async {
        anyhow::ensure!(
            release_acknowledged,
            "pre-execution reservation release is unconfirmed"
        );
        let observed = writer.snapshot();
        // This is the same pre-execution refusal/cancellation receipt used by
        // namespace preflight. An ACK alone does not establish which won.
        let completion =
            daemon_ipc::query_source_namespace_preflight_completion(socket_path, &observed).await?;
        writer.acknowledge_observed_completion(&observed, completion.exit_code())?;
        Ok(completion)
    }
    .await;
    result.map_err(|error: anyhow::Error| {
        error
            .context("pre-execution terminal receipt could not be reconciled")
            .context(crate::transfer::RemoteExecutionUnconfirmed)
    })
}

fn classify_remote_pipeline_failure(error: &anyhow::Error) -> RemotePipelineFailurePolicy {
    if requires_recovery_before_release(error)
        || (is_ssh_command_timeout_error(error) && !error.is::<SourceNamespacePreflightFailure>())
        || error.is::<crate::transfer::RemoteBuildCancelled>()
        || error
            .downcast_ref::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
            .is_some_and(|failure| failure.started)
        || error
            .downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
            .is_some_and(|failure| failure.started || failure.growth_bytes > 0)
    {
        RemotePipelineFailurePolicy::FailClosedNoLocalFallback
    } else {
        RemotePipelineFailurePolicy::AllowLocalFallback
    }
}

/// Supervisor refusals share a wrapper exit with legitimate payloads. Only
/// the selected worker's verified, non-mutating refusal establishes no start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResourceRefusal {
    Disk,
    Cpu,
}

impl ResourceRefusal {
    fn observed(error: &anyhow::Error, worker: &WorkerId) -> Option<Self> {
        if classify_remote_pipeline_failure(error)
            != RemotePipelineFailurePolicy::AllowLocalFallback
        {
            return None;
        }
        if let Some(disk) = error.downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>() {
            return (disk.worker_id == worker.as_str()).then_some(Self::Disk);
        }
        error
            .downcast_ref::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
            .filter(|cpu| cpu.worker_id == worker.as_str())
            .map(|_| Self::Cpu)
    }

    // The existing journal phase is attempt-scoped. A pending selection
    // replaces it, and only a proven non-admission restores that attempt.
    fn phase(self) -> &'static str {
        match self {
            Self::Disk => "disk_admission_refused",
            Self::Cpu => "cpu_admission_refused",
        }
    }

    fn from_phase(phase: &str) -> Option<Self> {
        [Self::Disk, Self::Cpu]
            .into_iter()
            .find(|r| r.phase() == phase)
    }

    fn error_code(self) -> Option<&'static str> {
        (self == Self::Disk).then_some("RCH-E330")
    }
}

/// The exit rchd recorded for a recovered build. The journal keeps it apart
/// from the exit this client observed (see recovery_completion.rs).
pub(crate) fn recorded_daemon_exit(lease: &DurableJobLease) -> Option<i64> {
    lease.recovery.as_ref()?.get("daemon_exit_code")?.as_i64()
}

/// Name what `rch jobs recover --without-outputs` left out, next to the
/// command's own exit status: such a job ends with 102 although its command
/// may have succeeded.
pub(crate) fn report_given_up_outputs(lease: &DurableJobLease, report: &mut serde_json::Value) {
    let Some(recipe) = lease.recovery.as_ref() else {
        return;
    };
    if recipe["outputs_given_up"] == true {
        report["outputs_given_up"] = true.into();
        report["command_exit_code"] = recipe["exit_code"].clone();
    }
}

/// The worker's supervisor ends a cancelled build with 120, the code that
/// otherwise means a resource refusal; rchd records 130 for it (bd-f2wt5).
/// A refusal reported by the worker, or a retained job result, rules it out.
pub(crate) fn cancelled_build(lease: &DurableJobLease) -> bool {
    lease.exit_code == Some(EXIT_RESOURCE_REFUSED)
        && recorded_daemon_exit(lease) == Some(130)
        && ResourceRefusal::from_phase(&lease.phase).is_none()
        && retained_job_result(lease).is_none()
}

/// Diagnostic context only. A supervisor report can outlive a failure to
/// retire its source locks. It must never become a retry or release grant.
#[derive(Debug, thiserror::Error)]
#[error("worker {worker} reported {phase} before cleanup failed")]
struct ReportedRefusal {
    worker: WorkerId,
    phase: &'static str,
}

/// A durable command exit survived a failure to release its source locks.
/// This is diagnostic evidence only. Keep the reservation until recovery
/// proves release, even when the command succeeded.
#[derive(Debug, thiserror::Error)]
#[error("remote command on {worker} exited {payload_exit_code}, source release unconfirmed")]
struct SourceReleasePending {
    worker: WorkerId,
    build_id: u64,
    wrapper_id: String,
    payload_exit_code: i32,
}

fn pending_release_exit(
    error: &anyhow::Error,
    worker: &str,
    build_id: u64,
    wrapper_id: &str,
) -> Option<i32> {
    let pending = error.downcast_ref::<SourceReleasePending>()?;
    (pending.worker.as_str() == worker
        && pending.build_id == build_id
        && pending.wrapper_id == wrapper_id)
        .then_some(pending.payload_exit_code)
}

fn unconfirmed_after_supervisor(
    error: anyhow::Error,
    worker: &WorkerId,
    report: Option<ResourceRefusal>,
) -> anyhow::Error {
    let error = match report {
        Some(refusal) => error.context(ReportedRefusal {
            worker: worker.clone(),
            phase: refusal.phase(),
        }),
        None => error,
    };
    error.context(crate::transfer::RemoteExecutionUnconfirmed)
}

fn reported_refusal_phase(error: &anyhow::Error, worker: &str) -> Option<&'static str> {
    if let Some(report) = error.downcast_ref::<ReportedRefusal>() {
        return (report.worker.as_str() == worker).then_some(report.phase);
    }
    // Transport shutdown can also add uncertainty *after* the typed
    // supervisor error has escaped the transfer pipeline.
    if let Some(disk) = error.downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>() {
        return (disk.worker_id == worker && !disk.started && disk.growth_bytes == 0)
            .then_some(ResourceRefusal::Disk.phase());
    }
    error
        .downcast_ref::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
        .filter(|cpu| cpu.worker_id == worker && !cpu.started)
        .map(|_| ResourceRefusal::Cpu.phase())
}

/// Identify the original attempt without turning a worker's report into
/// permission to retry. The wrapper can span several remote build IDs.
fn unconfirmed_attempt_hint(
    worker: &WorkerId,
    build_id: u64,
    wrapper_id: &str,
    error: Option<&anyhow::Error>,
) -> String {
    let report = error
        .and_then(|error| reported_refusal_phase(error, worker.as_str()))
        .map_or_else(String::new, |phase| format!("Worker reported {phase}. "));
    format!("{report}Inspect build {build_id} with `rch jobs show {wrapper_id}`")
}

fn release_unconfirmed_error(
    worker_id: &WorkerId,
    build_id: u64,
    wrapper_id: &str,
    error: Option<&anyhow::Error>,
) -> anyhow::Error {
    let hint = unconfirmed_attempt_hint(worker_id, build_id, wrapper_id, error);
    anyhow::anyhow!(
        "daemon release for build {build_id} on {worker_id} was not acknowledged"
    )
    .context(crate::transfer::RemoteExecutionUnconfirmed)
    .context(format!("Ownership on {worker_id} remains uncertain and the command must not be replayed. {hint}"))
}

fn is_remote_execution_unconfirmed(error: &anyhow::Error) -> bool {
    // Anyhow downcasting also finds a typed context, preserving the original
    // ownership/transport error beneath the no-replay classification.
    error
        .downcast_ref::<crate::transfer::RemoteExecutionUnconfirmed>()
        .is_some()
}

/// Exact worker completion is durable, but post-execution source verification
/// failed. Delivery and source retirement still belong to the original owner.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct SourceReceiptFailure {
    exit_code: i32,
    message: String,
}

impl SourceReceiptFailure {
    fn after_completion(error: anyhow::Error, exit_code: i32) -> anyhow::Error {
        let mut message = format!(
            "remote command exited {exit_code}. Source-content verification failed. No source-content receipt was issued."
        );
        if let Some(changes) =
            error.downcast_ref::<crate::transfer::source_content_barrier::SourceContentDeltas>()
        {
            message.push_str(&format!(
                " Put test output under $CARGO_TARGET_DIR outside the source tree. {changes}"
            ));
        }
        error.context(Self { exit_code, message })
    }

    fn confirmed(error: &anyhow::Error) -> Option<&Self> {
        if is_remote_execution_unconfirmed(error) {
            return None;
        }
        error.downcast_ref()
    }

    fn envelope<'a>(
        &'a self,
        command: &'a str,
        worker_id: &'a str,
        measurements: ExecMeasurements,
        admission: Option<ExecAdmissionReference>,
    ) -> ExecResultEnvelope<'a> {
        ExecResultEnvelope {
            api_version: "1.0",
            command,
            outcome: "source_receipt_error",
            location: "remote",
            fallback_reason: Some(&self.message),
            worker_id: Some(worker_id),
            remote_exit_code: Some(self.exit_code),
            measurements,
            result_dirs: None,
            error_code: Some("RCH_SOURCE_CONTENT_RECEIPT_REJECTED"),
            admission,
            refusal: None,
        }
    }
}

fn requires_recovery_before_release(error: &anyhow::Error) -> bool {
    is_remote_execution_unconfirmed(error)
        || error.is::<SourceReceiptFailure>()
        || error.is::<transfer_orchestration::recovery::LocalRetirementPending>()
}

fn is_remote_process_observation_failure(error: &anyhow::Error) -> bool {
    // A verified setup refusal proves this workload never started, but still
    // demonstrates that the worker cannot safely admit another workload.
    // Health eligibility must not change its independent release/replay proof.
    is_remote_execution_unconfirmed(error)
        || error.is::<crate::transfer::RemoteProcessSetupUnavailable>()
}

fn remote_failure_exit_code(error: &anyhow::Error) -> i32 {
    if is_remote_execution_unconfirmed(error) {
        return EXIT_BUILD_ERROR;
    }
    if let Some(failure) = error.downcast_ref::<SourceReceiptFailure>() {
        return if failure.exit_code == 0 {
            EXIT_BUILD_ERROR
        } else {
            failure.exit_code
        };
    }
    if let Some(cancelled) = error.downcast_ref::<crate::transfer::RemoteBuildCancelled>() {
        return cancelled.exit_code;
    }
    if error.is::<crate::transfer::RemoteBuildCpuBudgetExceeded>() {
        return EXIT_RESOURCE_REFUSED;
    }
    error
        .downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
        .map_or(EXIT_BUILD_ERROR, |failure| {
            failure.exit_code.unwrap_or(if failure.started {
                137
            } else {
                EXIT_RESOURCE_REFUSED
            })
        })
}

/// Only an exact prelaunch refusal, followed by acknowledged ownership release,
/// may spend one cold retry. A started or uncertain execution is never replayed.
fn cold_disk_retry_gib(
    error: &anyhow::Error,
    worker: &rch_common::SelectedWorker,
    release_acknowledged: bool,
    already_retried: bool,
) -> Option<u32> {
    if !release_acknowledged || already_retried || requires_recovery_before_release(error) {
        return None;
    }
    let budget = worker.disk_budget?;
    let policy = budget.warm_policy?;
    let failure = error.downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>()?;
    if !policy.valid_for_budget(budget.max_growth_bytes)
        || failure.reason != "cold_required"
        || failure.started
        || failure.growth_bytes != 0
        || failure.worker_id != worker.id.as_str()
        || failure.max_growth_bytes != budget.max_growth_bytes
        || failure.required_growth_bytes != Some(policy.cold_growth_bytes)
    {
        return None;
    }
    u32::try_from(
        policy
            .cold_growth_bytes
            .div_ceil(rch_common::BuildDiskBudget::GIB),
    )
    .ok()
}

/// Ask for the full budget where the sources already are, without waiting:
/// the warm offer chose that worker for its small budget, so it may have no
/// room. Then queue for any worker the caller allows.
async fn readmit_with_full_disk_budget<'a>(
    same_worker: &'a [WorkerId],
    allowed_workers: &'a [WorkerId],
    wait_for_worker: bool,
    ask: impl AsyncFn(&[WorkerId], bool) -> anyhow::Result<Option<SelectionResponse>>,
    report: impl Fn(&str),
) -> anyhow::Result<Option<(SelectionResponse, &'a [WorkerId])>> {
    for (workers, wait) in [(same_worker, false), (allowed_workers, wait_for_worker)] {
        let Some(response) = ask(workers, wait).await? else {
            continue;
        };
        if response.worker.is_some() || selection_cancelled_before_start(&response) {
            return Ok(Some((response, workers)));
        }
        // The caller retains the original worker refusal. Also explain why
        // the request for a larger disk reservation could not wait.
        if wait
            && let Some(reason) =
                selection_blockers(&response, BlockerContext::for_refusal(!workers.is_empty()))
        {
            report(&reason);
        }
        // The restart was already waited for, and it refuses every worker.
        if is_restart_barrier_refusal(&response) {
            break;
        }
    }
    Ok(None)
}

fn source_topology_preflight_failure<'a>(
    error: &'a anyhow::Error,
    worker_id: &WorkerId,
) -> Option<&'a transfer_orchestration::SourceTopologyIncompatible> {
    if requires_recovery_before_release(error) || !error.is::<SourceNamespacePreflightFailure>() {
        return None;
    }
    error
        .downcast_ref::<transfer_orchestration::SourceTopologyIncompatible>()
        .filter(|failure| &failure.worker_id == worker_id)
}

/// What a completed remote run uploaded and downloaded, for its release
/// (bd-50j5k). A failed run returns no counts, so its release reports none.
fn remote_release_transfer(
    result: &anyhow::Result<remote_result::RemoteExecutionResult>,
) -> Option<rch_common::ReleaseTransferCounts> {
    result.as_ref().ok().map(|result| result.transfer)
}

/// Join upload diagnostics to the typed pipeline result, never to an exit
/// number. Even a confirmed refusal here grants no permission to replay.
fn upload_outcome(
    result: &anyhow::Result<remote_result::RemoteExecutionResult>,
    refusal: Option<ResourceRefusal>,
) -> &'static str {
    match (result, refusal) {
        (Ok(run), _) if run.source_sync.is_some() => "sync_only",
        (Ok(run), _) if run.collection_failure.is_some() => "collection_error",
        (Ok(_), _) => "completed",
        (Err(_), Some(ResourceRefusal::Cpu)) => "cpu_admission_refused",
        (Err(error), Some(ResourceRefusal::Disk)) => {
            match error.downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>() {
                Some(disk) if disk.is_prelaunch_admission_refusal() => "disk_admission_refused",
                Some(disk) if disk.reason == "cold_required" => "cold_required",
                _ => "other_disk_refusal",
            }
        }
        (Err(_), None) => "unknown",
    }
}

/// Keep failure evidence tied to the selected worker and the transfer's
/// direction. An unresolved source/execution owner still takes precedence:
/// its reservation cannot be completed merely because disk exhaustion was
/// observed while preparing it.
fn remote_release_faults<'a>(
    result: &'a anyhow::Result<remote_result::RemoteExecutionResult>,
    worker_id: &WorkerId,
) -> daemon_ipc::ReleaseFaults<'a> {
    match result {
        Ok(result) => daemon_ipc::ReleaseFaults {
            prelaunch_refused: false,
            worker_fault: remote_failure_is_worker_fault(
                &result.stderr,
                result.payload_exit_code(),
            ),
            worker_disk_full: remote_failure_is_disk_full(
                &result.stderr,
                result.payload_exit_code(),
            ),
            worker_disk_roots: &result.disk_roots,
            live_checkout_refused: false,
            source_busy: false,
            source_topology_mismatch: None,
            disk_peak_output_bytes: result.disk_peak_output_bytes,
            disk_peak_growth_bytes: None,
            disk_raised_growth_bytes: result.disk_raised_growth_bytes,
            disk_growth_stopped: false,
            disk_observation: result.disk_observation,
            largest_process_bytes: result.largest_process_bytes,
            build_memory_bytes: result.build_memory_bytes,
        },
        Err(error) if !requires_recovery_before_release(error) => {
            let live_checkout_refused = crate::transfer::sync_refused_by_live_checkout(error);
            let source_busy = crate::transfer::source_authority_busy(error);
            if let Some(failure) = source_topology_preflight_failure(error, worker_id) {
                return daemon_ipc::ReleaseFaults {
                    worker_fault: true,
                    source_topology_mismatch: Some(failure.mismatch()),
                    ..Default::default()
                };
            }
            if let Some(failure) = error
                .downcast_ref::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
                .filter(|failure| failure.worker_id == worker_id.as_str())
            {
                return daemon_ipc::ReleaseFaults {
                    // Another dispatcher's live reservation is normal load,
                    // not a broken worker or evidence of disk pressure.
                    worker_fault: failure.reason != "capacity_busy",
                    prelaunch_refused: ResourceRefusal::observed(error, worker_id).is_some(),
                    ..Default::default()
                };
            }
            if let Some(failure) = error
                .downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
                .filter(|failure| failure.worker_id == worker_id.as_str())
            {
                return daemon_ipc::ReleaseFaults {
                    worker_fault: failure.reason != "cold_required",
                    prelaunch_refused: ResourceRefusal::observed(error, worker_id).is_some(),
                    worker_disk_full: failure.reason == "free_floor",
                    worker_disk_roots: &failure.roots,
                    // A refusal before launch only inspected retained output;
                    // it did not measure this command's allocation demand.
                    disk_peak_output_bytes: failure.peak_output_bytes.filter(|_| failure.started),
                    disk_peak_growth_bytes: failure
                        .peak_output_bytes
                        .filter(|_| failure.started)
                        .map(|_| failure.growth_bytes),
                    disk_growth_stopped: failure.reason == "growth",
                    ..Default::default()
                };
            }
            match crate::transfer::find_remote_upload_disk_full(error)
                .filter(|fault| fault.worker_id == worker_id.as_str())
            {
                Some(fault) => daemon_ipc::ReleaseFaults {
                    prelaunch_refused: false,
                    worker_fault: true,
                    worker_disk_full: true,
                    worker_disk_roots: &fault.roots,
                    live_checkout_refused,
                    source_busy,
                    source_topology_mismatch: None,
                    disk_peak_output_bytes: None,
                    disk_peak_growth_bytes: None,
                    disk_raised_growth_bytes: None,
                    disk_growth_stopped: false,
                    disk_observation: None,
                    largest_process_bytes: None,
                    build_memory_bytes: None,
                },
                None => daemon_ipc::ReleaseFaults {
                    live_checkout_refused,
                    source_busy,
                    ..Default::default()
                },
            }
        }
        Err(_) => daemon_ipc::ReleaseFaults::default(),
    }
}

fn is_ssh_command_timeout_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let message = cause.to_string();
        message.contains("SSH command timed out after")
            || message.contains("Command timed out after")
    })
}

fn remote_pipeline_failure_summary(worker_id: &WorkerId, error: &anyhow::Error) -> String {
    if let Some(pending) =
        error.downcast_ref::<transfer_orchestration::recovery::LocalRetirementPending>()
    {
        return format!("[RCH] remote {worker_id} completed; {pending}");
    }
    if let Some(pending) = error.downcast_ref::<SourceReleasePending>()
        && pending.worker == *worker_id
    {
        return format!(
            "[RCH] {pending}. Ownership retained for recovery. Do not rerun the command"
        );
    }
    if is_remote_execution_unconfirmed(error) {
        return format!(
            "[RCH] remote {} completion unconfirmed; ownership retained for recovery (no local fallback)",
            worker_id
        );
    }
    if error.is::<crate::transfer::RemoteBuildCancelled>() {
        return format!("[RCH] remote {worker_id} cancelled");
    }
    if let Some(failure) = error.downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>() {
        return format!(
            "[RCH] remote {worker_id} stopped [{}]: {failure}",
            ErrorCode::BuildDiskBudgetExceeded.code_string()
        );
    }
    if let Some(failure) = error.downcast_ref::<crate::transfer::RemoteBuildCpuBudgetExceeded>() {
        return format!("[RCH] remote {worker_id} did not start: {failure}");
    }
    format!(
        "[RCH] remote {} failed [{}] SSH command timed out (no local fallback)",
        worker_id,
        ErrorCode::SshTimeout.code_string()
    )
}

/// Issue #62: extract the typed SSH-timeout error when its post-timeout remote
/// process-group kill could NOT be verified. `None` for every other failure —
/// including timeouts whose cleanup was verified or had nothing to kill.
fn ssh_timeout_with_unverified_cleanup(
    error: &anyhow::Error,
) -> Option<&crate::transfer::SshCommandTimedOut> {
    ssh_command_timeout(error)
        .filter(|timeout| timeout.cleanup == crate::transfer::RemoteTimeoutCleanup::Unverified)
}

fn ssh_command_timeout(error: &anyhow::Error) -> Option<&crate::transfer::SshCommandTimedOut> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<crate::transfer::SshCommandTimedOut>())
}

/// Says which limit stopped a build and how to raise it (bd-6b9j5).
fn time_limit_advice(
    config: &rch_common::CompilationConfig,
    kind: Option<CompilationKind>,
) -> String {
    let (setting, secs) = config.time_limit_for_kind(kind);
    format!(
        "The limit for this command is {secs} s. If it needs longer, raise `{setting}` under \
         [compilation] in the project's .rch/config.toml, or set RCH_{} for one `rch exec`",
        setting.to_ascii_uppercase()
    )
}

/// The failure summary, plus the limit when the client stopped the build at it.
fn remote_failure_summary_with_limit(
    worker_id: &WorkerId,
    error: &anyhow::Error,
    config: &rch_common::CompilationConfig,
    kind: Option<CompilationKind>,
) -> String {
    let summary = remote_pipeline_failure_summary(worker_id, error);
    if error.is::<SourceReleasePending>() || ssh_command_timeout(error).is_none() {
        return summary;
    }
    format!("{summary}. {}", time_limit_advice(config, kind))
}

/// Issue #62: after an E104 SSH-timeout failure whose remote cleanup could not
/// be verified, quarantine the worker at the daemon using the legacy
/// `POST /workers/{id}/disable` orphan-recovery mechanism. The
/// orphaned remote cargo may still hold the project's Cargo build-directory
/// lock; without this flag the next job is immediately re-admitted onto the
/// held lock and blocks on `Blocking waiting for file lock on build directory`.
async fn quarantine_worker_on_unverified_timeout_cleanup(
    error: &anyhow::Error,
    socket_path: &str,
    worker_id: &WorkerId,
    reporter: &HookReporter,
) {
    let Some(timeout_err) = ssh_timeout_with_unverified_cleanup(error) else {
        return;
    };
    warn!(
        "E104 timeout on {} left an unverified remote process group ({}); quarantining worker",
        worker_id, timeout_err.detail
    );
    reporter.summary_critical(&format!(
        "[RCH] worker {} flagged for quarantine [{}]: E104 cleanup unverified ({}) — possible orphan holding the project's Cargo target lock",
        worker_id,
        ErrorCode::SshTimeout.code_string(),
        timeout_err.detail
    ));
    // With evidence, rchd re-runs this build's kill probe and clears the
    // quarantine once the group is verified dead (bd-g8m4g).
    let reason = rch_common::orphan_quarantine::quarantine_reason(timeout_err.evidence.as_ref());
    if let Err(error) = disable_worker_for_fault(socket_path, worker_id, &reason).await {
        warn!(
            "Failed to quarantine worker {} after unverified E104 cleanup: {}",
            worker_id, error
        );
    }
}

/// Input the fast path read before handing a request to the full path.
static PRE_READ_HOOK_INPUT: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Every agent Bash command runs `rch` as a PreToolUse hook, and almost all
/// of them are not compilations. Answer that pass-through before the CLI,
/// logging, the update check and the async runtime are built: they cost
/// ~2ms on a quiet Linux dispatcher and ~8ms of CPU on macOS (framework
/// loading), against a 1ms budget (bd-1nhd).
///
/// Returns true when the request is fully answered (allow: empty stdout,
/// exit 0), exactly as [`run_hook`] would answer it. Anything else,
/// including a compilation hidden behind shell structure (which reports a
/// summary), falls back to the full path with the input already read.
pub fn try_fast_passthrough() -> bool {
    use std::io::{IsTerminal, Read};
    // Only a bare `rch` fed by a pipe is a hook request; `COMPLETE` selects
    // shell-completion mode.
    if std::env::args_os().len() != 1
        || std::env::var_os("COMPLETE").is_some()
        || std::io::stdin().is_terminal()
    {
        return false;
    }
    install_hook_mode_panic_handler();
    let mut input = String::new();
    if std::io::stdin()
        .take(HOOK_INPUT_LIMIT + 1)
        .read_to_string(&mut input)
        .is_err()
    {
        // The full path also allows on an unreadable stdin.
        return true;
    }
    if input.len() as u64 > HOOK_INPUT_LIMIT || fast_passthrough_allows(input.trim()) {
        return true;
    }
    let _ = PRE_READ_HOOK_INPUT.set(input);
    false
}

/// Whether [`run_hook`] would answer this input with a plain allow and
/// no other effect. Unparseable input goes to the full path.
fn fast_passthrough_allows(input: &str) -> bool {
    rch_common::hook_decision::fast_passthrough_allows(input, load_config)
}

/// Run the hook, reading from stdin and writing to stdout.
///
/// **Fail-open contract**: this function MUST return `Ok(())` for every
/// non-fatal failure mode. The hook runs synchronously in the agent's
/// Bash invocation path; any error we propagate becomes a non-zero exit
/// from `rch`, which Claude Code interprets as "hook said deny". We
/// would rather silently allow the command than block on stdin EOF, a
/// flushing hiccup, or a serialization edge case.
///
/// The single legitimate Err return is one we cannot fix locally
/// (e.g., `init_logging` error before this is called). All I/O within
/// run_hook is degraded to a silent allow.
pub async fn run_hook() -> anyhow::Result<()> {
    let mut stdout = io::stdout();

    // Read input from stdin with a 10MB limit to prevent OOM.
    // A truncated/closed pipe is treated as "no input" (fail-open).
    // The fast path may already have consumed it.
    let mut input = PRE_READ_HOOK_INPUT.get().cloned().unwrap_or_default();
    if PRE_READ_HOOK_INPUT.get().is_none() {
        use tokio::io::{AsyncReadExt, stdin};
        if let Err(e) = stdin()
            .take(HOOK_INPUT_LIMIT + 1)
            .read_to_string(&mut input)
            .await
        {
            warn!(target: "rch::hook", error = %e, "stdin read failed; allowing command (fail-open)");
            return Ok(());
        }
    }

    if input.len() as u64 > HOOK_INPUT_LIMIT {
        return Ok(());
    }
    let input = input.trim();
    if input.is_empty() {
        // No input - just allow
        return Ok(());
    }

    let output = rch_common::hook_decision::process_hook_json_with_jobs_hint(
        input,
        crate::config::may_have_configured_job_rules,
        load_config,
    );
    match output.response_for_request(input) {
        Ok(Some(json)) => {
            if let Err(e) = writeln!(stdout, "{json}").and_then(|()| stdout.flush()) {
                warn!(target: "rch::hook", error = %e, "stdout write failed; falling open");
            }
        }
        Ok(None) => {}
        Err(e) => warn!(target: "rch::hook", error = %e, "JSON serialization failed; falling open"),
    }

    Ok(())
}

/// Install a panic hook that suppresses panic output and exits 0 when
/// the process is invoked as a Claude Code hook. Without this, any
/// panic in classify / serde / cache propagates as a non-zero exit,
/// which Claude Code interprets as "deny" and BLOCKS the agent's Bash.
///
/// The trade-off: a real bug in the hook becomes silent. That's the
/// correct call here — a hook that crashes silently and lets the
/// command run is strictly better for the agent than a hook that
/// blocks every Bash command on a regression. Real-world bug reports
/// surface via the daemon-side error logs, not the hook stderr.
///
/// Call this BEFORE any code that could panic.
pub fn install_hook_mode_panic_handler() {
    enable_hook_mode_panic_fail_open();

    // Idempotent guard: only install once.
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Capture the original hook so non-hook-mode invocations
        // (e.g. `rch exec`) keep their normal panic output.
        let original = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if hook_mode_panic_fail_open_enabled() {
                // Hook mode: log to stderr quietly, then exit 0 so the
                // agent's Bash command runs locally. Don't print the
                // backtrace to stderr (Claude Code may surface it).
                HookReporter::stream_stderr(
                    "[rch] hook panicked; falling open. (set RUST_BACKTRACE=1 to see)\n",
                );
                if std::env::var("RUST_BACKTRACE")
                    .ok()
                    .as_deref()
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("full"))
                {
                    original(info);
                }
                std::process::exit(0);
            } else {
                // Non-hook invocation: original panic behavior.
                original(info);
            }
        }));
    });
}

fn enable_hook_mode_panic_fail_open() {
    HOOK_MODE_PANIC_FAIL_OPEN.store(true, Ordering::Release);
}

fn hook_mode_panic_fail_open_enabled() -> bool {
    HOOK_MODE_PANIC_FAIL_OPEN.load(Ordering::Acquire)
        || std::env::var("RCH_HOOK_MODE")
            .ok()
            .as_deref()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// `rch exec` guarantees artifact synchronization only for a direct Cargo
/// invocation. A shell wrapper hides the artifact destination: running `sh -c
/// 'cargo build'` remotely may succeed while leaving the caller's local binary
/// stale.
///
/// Reject that specific shape rather than falling back to the local shell. The
/// caller must invoke cargo directly, where the target-dir and artifact-sync
/// pipeline can prove which bytes came home.
fn shell_wrapped_cargo_command(command_parts: &[String]) -> bool {
    let parts = normalize_exec_command_parts(command_parts);
    let Some(shell) = parts.first() else {
        return false;
    };
    let shell_name = Path::new(shell).file_name().and_then(|name| name.to_str());
    if !matches!(shell_name, Some("sh" | "bash" | "dash" | "zsh")) {
        return false;
    }

    let script = parts.iter().skip(1).enumerate().find_map(|(index, arg)| {
        let short_option_with_command = arg.strip_prefix('-').is_some_and(|options| {
            !options.starts_with('-')
                && options.chars().all(char::is_alphabetic)
                && options.contains('c')
        });
        if arg == "-c" || short_option_with_command {
            parts.get(index + 2).map(String::as_str)
        } else {
            None
        }
    });

    script.is_some_and(|script| classify_command(script).is_compilation)
}

/// The rustup toolchain explicitly requested inside a delegated command: an
/// env-style `RUSTUP_TOOLCHAIN=<name>` assignment token (bare or behind
/// `env`) or a higher-priority `cargo +<name>` selector (issues #63, #133).
#[cfg(test)]
fn rustup_toolchain_from_command_tokens(
    tokens: &[String],
) -> Result<Option<String>, rch_common::UnresolvedCommandToolchain> {
    rch_common::rustup_toolchain_from_command(&join_exec_command(tokens))
}

/// Keep execution and admission previews on the same Rustup identity. An
/// explicit command pin outranks the selected source tree, which in turn
/// outranks the ambient worktree. If the selected tree has no toolchain file,
/// the caller's Rustup decides as for a clean checkout: worker defaults differ,
/// so they never stand in for the caller's (bd-bc6l0). An opaque command is
/// not evidence that the ambient toolchain will run, and non-Rust jobs need no
/// Rust preflight. A floating channel also carries the release installed here (bd-g4ho1).
pub(crate) async fn resolve_command_toolchain(
    command: &str,
    required_runtime: RequiredRuntime,
    project_root: Option<&Path>,
    clean_overlay: Option<&CleanOverlaySpec>,
) -> anyhow::Result<Option<ToolchainInfo>> {
    if !required_runtime.needs_rust_toolchain() {
        return Ok(None);
    }
    let toolchain = match rch_common::rustup_toolchain_from_command(command) {
        Ok(Some(name)) => parse_channel_string(&name).ok(),
        Ok(None) => match clean_overlay {
            Some(spec) => {
                let selected = detect_clean_overlay_toolchain(&spec.repository_root, spec).await?;
                selected.or_else(|| {
                    detect_clean_checkout_toolchain(&spec.invocation_root(), &spec.repository_root)
                        .ok()
                })
            }
            None => project_root.and_then(|root| detect_toolchain(root).ok()),
        },
        Err(_) => None,
    };
    Ok(toolchain.map(crate::toolchain::with_local_release))
}

/// rchd's select-worker refusal while a restart holds admission closed.
fn is_restart_barrier_refusal(response: &SelectionResponse) -> bool {
    response.worker.is_none()
        && matches!(
            &response.reason,
            SelectionReason::SelectionError(reason) if reason == "restart_admission_barrier_active"
        )
}

const RESTART_WAIT_NOTICE: &str = "[RCH] waiting: daemon admission paused; inspect `rch daemon admission status --json` for the cause and recovery deadline";

/// Wait (bounded) while a daemon restart holds admission closed, keeping the
/// durable lease's heartbeat fresh and telling the caller once why it waits.
/// `refused`: the daemon has just refused this build because of the barrier.
async fn await_restart_admission(
    socket_path: &str,
    refused: bool,
    durable_lease: &DurableLeaseWriter,
    reporter: &HookReporter,
) -> anyhow::Result<RestartAdmissionWait> {
    // Publish before the first probe: a concurrent drain must be able to
    // distinguish this never-dispatched wrapper from work it needs to drain,
    // even when the wait bound is zero or this future is interrupted.
    durable_lease.begin_restart_admission_wait()?;
    let mut polls: u32 = 0;
    let outcome = wait_for_restart_admission(
        || restart_admission_is_closed(socket_path),
        refused,
        restart_admission_wait_bound(),
        std::time::Duration::from_secs(1),
        || {
            if polls == 0 {
                reporter.summary(RESTART_WAIT_NOTICE);
            }
            if polls.is_multiple_of(10) {
                durable_lease.heartbeat("restart_admission_wait")?;
            }
            polls = polls.saturating_add(1);
            Ok(())
        },
    )
    .await?;
    // Hand the lease back to admission. The selection query that follows can
    // sit in the daemon queue for a long time without heartbeating, and a
    // frozen "restart_admission_wait" would misdescribe a queued wrapper.
    if outcome == RestartAdmissionWait::Open {
        durable_lease.heartbeat("admission")?;
    }
    Ok(outcome)
}

fn requested_worker_outcome(
    requested: &WorkerId,
    response: &SelectionResponse,
) -> RequestedWorkerOutcome {
    let Some(diagnostics) = response.diagnostics.as_ref() else {
        return RequestedWorkerOutcome::requested();
    };
    let Some(worker) = diagnostics
        .workers
        .iter()
        .find(|worker| worker.worker_id == *requested)
    else {
        return evaluate_requested_worker(&RequestedWorkerFacts {
            requested: Some(requested.to_string()),
            exists: false,
            ..RequestedWorkerFacts::none()
        });
    };

    evaluate_requested_worker(&RequestedWorkerFacts {
        queue_wait_ended: diagnostics.full_queue_limit.is_some()
            || matches!(&response.reason,
                SelectionReason::SelectionError(tag) if tag == "queue_timeout"),
        ..RequestedWorkerFacts::from_diagnostic(requested.to_string(), worker)
    })
}

/// A structured requested-worker refusal: the human summary line plus the stable
/// incident reason code and retry class, so the stream summary (#31), durable
/// incident ledger (#35), and terminal exit draw from one selection decision.
struct RequestedWorkerRefusal {
    summary: String,
    reason_code: IncidentReasonCode,
    retryable: Option<bool>,
}

fn requested_worker_refusal(
    requested_workers: &[WorkerId],
    response: &SelectionResponse,
) -> Option<RequestedWorkerRefusal> {
    // A command without a known toolchain was refused before anybody asked these
    // workers. Without the request it would be refused in the same way.
    if requested_workers.is_empty()
        || response.worker.is_some()
        || matches!(&response.reason, SelectionReason::SelectionError(reason)
            if crate::toolchain::is_unresolved_toolchain_reason(reason))
    {
        return None;
    }

    let outcomes = requested_workers
        .iter()
        .map(|worker| requested_worker_outcome(worker, response))
        .collect::<Vec<_>>();
    let preferred_status = match response.reason {
        SelectionReason::AllWorkersBusy => Some(RequestedWorkerStatus::NoFreeSlots),
        SelectionReason::NoWorkersWithRuntime(_) => Some(RequestedWorkerStatus::MissingRuntime),
        SelectionReason::AllCircuitsOpen => Some(RequestedWorkerStatus::TemporarilyBypassed),
        _ => None,
    };
    let outcome = RequestedWorkerOutcome::for_requested_set(&outcomes, preferred_status);
    let requested = requested_workers
        .iter()
        .map(WorkerId::as_str)
        .collect::<Vec<_>>()
        .join(",");

    let fallback_action = format!(
        "run `rch diagnose -- <command>`, or {}",
        rch_common::placement::DROP_WORKER_REQUEST
    );
    let (code, summary) = if outcome.status.is_refusal() {
        let code = outcome.reason_code.as_deref().unwrap_or("RCH-I001");
        let next_action = outcome.next_action.as_deref().unwrap_or(&fallback_action);
        (
            code.to_string(),
            format!(
                "[{code}] requested worker set [{requested}] refused ({}); {next_action}",
                outcome.status.as_str()
            ),
        )
    } else {
        (
            "RCH-I001".to_string(),
            format!(
                "[RCH-I001] requested worker set [{requested}] refused ({}); {fallback_action}",
                response.reason
            ),
        )
    };
    let reason_code =
        IncidentReasonCode::from_code_str(&code).unwrap_or(IncidentReasonCode::NoAdmissibleWorkers);
    Some(RequestedWorkerRefusal {
        summary,
        reason_code,
        retryable: outcome.retryable,
    })
}

/// Test-only projection of [`requested_worker_refusal`] onto just its summary
/// line, keeping the stable-and-actionable summary contract under test while
/// production code consumes the full structured refusal (summary + reason code).
#[cfg(test)]
fn requested_worker_refusal_summary(
    requested_workers: &[WorkerId],
    response: &SelectionResponse,
) -> Option<String> {
    requested_worker_refusal(requested_workers, response).map(|refusal| refusal.summary)
}

/// Build a durable incident row for a requested-worker refusal (RCH-I0nn), so the
/// "your pin could not be honored" failure the allow-set fix exists for leaves a
/// postmortem trace even when the summary line is suppressed at stock visibility
/// (rch#35). Mirrors the shape of the socket-failure incidents already recorded.
fn build_requested_worker_refusal_incident(
    reason_code: IncidentReasonCode,
    requested_workers: &[WorkerId],
    project: &str,
    command_fingerprint: &str,
    strict_remote: bool,
    local_fallback_allowed: bool,
    now_ms: u64,
) -> IncidentEvent {
    let requested = requested_workers
        .iter()
        .map(WorkerId::as_str)
        .collect::<Vec<_>>()
        .join(",");
    IncidentEvent::new(
        IncidentEventType::Selection,
        reason_code,
        IncidentSource::Hook,
        project,
        command_fingerprint,
        SelectedMode::Local,
        local_fallback_allowed,
        now_ms,
    )
    .with_detail("requested_worker_set", requested)
    .with_detail("refusal", "requested_worker")
    .with_control(ControlState {
        strict_remote_policy: strict_remote,
        ..ControlState::default()
    })
}

/// Adds why a pin was refused: the selection reason and what blocked each
/// worker. Without it the ledger cannot tell a full queue from a disk, CPU or
/// toolchain refusal (bd-yyacx).
fn with_refusal_cause(event: IncidentEvent, response: &SelectionResponse) -> IncidentEvent {
    let event = event.with_detail("reason", response.reason.to_string());
    match selection_blockers(response, BlockerContext::Requested) {
        Some(blockers) => event.with_detail("blockers", blockers),
        None => event,
    }
}

fn selected_worker_is_requested(worker: &WorkerId, requested_workers: &[WorkerId]) -> bool {
    requested_workers.is_empty() || requested_workers.contains(worker)
}

fn exec_worker_preferences(
    exact_worker: Option<WorkerId>,
    inherited_preferences: impl FnOnce() -> Vec<WorkerId>,
) -> Vec<WorkerId> {
    match exact_worker {
        Some(worker) => vec![worker],
        None => inherited_preferences(),
    }
}

fn local_fallback_command(command: &str) -> std::process::Command {
    let mut child = std::process::Command::new("sh");
    child
        .envs(rch_common::MANAGED_CARGO_ENV)
        .arg("-c")
        .arg(command);
    child
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalFallbackRefusal {
    RemoteRequired,
}

fn local_fallback_command_for_policy(
    command: &str,
    require_remote: bool,
) -> Result<std::process::Command, LocalFallbackRefusal> {
    if require_remote {
        Err(LocalFallbackRefusal::RemoteRequired)
    } else {
        Ok(local_fallback_command(command))
    }
}

/// Keep the message and exit class together: a typed admission refusal must
/// survive human-readable prefixes such as "job admission exhausted".
fn remote_required_refusal_exit(reason: &str, refusal: ExecRefusal<'_>) -> (String, i32) {
    // Unknown causes retain the legacy 103. The status alone cannot tell
    // a caller whether the failed operation is safe to repeat.
    let retryable = refusal.disposition != RefusalDisposition::Permanent;
    let code = refusal.code_label();
    let summary = if retryable {
        // A transient cause alone grants no permission to submit new work.
        format!(
            "[RCH] remote required; refusing local fallback{code} ({reason}) — retryable \
             only if the owner confirms every attempt was released without starting, \
             policy allows it and retry budget remains"
        )
    } else {
        format!("[RCH] remote required; refusing local fallback{code} ({reason})")
    };
    let exit_code = if retryable {
        EXIT_REMOTE_REQUIRED_REFUSED
    } else {
        EXIT_BUILD_ERROR
    };
    (summary, exit_code)
}

/// A stored mapping refusal is permanent for this worker/topology pair. Keep
/// its diagnostics through requested-worker handling and never route it into
/// the generic local-fallback classifier, which describes transient capacity.
fn source_topology_selection_refusal(response: &SelectionResponse) -> Option<String> {
    if response.worker.is_some() || response.reason != SelectionReason::SourceTopologyIncompatible {
        return None;
    }
    let details = response
        .diagnostics
        .as_ref()
        .into_iter()
        .flat_map(|diagnostics| &diagnostics.workers)
        .filter(|worker| {
            worker
                .reason_codes
                .iter()
                .any(|reason| reason == "topology.source_incompatible")
        })
        .map(|worker| format!("{}: {}", worker.worker_id, worker.final_reason))
        .collect::<Vec<_>>()
        .join("; ");
    Some(format!(
        "[RCH] source topology incompatible; no command was executed. {} \
         Choose a compatible worker or correct the worker mapping without replacing existing \
         source roots, then run `rch workers capabilities --refresh` to revalidate.",
        if details.is_empty() {
            "Inspect `rch status --workers --json` for the rejected mappings."
        } else {
            &details
        },
    ))
}

/// A retry and an incident need the full set of causes even for a pin.
/// A caller that already has the requested-worker summary only needs the
/// extra detail when the queue was full or the wait expired.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockerContext {
    Automatic,
    Requested,
    RequestedWithSummary,
}

impl BlockerContext {
    fn for_refusal(pinned: bool) -> Self {
        if pinned {
            Self::RequestedWithSummary
        } else {
            Self::Automatic
        }
    }
}

/// What stopped each worker, grouped by reason code: in the last round before
/// the queue wait ran out (bd-ysq58), or when no worker was admissible at all
/// (bd-lxo65), or when all were busy and the request does not wait. Without it
/// the caller cannot tell a full fleet from one short of disk, memory or a
/// Rust target: "at capacity" also covers a worker with free slots whose disk
/// room is reserved (bd-eh0nw.11). Workers this request could never use are
/// left out. An older daemon sends no diagnostics with a timeout.
/// Workers did not stop a request that found the wait queue full (bd-spkom).
fn selection_blockers(response: &SelectionResponse, context: BlockerContext) -> Option<String> {
    let diagnostics = response.diagnostics.as_ref()?;
    if let Some(limit) = diagnostics.full_queue_limit {
        return Some(format!(
            "this build asked to wait, but the daemon's wait queue is full (`[queue] max_depth` is {limit})"
        ));
    }
    let lead = match &response.reason {
        SelectionReason::SelectionError(tag) if tag == "queue_timeout" => {
            "blocked when the queue wait ended"
        }
        SelectionReason::NoAdmissibleWorkers(_) | SelectionReason::AllWorkersBusy
            if context != BlockerContext::RequestedWithSummary =>
        {
            "blocked"
        }
        _ => return None,
    };
    let blockers = diagnostics.blockers(context != BlockerContext::Automatic);
    let advice = if blockers.iter().any(SelectionBlocker::is_missing_target) {
        "; to install the target, list it in rust-toolchain.toml and run `rch workers sync-toolchain --all`"
    } else {
        ""
    };
    SelectionBlocker::describe(&blockers).map(|causes| format!("{lead}: {causes}{advice}"))
}

/// Why a build got no worker: `reason`, then what stopped each worker, then how
/// to wait longer if the queue wait ran out.
fn no_worker_reason(
    reason: String,
    response: &SelectionResponse,
    context: BlockerContext,
    job_mode: bool,
) -> String {
    let advice = daemon_ipc::longer_wait_advice(&response.reason, job_mode).map(str::to_owned);
    [selection_blockers(response, context), advice]
        .into_iter()
        .flatten()
        .fold(reason, |reason, more| format!("{reason}; {more}"))
}

fn exit_with_local_fallback(
    command: &str,
    reporter: &HookReporter,
    reason: &str,
    require_remote: bool,
    source: RefusalSource,
) -> ! {
    exit_with_local_fallback_recording(
        command,
        reporter,
        reason,
        require_remote,
        None,
        ExecRefusal::new(source),
    )
}

/// [`exit_with_local_fallback`] that also records the underlying error chain
/// in the incident, so a refusal on a dispatcher says WHY remote execution
/// failed instead of only "remote execution failed".
fn exit_with_local_fallback_recording(
    command: &str,
    reporter: &HookReporter,
    reason: &str,
    require_remote: bool,
    error: Option<&str>,
    refusal: ExecRefusal<'_>,
) -> ! {
    exit_with_local_run(
        command,
        reporter,
        reason,
        require_remote,
        error,
        None,
        refusal,
    )
}

/// The Layer 0 pack's env pairs for one remote run (bd-bqu38). A verification
/// lane (`--clean-overlay`, `--source-content-receipt`) builds exactly what the
/// project declares, so it never receives the pack (bd-hoxgn).
///
/// A pack value never overrides a profile setting the project declares itself:
/// Cargo env beats the manifest, so `debug_line_tables_only` would otherwise
/// raise a deliberate `debug = 0` and erase a deliberate full `debug`.
fn layer0_env_for_lane(
    layer0: &rch_common::types::Layer0Config,
    verification_lane: bool,
    invocation_dir: Option<&Path>,
) -> Vec<(String, String)> {
    if verification_lane {
        return Vec::new();
    }
    let pairs = layer0.active_env();
    if pairs.is_empty() {
        return Vec::new();
    }
    let declared = invocation_dir
        .map(declared_cargo_profile_settings)
        .unwrap_or_default();
    pairs
        .into_iter()
        .filter(|(key, _)| {
            let Some((profile, setting)) = cargo_profile_env_setting(key) else {
                return true;
            };
            // `test` inherits `dev`, so a declared dev value also covers test.
            !(declared.contains(&(profile.clone(), setting.clone()))
                || (profile == "test" && declared.contains(&("dev".to_owned(), setting))))
        })
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

/// Snapshot the effective artifact settings into the command sent to admission
/// and execution. A small debug-free build must not fund a larger debug build.
/// Command-local assignments and `env -u`/`env -i` retain shell precedence.
fn bind_cargo_profile_command(
    command: &str,
    environment: &rch_common::types::EnvironmentConfig,
    layer0_env: &[(String, String)],
    inherited: impl IntoIterator<Item = (String, String)>,
) -> String {
    use rch_common::config::env::cargo_profile_env_is_safe;

    // Job/Make/Ninja wrappers can run Cargo too: match the forwarding policy
    // for every command, rather than only directly classified Cargo commands.
    let mut settings = std::collections::BTreeMap::new();
    for (key, value) in layer0_env {
        if cargo_profile_env_is_safe(key, value) {
            settings.insert(key.clone(), value.clone());
        }
    }
    for (key, value) in inherited {
        if (environment.forward_cargo_profile_settings
            || environment
                .allowlist
                .iter()
                .any(|allowed| allowed.trim() == key))
            && cargo_profile_env_is_safe(&key, &value)
        {
            settings.insert(key, value);
        }
    }
    if settings.is_empty() {
        return command.to_owned();
    }
    let prefix = settings
        .into_iter()
        .map(|(key, value)| format!("{key}={}", shell_escape::escape(value.into())))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{prefix} {command}")
}

/// Settings that change what a build produces or whether it passes, are set in
/// this environment, and stay here (bd-vtwdr). The worker sees only what the
/// command line sets, the Cargo profile settings and `[environment] allowlist`.
/// `RUSTFLAGS=-Dwarnings cargo clippy` in a script reaches the cargo shim with
/// the variable in its environment, so the lint used to pass without a word.
///
/// They are named, not sent: a value can name a path or a CPU of this host.
fn unsent_build_settings(
    command: &str,
    kind: Option<CompilationKind>,
    allowlist: &[String],
    is_set: impl Fn(&str) -> bool,
) -> Vec<&'static str> {
    const RUST: [&str; 7] = [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTDOCFLAGS",
        "RUSTC_BOOTSTRAP",
    ];
    const NATIVE: [&str; 6] = ["CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS"];

    // Build scripts compile C, and a Makefile or a job can run Cargo, so these
    // read both sets. The other tools read neither, or check them on their own.
    let reads_them = matches!(
        required_runtime_for_kind(kind),
        RequiredRuntime::Rust | RequiredRuntime::Zig
    ) || matches!(
        kind,
        Some(
            CompilationKind::Job
                | CompilationKind::Make
                | CompilationKind::CmakeBuild
                | CompilationKind::Ninja
                | CompilationKind::Meson
        )
    );
    if !reads_them {
        return Vec::new();
    }
    // A command that sets or clears the variable itself needs no hint.
    let named_in_command = |name: &str| {
        command
            .split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '&' | '('))
            .filter_map(|word| word.strip_prefix(name))
            .any(|rest| rest.is_empty() || rest.starts_with('='))
    };
    RUST.iter()
        .chain(&NATIVE)
        .copied()
        .filter(|name| {
            is_set(name)
                && !allowlist.iter().any(|allowed| allowed.trim() == *name)
                && !named_in_command(name)
        })
        .collect()
}

/// `CARGO_PROFILE_RELEASE_CODEGEN_UNITS` -> ("release", "codegen-units").
fn cargo_profile_env_setting(key: &str) -> Option<(String, String)> {
    let rest = key.strip_prefix("CARGO_PROFILE_")?;
    let (profile, setting) = rest.split_once('_')?;
    Some((
        profile.to_ascii_lowercase(),
        setting.to_ascii_lowercase().replace('_', "-"),
    ))
}

/// The `(profile, setting)` pairs the project sets for itself: `[profile.*]`
/// in the workspace root manifest (Cargo ignores profiles elsewhere) and in
/// any `.cargo/config.toml` (or legacy `.cargo/config`) from the invocation
/// directory up to that root. That is the part of the tree the worker gets.
fn declared_cargo_profile_settings(
    invocation_dir: &Path,
) -> std::collections::HashSet<(String, String)> {
    fn collect(
        table: Option<&toml::Value>,
        into: &mut std::collections::HashSet<(String, String)>,
    ) {
        let Some(profiles) = table
            .and_then(|t| t.get("profile"))
            .and_then(|p| p.as_table())
        else {
            return;
        };
        for (profile, settings) in profiles {
            if let Some(settings) = settings.as_table() {
                for setting in settings.keys() {
                    into.insert((profile.clone(), setting.clone()));
                }
            }
        }
    }
    let read = |path: &Path| -> Option<toml::Value> {
        toml::from_str(&std::fs::read_to_string(path).ok()?).ok()
    };
    let mut declared = std::collections::HashSet::new();
    let mut nearest_manifest = None;
    for dir in invocation_dir.ancestors().take(16) {
        for name in ["config.toml", "config"] {
            collect(read(&dir.join(".cargo").join(name)).as_ref(), &mut declared);
        }
        let manifest = dir.join("Cargo.toml");
        let Some(parsed) = read(&manifest) else {
            continue;
        };
        if parsed.get("workspace").is_some() {
            collect(Some(&parsed), &mut declared);
            return declared;
        }
        nearest_manifest.get_or_insert(parsed);
    }
    // No workspace above: the nearest package manifest is the root.
    collect(nearest_manifest.as_ref(), &mut declared);
    declared
}

/// Where a local run's duration is recorded (bd-2spi4 speed gate).
struct LocalRunTiming<'a> {
    project: &'a str,
    kind: Option<CompilationKind>,
}

/// Run `command` locally and exit with its status. With `timing`, a successful
/// run's duration is recorded as a local sample and reported in the envelope.
fn exit_with_local_run(
    command: &str,
    reporter: &HookReporter,
    reason: &str,
    require_remote: bool,
    error: Option<&str>,
    timing: Option<LocalRunTiming<'_>>,
    refusal: ExecRefusal<'_>,
) -> ! {
    // bd-uoh4x: exactly ONE envelope per invocation, emitted at the
    // TERMINAL path only. A pre-run emit here would double-emit on the
    // completed path (once before the child runs, again below with the
    // real exit code) and lie on the refusal path (a `completed`
    // envelope immediately followed by `refused`). Observed live via
    // job-mode local fallback during bd-uoh4x verification.
    //
    // bd-qawj7: every terminal local run or refusal leaves a durable record
    // of WHY. Before this only the daemon-unavailable lane was recorded, so a
    // dispatcher melting under local builds (trj, 2026-09-25) left nothing to
    // say whether rch chose local or an agent bypassed it.
    // A non-compilation command running locally is not a build falling back,
    // so it must not inflate `rch status`'s local-fallback-build count. Under
    // require-remote it is refused instead, and that refusal is recorded.
    if refusal.source != RefusalSource::Classification || require_remote {
        record_hook_incident(&build_local_fallback_incident(
            command,
            reason,
            require_remote,
            now_unix_ms(),
            error,
        ));
    }
    let mut child = match local_fallback_command_for_policy(command, require_remote) {
        Ok(child) => child,
        Err(LocalFallbackRefusal::RemoteRequired) => {
            // The one line explaining a non-zero exit MUST reach the agent even at
            // stock `output.visibility = "none"` — otherwise a fail-closed refusal
            // is an indistinguishable empty rc=1 (rch#31). Route it through the
            // always-on stderr channel, and give retryable refusals a distinct code.
            let (summary, exit_code) = remote_required_refusal_exit(reason, refusal);
            reporter.summary_critical(&summary);
            emit_exec_envelope(&ExecResultEnvelope {
                api_version: "1.0",
                command,
                outcome: "refused",
                location: "local",
                fallback_reason: Some(reason),
                worker_id: None,
                remote_exit_code: None,
                measurements: ExecMeasurements::default(),
                result_dirs: None,
                error_code: refusal.error_code().as_deref(),
                admission: None,
                refusal: Some(refusal),
            });
            exit_process(exit_code);
        }
    };

    if remote_result::machine_output() {
        // Keep stdout exclusive to the receipt, as for a remote payload.
        child.stdout(std::io::stderr());
    }
    // Before it runs: whoever stops it now stops a local run, not a lost job.
    crate::command_ledger::end(CommandResult::RanHere, None);
    let started = std::time::Instant::now();
    let status = child.status();
    let duration_ms = timing
        .as_ref()
        .map(|_| u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    match status {
        Ok(status) => {
            if let (Some(timing), Some(duration_ms)) = (&timing, duration_ms)
                && status.success()
            {
                record_build_timing(timing.project, timing.kind, duration_ms, false);
            }
            // A signal death reports 128+N like a shell, not a generic 1 that
            // would hide an OOM kill or interrupt from the caller.
            let code = {
                use std::os::unix::process::ExitStatusExt as _;
                status
                    .code()
                    .or_else(|| status.signal().map(|signal| 128 + signal))
                    .unwrap_or(1)
            };
            emit_exec_envelope(&ExecResultEnvelope {
                api_version: "1.0",
                command,
                outcome: "completed",
                location: "local",
                fallback_reason: Some(reason),
                worker_id: None,
                remote_exit_code: Some(code),
                measurements: ExecMeasurements::duration_only(duration_ms),
                result_dirs: None,
                error_code: None,
                admission: None,
                refusal: None,
            });
            exit_process(code)
        }
        Err(error) => {
            reporter.summary(&format!("[RCH] local fallback failed: {error}"));
            emit_exec_envelope(&ExecResultEnvelope {
                api_version: "1.0",
                command,
                outcome: "transport_error",
                location: "local",
                fallback_reason: Some(reason),
                worker_id: None,
                remote_exit_code: None,
                measurements: ExecMeasurements::default(),
                result_dirs: None,
                error_code: None,
                admission: None,
                refusal: None,
            });
            exit_process(EXIT_BUILD_ERROR);
        }
    }
}

// ---------------------------------------------------------------------------
// FIX 1: remote-failure fallback must prefer a bigger worker, not the local
// orchestrator. On a worker-fault build failure `run_exec` retries on a
// higher-capacity worker (ranked from daemon telemetry) before ever touching
// local execution, and any terminal local fallback is gated by
// `compilation.allow_local_fallback` so the orchestrator is not flooded.
// ---------------------------------------------------------------------------

/// Env override for the maximum number of remote build attempts
/// (the first attempt plus capacity-ranked retries). Confirmed topology-only
/// refusals do not consume an attempt. Clamped to at least 1.
const RCH_MAX_REMOTE_ATTEMPTS_ENV: &str = "RCH_MAX_REMOTE_ATTEMPTS";
/// Default cap on remote attempts per build (first worker + up to two retries).
const DEFAULT_MAX_REMOTE_ATTEMPTS: u32 = 3;

/// Workers that may still be asked once the attempts are used up, as long as
/// each one refuses the build before it starts. Three full or slow workers in a
/// row are no reason to give up a build that nobody has run (bd-xpan4.8). Each
/// can cost a source upload, hence the limit.
const DEFAULT_SPARE_PLACEMENTS: u32 = 5;

/// The remote attempts of one build, and its spare placements. A caller that
/// asks for fewer attempts than the default wants an early end and gets no
/// spare ones.
fn remote_attempt_limits(configured: Option<&str>) -> (u32, u32) {
    let attempts = configured
        .and_then(|raw| raw.trim().parse::<u32>().ok())
        .map_or(DEFAULT_MAX_REMOTE_ATTEMPTS, |attempts| attempts.max(1));
    let spare = if attempts < DEFAULT_MAX_REMOTE_ATTEMPTS {
        0
    } else {
        DEFAULT_SPARE_PLACEMENTS
    };
    (attempts, spare)
}

/// Issue #63(c): whether an exhausted remote admission must surface a typed
/// remote-required refusal instead of silently starting a local build.
///
/// An explicit `rch exec --job` invocation requested the remote job rail; a
/// silent local compile violates that boundary exactly like a strict-remote
/// violation (the same class the #61 fix closed), so job admission counts as
/// strict-remote once every remote option is exhausted. The refusal emits a
/// `refused` envelope and uses [`EXIT_REMOTE_REQUIRED_REFUSED`] for transient
/// admission failures, so wrappers can retry without mistaking a local build's
/// exit status for the remote result.
fn strict_remote_for_exhausted_admission(require_remote: bool, job_admission: bool) -> bool {
    require_remote || job_admission
}

/// Terminal local-fallback for a remote FAILURE, gated so a failed remote build
/// only runs on the local orchestrator when the operator permits it.
///
/// Fails closed when remote execution is required (`require_remote` / proof
/// mode / `RCH_REQUIRE_REMOTE`: the typed remote-required refusal, exit
/// [`EXIT_REMOTE_REQUIRED_REFUSED`] when retryable) OR when
/// `compilation.allow_local_fallback = false` (exit `EXIT_BUILD_ERROR`). Both
/// refusals record an RCH-I012 incident and emit a `refused` envelope.
/// Otherwise runs the command locally exactly like
/// [`exit_with_local_fallback`]. Emits the user-facing summary itself in every
/// branch. Never returns.
fn exit_with_gated_local_fallback(
    command: &str,
    reporter: &HookReporter,
    reason: &str,
    require_remote: bool,
    allow_local_fallback: bool,
    error: Option<&str>,
    refusal: ExecRefusal<'_>,
) -> ! {
    match remote_failure_local_policy(require_remote, allow_local_fallback) {
        // Canonical remote-required refusal (proof mode / RCH_REQUIRE_REMOTE).
        RemoteFailureLocalPolicy::RefuseRemoteRequired => {
            exit_with_local_fallback_recording(command, reporter, reason, true, error, refusal)
        }
        RemoteFailureLocalPolicy::RefuseFallbackDisabled => {
            exit_with_disabled_local_fallback_refusal(command, reporter, reason, error, refusal)
        }
        RemoteFailureLocalPolicy::RunLocal => {
            reporter.summary(&format!("[RCH] local ({reason})"));
            exit_with_local_fallback_recording(command, reporter, reason, false, error, refusal)
        }
    }
}

/// What a remote FAILURE may do on the local orchestrator (#114).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteFailureLocalPolicy {
    /// Remote execution is required (proof mode, `RCH_REQUIRE_REMOTE`, the
    /// dispatcher role, a strict lane): the remote-required refusal.
    RefuseRemoteRequired,
    /// `compilation.allow_local_fallback = false`: fail closed.
    RefuseFallbackDisabled,
    /// Fail-open default: run the command locally.
    RunLocal,
}

/// The single decision every remote-failure exit in `run_exec` goes through.
/// A required-remote refusal wins over the config gate so its stricter, typed
/// refusal (and retryable exit code) is what callers see.
fn remote_failure_local_policy(
    require_remote: bool,
    allow_local_fallback: bool,
) -> RemoteFailureLocalPolicy {
    if require_remote {
        RemoteFailureLocalPolicy::RefuseRemoteRequired
    } else if !allow_local_fallback {
        RemoteFailureLocalPolicy::RefuseFallbackDisabled
    } else {
        RemoteFailureLocalPolicy::RunLocal
    }
}

/// Refuse a remote-failure local exit because the operator set
/// `compilation.allow_local_fallback = false`. Like the remote-required
/// refusal, it records a durable RCH-I012 incident with
/// `local_fallback_allowed = false` and emits the `refused` envelope, so the
/// ledger shows the config gate held (#114). Exits `EXIT_BUILD_ERROR`.
fn exit_with_disabled_local_fallback_refusal(
    command: &str,
    reporter: &HookReporter,
    reason: &str,
    error: Option<&str>,
    refusal: ExecRefusal<'_>,
) -> ! {
    warn!(
        "Local fallback disabled (compilation.allow_local_fallback=false); refusing to run '{}' on the orchestrator after remote failure: {reason}",
        mask_sensitive_command(command)
    );
    record_hook_incident(&build_disabled_local_fallback_incident(
        command,
        reason,
        now_unix_ms(),
        error,
    ));
    // Fail-closed refusal: the line explaining the non-zero exit must reach the
    // agent even at stock visibility (rch#31).
    let code = refusal.code_label();
    reporter.summary_critical(&format!(
        "[RCH] refusing local fallback{code} (compilation.allow_local_fallback=false; {reason})"
    ));
    emit_exec_envelope(&ExecResultEnvelope {
        api_version: "1.0",
        command,
        outcome: "refused",
        location: "local",
        fallback_reason: Some(reason),
        worker_id: None,
        remote_exit_code: None,
        measurements: ExecMeasurements::default(),
        result_dirs: None,
        error_code: refusal.error_code().as_deref(),
        admission: None,
        refusal: Some(refusal),
    });
    exit_process(EXIT_BUILD_ERROR);
}

/// A remote build failed for a *worker-fault* reason (OOM/signal-kill, missing
/// Structured context for a confirmed prelaunch `RCH-E330` disk refusal
/// (`started == false && growth_bytes == 0`) that is eligible to relocate to
/// another healthy worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PrelaunchDiskRefusal {
    free_bytes: u64,
    max_growth_bytes: u64,
    min_free_bytes: u64,
    is_admission_contention: bool,
    /// The refusal only concerns this worker at this instant, and the caller
    /// lets the build wait for another one.
    allow_queue_on_busy: bool,
}

/// The worker refused this project's source before granting it, was too slow to
/// prepare for it, had its CPU slots taken by builds this daemon cannot see,
/// could not count them, or lost the source upload (bd-08me2) or the connection
/// before it (bd-bwf18), so nothing ran there. The placement was wrong, not the
/// build, and a fleet that is busy at that instant must not turn it into a lost
/// build (bd-1tash).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PlacementRefusal {
    /// A live checkout or an unfinished pair owner rules out this placement
    /// before the build. A full or slow worker, or a lost upload, still spends a
    /// retry attempt, and then one of the spare placements.
    preserve_attempt: bool,
    allow_queue_on_busy: bool,
    /// The worker measured that it had too few CPU slots free, or too little RAM
    /// beside its builds.
    cpu_busy: bool,
}

impl PlacementRefusal {
    fn from_error(error: &anyhow::Error, allow_queue_on_busy: bool) -> Option<Self> {
        if requires_recovery_before_release(error) {
            return None;
        }
        let live_checkout = crate::transfer::sync_refused_by_live_checkout(error);
        let cpu_refusal = error
            .downcast_ref::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
            .filter(|refusal| !refusal.started);
        let cpu_busy = cpu_refusal.is_some_and(|refusal| refusal.reason == "capacity_busy");
        (live_checkout
            || cpu_refusal.is_some()
            || crate::transfer::source_authority_busy(error)
            || error.is::<crate::transfer::SourceSetupTimedOut>()
            || error.is::<crate::transfer::ConnectionLostBeforeUpload>()
            // Not a stalled upload: after three of those in a row this machine
            // or its network is the likely cause, and each took minutes.
            || crate::transfer::find_remote_upload_disk_full(error).is_some()
            || crate::transfer::source_upload_lost_transport(error))
        .then_some(Self {
            preserve_attempt: live_checkout || error.is::<crate::transfer::SourcePairOccupied>(),
            // A worker that could not read its own load is faulty, and waiting
            // for others would hide that.
            allow_queue_on_busy: allow_queue_on_busy && (cpu_busy || cpu_refusal.is_none()),
            cpu_busy,
        })
    }
}

/// Worker-fault failure (OOM / signal kill, missing worker system dependency,
/// missing toolchain, prelaunch admission refusal, or a generic pipeline error):
/// retry it on a different eligible worker before the terminal action.
struct RetryableRemoteFault {
    /// Human-readable reason for logs (why this worker failed).
    log_reason: String,
    /// The worker that just failed (already released).
    failed_worker: WorkerId,
    /// What to do once every eligible worker is exhausted.
    on_exhaust: RemoteFaultExhaustAction,
    /// Present when relocating after a confirmed prelaunch `RCH-E330` disk
    /// refusal (`started == false && growth_bytes == 0`).
    disk_refusal: Option<PrelaunchDiskRefusal>,
    /// Present when the worker refused the source before any grant, was too slow
    /// to prepare for it, had no CPU slots left, or lost the source upload.
    placement_refusal: Option<PlacementRefusal>,
    /// The most memory that one process held in a build that was killed. It
    /// needs at least that much the next time.
    killed_with_memory: Option<u64>,
}

impl RetryableRemoteFault {
    fn new(
        log_reason: String,
        failed_worker: WorkerId,
        on_exhaust: RemoteFaultExhaustAction,
    ) -> Self {
        Self {
            log_reason,
            failed_worker,
            on_exhaust,
            disk_refusal: None,
            placement_refusal: None,
            killed_with_memory: None,
        }
    }

    /// The worker had no slots or RAM left before the build started.
    fn cpu_refusal(
        error: &anyhow::Error,
        reason: &str,
        failed_worker: WorkerId,
        exit_code: i32,
        allow_queue_on_busy: bool,
    ) -> Self {
        let summary = remote_pipeline_failure_summary(&failed_worker, error);
        Self {
            placement_refusal: PlacementRefusal::from_error(error, allow_queue_on_busy),
            ..Self::new(
                format!("worker admission refused: {reason}"),
                failed_worker,
                RemoteFaultExhaustAction::ExitWithCode {
                    code: exit_code,
                    summary,
                    error_code: None,
                },
            )
        }
    }

    /// The worker refused this build's disk budget before the build started.
    /// A worker without room, or too slow to check its disk, must not cost the
    /// build while the others are only busy (bd-croj8). Any other failed check
    /// is a fault, and waiting would only delay the report.
    fn disk_refusal(
        error: &anyhow::Error,
        failure: &crate::transfer::RemoteBuildDiskBudgetExceeded,
        failed_worker: WorkerId,
        exit_code: i32,
        allow_queue_on_busy: bool,
    ) -> Self {
        let summary = remote_pipeline_failure_summary(&failed_worker, error);
        let is_admission_contention = failure.is_prelaunch_admission_refusal();
        Self {
            disk_refusal: Some(PrelaunchDiskRefusal {
                free_bytes: failure.free_bytes,
                max_growth_bytes: failure.max_growth_bytes,
                min_free_bytes: failure.min_free_bytes,
                is_admission_contention,
                allow_queue_on_busy: allow_queue_on_busy
                    && (is_admission_contention || failure.is_prelaunch_probe_timeout()),
            }),
            ..Self::new(
                format!("disk admission refused: {}", failure.reason),
                failed_worker,
                RemoteFaultExhaustAction::ExitWithCode {
                    code: exit_code,
                    summary,
                    error_code: ResourceRefusal::Disk.error_code(),
                },
            )
        }
    }

    fn retry_strategy(&self) -> RetrySelectionStrategy {
        if self.disk_refusal.is_some() {
            RetrySelectionStrategy::DiskHeadroom
        } else {
            RetrySelectionStrategy::Capacity
        }
    }

    fn allows_queued_retry_on_busy(&self) -> bool {
        self.disk_refusal
            .is_some_and(|refusal| refusal.allow_queue_on_busy)
            || self
                .placement_refusal
                .is_some_and(|refusal| refusal.allow_queue_on_busy)
    }

    /// Nothing of the build ran on the worker, so it is still waiting for its
    /// turn.
    fn refused_before_start(&self) -> bool {
        self.disk_refusal.is_some()
            || self.placement_refusal.is_some()
            || matches!(
                self.on_exhaust,
                RemoteFaultExhaustAction::RefuseSourceTopology { .. }
            )
    }

    /// The worker measured that it had no room for the build. It is busy like
    /// any other full worker, so the build may queue for it again. A worker too
    /// slow to measure may be broken, and is left alone.
    fn full_worker(&self) -> Option<FullWorker> {
        let lacked_disk = self
            .disk_refusal
            .is_some_and(|refusal| refusal.is_admission_contention);
        let lacked_cpu = self
            .placement_refusal
            .is_some_and(|refusal| refusal.cpu_busy);
        (lacked_disk || lacked_cpu).then(|| FullWorker {
            id: self.failed_worker.clone(),
            lacked_cpu,
        })
    }
}

/// A worker that had no room for the build.
struct FullWorker {
    id: WorkerId,
    /// It had too few free CPU slots or too little RAM, and not too little disk.
    /// Its reports count both the way it refuses by.
    lacked_cpu: bool,
}

/// Topology preflight can reject a worker without granting source ownership or
/// starting the command. Keep that execution attempt available for another
/// worker; `tried_workers` still bounds relocation to distinct eligible workers.
struct RemoteRetryBudget {
    attempt: u32,
    max_attempts: u32,
    /// See [`DEFAULT_SPARE_PLACEMENTS`].
    spare_placements: u32,
    source_content_receipt: bool,
    /// Tried workers whose latest refusal was a lack of CPU slots or disk.
    full_workers: Vec<FullWorker>,
    /// Since when the build has been waiting for a worker that runs it.
    waiting_since: Instant,
    restart: RetryRestartWait,
}

/// Waiting for a daemon restart between the attempts of one build.
struct RetryRestartWait {
    /// The bound of each wait, and zero once a wait has used it up: a daemon
    /// that stayed closed for that long is not waited for again.
    bound: std::cell::Cell<Duration>,
    /// The caller lets a build queue while all workers are busy.
    queue_when_busy: bool,
    /// When admission last reopened for one of the retries.
    reopened: std::cell::Cell<Option<Instant>>,
}

impl RetryRestartWait {
    /// How long rchd withholds a worker that has not reported to it since the
    /// restart (`with_unmeasured_capacity_hold` in its `main.rs`).
    const FIRST_REPORTS: Duration = Duration::from_secs(120);

    fn new(bound: Duration, queue_when_busy: bool) -> Self {
        Self {
            bound: std::cell::Cell::new(bound),
            queue_when_busy,
            reopened: std::cell::Cell::new(None),
        }
    }

    /// A restarted daemon calls every worker busy that has not reported to it
    /// yet. Right after a restart that answer is no reason to give the build
    /// up, whatever ended its last attempt. Later the workers really are busy.
    fn may_queue(&self) -> bool {
        self.queue_when_busy
            && self
                .reopened
                .get()
                .is_some_and(|at| at.elapsed() < Self::FIRST_REPORTS)
    }
}

impl RemoteRetryBudget {
    /// A receipt command gets the same limits as any other build. What it may
    /// not repeat is decided for each fault in [`Self::next_attempt`].
    /// `configured` is the value of `RCH_MAX_REMOTE_ATTEMPTS`.
    fn new(
        configured: Option<&str>,
        source_content_receipt: bool,
        waiting_since: Instant,
        restart: RetryRestartWait,
    ) -> Self {
        let (max_attempts, spare_placements) = remote_attempt_limits(configured);
        Self {
            attempt: 1,
            max_attempts,
            spare_placements,
            source_content_receipt,
            full_workers: Vec::new(),
            waiting_since,
            restart,
        }
    }

    fn next_attempt(&mut self, fault: &RetryableRemoteFault) -> Option<u32> {
        // A receipt describes the only run of its command, so a command that may
        // have run is never repeated. A worker that refused it before the start
        // produced neither a run nor a receipt (bd-1qu8a).
        if self.source_content_receipt && !fault.refused_before_start() {
            return None;
        }
        if matches!(
            &fault.on_exhaust,
            RemoteFaultExhaustAction::RefuseSourceTopology { .. }
        ) || fault
            .placement_refusal
            .is_some_and(|refusal| refusal.preserve_attempt)
        {
            return Some(self.attempt);
        }
        let next = self
            .attempt
            .checked_add(1)
            .filter(|attempt| *attempt <= self.max_attempts);
        if next.is_some() || !fault.allows_queued_retry_on_busy() {
            return next;
        }
        // The worker refused the build before it started, and the caller lets
        // it wait for another one.
        self.spare_placements = self.spare_placements.checked_sub(1)?;
        Some(self.attempt)
    }
}

/// Terminal action taken once capacity-aware retries are exhausted.
enum RemoteFaultExhaustAction {
    /// No source or execution grant was issued, and this worker cannot satisfy
    /// the requested mapping. Another eligible worker may serve the request;
    /// repeating this topology on the same worker or running locally may not.
    RefuseSourceTopology { summary: String },
    /// Surface the remote failure by exiting with this code. Used for OOM /
    /// signal kills: a crate that OOMs every worker must NOT then be run on (and
    /// likely OOM) the orchestrator, so this never falls back to local.
    ExitWithCode {
        code: i32,
        summary: String,
        error_code: Option<&'static str>,
    },
    /// Exit with a code after emitting worker-system-dependency remediation.
    ExitWithEnvRemediation {
        code: i32,
        summary: String,
        remediation: String,
    },
    /// Fall back to local, gated by `allow_local_fallback` / `require_remote`.
    /// `reason` stays stable (it is grouped in `rch status`); `error` carries
    /// the underlying error chain into the incident ledger.
    GatedLocalFallback {
        reason: String,
        error: Option<String>,
    },
}

enum RetryWorkerSelection {
    Selected {
        response: Box<SelectionResponse>,
        worker_id: WorkerId,
    },
    TemporarilyUnavailable {
        worker_ids: Vec<WorkerId>,
    },
    Exhausted,
}

/// How often a retry asks the daemon for its workers. Each try waits up to 10 s.
const RETRY_STATUS_TRIES: u32 = 3;

/// Fetch daemon status, rank the remaining workers by capacity, and re-query the
/// daemon pinned to each untried worker, biggest first, until one is admitted.
/// Keep a confirmed capacity refusal separate from incompatible layouts so a
/// permanent refusal on one worker cannot hide a recoverable alternative.
#[allow(clippy::too_many_arguments)]
async fn try_retry_on_bigger_worker(
    budget: &mut RemoteRetryBudget,
    fault: &RetryableRemoteFault,
    socket_path: &str,
    project: &str,
    estimated_cores: impl Into<daemon_ipc::CoreRequest>,
    disk_headroom_gib: u32,
    remote_command: &str,
    toolchain: Option<&ToolchainInfo>,
    required_runtime: RequiredRuntime,
    command_priority: CommandPriority,
    tried_workers: &[WorkerId],
    worker_pin: &[WorkerId],
    job_mode: bool,
    required_tools: &[String],
    source_topology: &rch_common::SourceTopology,
    source_mode: impl Into<daemon_ipc::SourceMode>,
    durable_lease: &DurableLeaseWriter,
    released_build: Option<u64>,
    reporter: &HookReporter,
) -> anyhow::Result<RetryWorkerSelection> {
    let estimated_cores = estimated_cores.into();
    let source_mode = source_mode.into();
    let Some(next_attempt) = budget.next_attempt(fault) else {
        return Ok(RetryWorkerSelection::Exhausted);
    };
    budget
        .full_workers
        .retain(|worker| worker.id != fault.failed_worker);
    budget.full_workers.extend(fault.full_worker());
    // A build that a worker refused keeps its age in the queue, or it would
    // queue behind everything that came after it and lose its hold (bd-4irrn).
    // A build that ran has had its turn.
    let waiting_since = if fault.refused_before_start() {
        Some(budget.waiting_since)
    } else {
        budget.waiting_since = Instant::now();
        None
    };
    let restart = &budget.restart;
    let ask = async |preferred: &[WorkerId], cores: u32, wait_for_worker: bool| {
        let wrapper_id = durable_lease.wrapper_id();
        let mut first_asked = waiting_since;
        select_for_retry(
            durable_lease,
            released_build,
            socket_path,
            restart,
            reporter,
            async || {
                daemon_ipc::query_daemon_with_mode(
                    socket_path,
                    project,
                    daemon_ipc::CoreRequest {
                        cores,
                        ..estimated_cores
                    },
                    disk_headroom_gib,
                    remote_command,
                    toolchain,
                    required_runtime,
                    command_priority,
                    None, // the first selection reported the classification time
                    Some(std::process::id()),
                    Some(&wrapper_id),
                    daemon_ipc::WorkerWait {
                        waited: first_asked.get_or_insert_with(Instant::now).elapsed(),
                        asks_again: !wait_for_worker && fault.allows_queued_retry_on_busy(),
                        ..wait_for_worker.into()
                    },
                    preferred,
                    job_mode,
                    required_tools,
                    daemon_ipc::SelectionQueryIntent::Retry {
                        original_workers: worker_pin,
                    },
                    Some(source_topology),
                    source_mode,
                )
                .await
            },
        )
        .await
    };

    // A daemon that is slow to answer says nothing about the workers. Ask again
    // before giving up a build that another worker could run.
    let mut status_try = 1;
    let status = loop {
        match crate::status_display::query_daemon_full_status_at_socket(socket_path).await {
            Ok(status) => break status,
            Err(error) if status_try < RETRY_STATUS_TRIES => {
                warn!(
                    "Retry could not read the worker status (try {status_try} of {RETRY_STATUS_TRIES}): {error:#}"
                );
                status_try += 1;
            }
            Err(error) => {
                reporter.summary(&format!(
                    "[RCH] retry: the daemon did not report its workers ({error:#}); not trying another one"
                ));
                return Ok(RetryWorkerSelection::Exhausted);
            }
        }
    };
    let snapshots = build_capacity_snapshots(&status);
    let strategy = fault.retry_strategy();
    // Cores to queue with for a worker, once its current builds finish.
    let queued_cores = |worker: &fallback_selection::WorkerCapacitySnapshot| {
        if worker_pin.is_empty() {
            worker.total_slots.min(estimated_cores.cores)
        } else {
            estimated_cores.cores
        }
    };
    // The best candidate may be full right now. Walk down the ranked order
    // rather than ending retries while eligible workers sit idle.
    let mut passed_over = tried_workers.to_vec();
    // A killed process would exceed the RAM of these workers again.
    let mut too_small = Vec::new();
    if let Some(needed) = fault.killed_with_memory {
        too_small.extend(
            snapshots
                .iter()
                .filter(|worker| {
                    worker.too_small_for(needed)
                        && !tried_workers.contains(&worker.id)
                        && (worker_pin.is_empty() || worker_pin.contains(&worker.id))
                })
                .map(|worker| worker.id.clone()),
        );
        if !too_small.is_empty() {
            let workers: Vec<_> = too_small.iter().map(WorkerId::as_str).collect();
            reporter.summary(&format!(
                "[RCH] retry: a process of the killed build held {:.1} GiB, more than the RAM of {}",
                needed as f64 / rch_common::BuildDiskBudget::GIB as f64,
                workers.join(", ")
            ));
            passed_over.extend(too_small.iter().cloned());
        }
    }
    let mut busy_workers = Vec::new();
    let mut busy_cores = 0;
    while let Some(candidate) =
        pick_retry_worker(snapshots.as_slice(), &passed_over, worker_pin, strategy)
    {
        let chosen = candidate.id.clone();
        // rchd never shrinks a build to fit a worker the request names. That
        // protects a caller's pin, but these names are our own choice, and on
        // most dispatchers nearly every worker is smaller than the estimate.
        let cores = if worker_pin.is_empty() {
            candidate.fitted_cores(estimated_cores.cores)
        } else {
            estimated_cores.cores
        };
        // Do not block waiting on one specific worker during a retry.
        match ask(std::slice::from_ref(&chosen), cores, false).await? {
            Some(response)
                if response.worker.is_some() || selection_cancelled_before_start(&response) =>
            {
                budget.attempt = next_attempt;
                return Ok(RetryWorkerSelection::Selected {
                    response: Box::new(response),
                    worker_id: chosen,
                });
            }
            // Every other worker would get the same answer. It says nothing
            // about this one, so do not report the build as impossible.
            Some(response) if is_restart_barrier_refusal(&response) => {
                reporter.summary(
                    "[RCH] retry: the daemon did not reopen admission in time; not trying another worker",
                );
                busy_workers.push(chosen);
                return Ok(RetryWorkerSelection::TemporarilyUnavailable {
                    worker_ids: busy_workers,
                });
            }
            Some(response) => {
                if response.reason == SelectionReason::AllWorkersBusy {
                    busy_workers.push(chosen.clone());
                    // As for a pinned job (bd-8csrs), wait for the largest.
                    busy_cores = busy_cores.max(queued_cores(candidate));
                }
                reporter.verbose(&format!(
                    "[RCH] retry: worker {chosen} is not currently admissible; trying the next"
                ));
                passed_over.push(chosen);
            }
            None => {
                reporter.verbose(&format!(
                    "[RCH] retry: re-query for {chosen} failed before dispatch; ending retries"
                ));
                break;
            }
        }
    }
    // No idle worker took the build, but untried healthy ones are only busy. If
    // the refusal concerned just the failed worker (its disk, CPU or source
    // tree) or the daemon has restarted since, and the caller permits queueing,
    // wait once for those rather than failing at once with exit 120.
    //
    // With none of those left, a build pinned to one worker has nowhere else to
    // go, and that worker may only have been full (bd-skhca). Queue for the
    // full workers again, as the first request would have, had rchd known. The
    // release of a build with a disk budget makes rchd measure them anew.
    let may_queue = fault.allows_queued_retry_on_busy() || restart.may_queue();
    let mut queue_for = busy_workers.clone();
    let mut queue_cores = busy_cores;
    if may_queue {
        let full_workers = snapshots.iter().filter_map(|worker| {
            let full = budget
                .full_workers
                .iter()
                .find(|full| full.id == worker.id)?;
            Some((worker, full.lacked_cpu))
        });
        if busy_workers.is_empty() {
            for (full, _) in full_workers {
                queue_for.push(full.id.clone());
                queue_cores = queue_cores.max(queued_cores(full));
            }
        } else {
            // A worker without free CPU slots may have some before the busy
            // ones do (bd-is4t8). It must count every dispatcher's slots:
            // otherwise rchd would offer it again at once, and use up the
            // attempts. The same goes for a worker that lacked disk, because
            // its reports do not cover every filesystem that a launch checks.
            // The build keeps the cores it asks of the busy ones. rchd does not
            // shrink a build for a named worker, so more would shut out a
            // smaller one.
            queue_for.extend(
                full_workers
                    .filter(|(worker, lacked_cpu)| *lacked_cpu && worker.reports_all_slots)
                    .map(|(worker, _)| worker.id.clone()),
            );
        }
        // Once the build waits, it waits for every worker that has not refused
        // it, as a first request does. One that is short of disk or unreachable
        // at this moment may be the first with room (bd-6xt5v). rchd still
        // keeps out those it must not use.
        if !queue_for.is_empty() {
            for id in snapshots.iter().map(|worker| &worker.id) {
                let allowed = (worker_pin.is_empty() || worker_pin.contains(id))
                    && !tried_workers.contains(id)
                    && !too_small.contains(id);
                if allowed && !queue_for.contains(id) {
                    queue_for.push(id.clone());
                }
            }
        }
    }
    if !queue_for.is_empty() && may_queue {
        // The wait can last for hours, and without a word it looks like a hang.
        let workers: Vec<_> = queue_for.iter().map(WorkerId::as_str).collect();
        reporter.summary(&format!(
            "[RCH] {} on {}; no other worker can take this build now, so it waits in the queue (see `rch queue`) for {}",
            fault.log_reason,
            fault.failed_worker,
            workers.join(", ")
        ));
        if let Some(response) = ask(&queue_for, queue_cores, true).await? {
            if response.worker.is_some() || selection_cancelled_before_start(&response) {
                let worker_id = response
                    .worker
                    .as_ref()
                    .map(|w| w.id.clone())
                    .unwrap_or_else(|| queue_for[0].clone());
                budget.attempt = next_attempt;
                return Ok(RetryWorkerSelection::Selected {
                    response: Box::new(response),
                    worker_id,
                });
            }
            // The build now ends with the refusal before this wait, which says
            // nothing about the wait or how to make it longer (bd-3v3k1).
            reporter.summary_critical(&format!(
                "[RCH] this build got no worker from the queue: {}",
                no_worker_reason(
                    response.reason.to_string(),
                    &response,
                    BlockerContext::Requested,
                    job_mode
                )
            ));
        }
    }
    Ok(if busy_workers.is_empty() {
        RetryWorkerSelection::Exhausted
    } else {
        RetryWorkerSelection::TemporarilyUnavailable {
            worker_ids: busy_workers,
        }
    })
}

/// Persist the new admission intent before the actual query can be polled.
/// An uncertain query must leave no old build/worker receipt that recovery
/// could mistake for the result of this attempt. Only a definite no-admission
/// outcome may restore the already-released previous attempt.
/// `released_build` is the build whose reservation the daemon confirmed
/// released, if it did.
async fn dispatch_retry_selection(
    lease: &DurableLeaseWriter,
    released_build: Option<u64>,
    query: impl AsyncFnOnce() -> anyhow::Result<SelectionResponse>,
) -> anyhow::Result<Option<SelectionResponse>> {
    let intent = lease.begin_retry_selection(released_build)?;
    match query().await {
        Ok(response) => {
            if response.worker.is_none() && !selection_cancelled_before_start(&response) {
                lease.restore_after_unadmitted_retry(intent)?;
            }
            // A selected build stays pending until durable admit(), and a
            // no-start cancellation must use its explicit terminal transition.
            Ok(Some(response))
        }
        Err(error) => {
            let error = selection_error_for_recovery(error, lease)?;
            lease.restore_after_unadmitted_retry(intent)?;
            warn!("Retry selection failed before admission: {error:#}");
            Ok(None)
        }
    }
}

/// Ask for a retry's worker, sitting out a daemon restart as a first request
/// does (bd-99f5u). While a restart holds admission closed, rchd refuses every
/// selection, so each candidate in turn would look unusable and the build would
/// end although no worker was asked.
/// The answer is still the restart refusal if admission did not reopen in time.
async fn select_for_retry(
    lease: &DurableLeaseWriter,
    released_build: Option<u64>,
    socket_path: &str,
    restart: &RetryRestartWait,
    reporter: &HookReporter,
    mut query: impl AsyncFnMut() -> anyhow::Result<SelectionResponse>,
) -> anyhow::Result<Option<SelectionResponse>> {
    let mut refusal = None;
    for _ in 0..3 {
        let answer = dispatch_retry_selection(lease, released_build, &mut query).await?;
        if !answer.as_ref().is_some_and(is_restart_barrier_refusal) {
            // No answer after a refusal: the next restart is under way.
            return Ok(answer.or(refusal));
        }
        refusal = answer;
        let (waited, daemon_answers) = await_restart_between_attempts(
            lease,
            released_build,
            socket_path,
            restart.bound.get(),
            reporter,
        )
        .await?;
        if waited == RestartAdmissionWait::StillClosed {
            restart.bound.set(Duration::ZERO);
            // A request that a silent daemon takes and never answers would
            // leave open whether it admitted the build. The price: a
            // cancellation that only this daemon knows of goes unseen.
            if !daemon_answers {
                return Ok(refusal);
            }
            break;
        }
        restart.reopened.set(Some(Instant::now()));
    }
    // Also after a wait in vain. A cancellation may have come in meanwhile,
    // and rchd answers that before it looks at the barrier. Without asking,
    // the build could go on to run locally.
    let answer = dispatch_retry_selection(lease, released_build, query).await?;
    if answer
        .as_ref()
        .is_some_and(|answer| !is_restart_barrier_refusal(answer))
    {
        restart.reopened.set(Some(Instant::now()));
    }
    Ok(answer.or(refusal))
}

/// The daemon has just refused a retry because of a restart, so nothing is
/// queued for it. Wait for admission to reopen, then give the lease back to the
/// released previous attempt, from which the next selection starts. Also says
/// whether the daemon answered the last time it was looked at.
async fn await_restart_between_attempts(
    lease: &DurableLeaseWriter,
    released_build: Option<u64>,
    socket_path: &str,
    restart_wait: std::time::Duration,
    reporter: &HookReporter,
) -> anyhow::Result<(RestartAdmissionWait, bool)> {
    let mut intent = lease.begin_retry_restart_wait(released_build)?;
    let mut polls: u32 = 0;
    let answered = std::cell::Cell::new(false);
    let outcome = wait_for_restart_admission(
        || async {
            // The bound can cut the last look short, and that says nothing.
            let closed = restart_admission_is_closed(socket_path).await;
            answered.set(closed.is_ok());
            closed
        },
        true,
        restart_wait,
        std::time::Duration::from_secs(1),
        || {
            if polls == 0 {
                reporter.summary(RESTART_WAIT_NOTICE);
            } else if polls.is_multiple_of(10)
                && let Err(error) = lease.renew_retry_restart_wait(&mut intent)
            {
                // A missed heartbeat is no reason to end the build, least of
                // all with the previous attempt still set aside.
                warn!("Could not renew the job lease while waiting for a restart: {error:#}");
            }
            polls = polls.saturating_add(1);
            Ok(())
        },
    )
    .await?;
    lease.restore_after_unadmitted_retry(intent)?;
    Ok((outcome, answered.get()))
}

// ---------------------------------------------------------------------------
// Hook daemon-recovery: socket-failure classification, configured-vs-canonical
// socket mismatch detection, and durable structured-incident emission
// (bd-session-history-remediation-ocv9i.3.1).
//
// When the hook cannot reach the daemon it must record *why* — a missing,
// refused, or stale socket, or a configured-vs-canonical socket-path mismatch —
// as a durable structured incident, attempt a bounded daemon autostart and one
// selection retry, then either proceed remotely or fall back / refuse (proof
// mode) loudly. All of this lives on the slow recovery path; the fast
// non-compilation classification budget is never touched.
//
// The decision cores are pure so the six bead scenarios (refused / stale /
// wrong-configured socket, daemon start success / failure, proof-mode refusal)
// are unit-testable without spawning a daemon; the side effects (autostart,
// ledger append) are thin wrappers around them.
// ---------------------------------------------------------------------------

/// Why the hook could not reach the daemon over its Unix socket. Reported in
/// the `socket_failure` incident detail so postmortems can tell a never-started
/// daemon (`missing`) from a crashed one (`refused`/`stale`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocketFailureKind {
    /// The socket file does not exist (daemon never created it, or wrong path).
    Missing,
    /// The socket exists but refused the connection (no live listener).
    Refused,
    /// The socket exists and connected but the daemon did not respond in time.
    Stale,
    /// Any other daemon-query failure (protocol/read error, malformed response).
    Other,
}

impl SocketFailureKind {
    fn as_str(self) -> &'static str {
        match self {
            SocketFailureKind::Missing => "missing",
            SocketFailureKind::Refused => "refused",
            SocketFailureKind::Stale => "stale",
            SocketFailureKind::Other => "other",
        }
    }
}

/// Classify a [`query_daemon`] failure for incident reporting. Pure: inspects
/// the error chain plus whether the socket file is present on disk.
fn classify_socket_failure(err: &anyhow::Error, socket_exists: bool) -> SocketFailureKind {
    // Explicit daemon-side signals from query_daemon.
    if let Some(daemon_err) = err.downcast_ref::<DaemonError>() {
        match daemon_err {
            DaemonError::SocketNotFound { .. } | DaemonError::NotRunning => {
                return SocketFailureKind::Missing;
            }
            DaemonError::ConnectionFailed { .. } | DaemonError::SocketPermissionDenied { .. } => {
                return SocketFailureKind::Refused;
            }
            _ => {}
        }
    }
    // Raw std::io errors surfaced from UnixStream::connect (wrapped by `?`).
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            return match io_err.kind() {
                std::io::ErrorKind::NotFound => SocketFailureKind::Missing,
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::PermissionDenied => {
                    SocketFailureKind::Refused
                }
                std::io::ErrorKind::TimedOut => SocketFailureKind::Stale,
                _ if socket_exists => SocketFailureKind::Stale,
                _ => SocketFailureKind::Other,
            };
        }
    }
    // The 5s connect timeout is an anyhow string error with no io::Error source.
    if err.to_string().contains("timed out") {
        return SocketFailureKind::Stale;
    }
    if socket_exists {
        SocketFailureKind::Stale
    } else {
        SocketFailureKind::Missing
    }
}

/// A configured-vs-canonical socket-path disagreement. Like the daemon's
/// startup-consistency probe, the hook reports this drift but **never** rewrites
/// operator-owned config — detection and loud reporting only.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SocketPathMismatch {
    configured: String,
    canonical: String,
    /// Whether the canonical default socket exists (a live daemon there is the
    /// likely reason the hook missed it on the configured path).
    canonical_exists: bool,
}

/// Lexical socket-path equivalence (trims surrounding whitespace; exact match
/// otherwise — mirrors the daemon startup-consistency `PathBuf` comparison).
fn socket_paths_equivalent(a: &str, b: &str) -> bool {
    a.trim() == b.trim()
}

/// Detect a "wrong configured socket" condition: the configured socket path
/// differs from the canonical default. Returns `None` when they agree. Pure —
/// the caller supplies `canonical` and `canonical_exists` so this is testable
/// without filesystem or environment access.
fn detect_socket_path_mismatch(
    configured: &str,
    canonical: &str,
    canonical_exists: bool,
) -> Option<SocketPathMismatch> {
    if socket_paths_equivalent(configured, canonical) {
        return None;
    }
    Some(SocketPathMismatch {
        configured: configured.to_string(),
        canonical: canonical.to_string(),
        canonical_exists,
    })
}

/// Terminal action after a daemon-socket failure plus a bounded autostart and
/// one selection retry. Pure so the bead's daemon-start-success / failure /
/// proof-mode-refusal scenarios are unit-testable without spawning a daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonRecoveryAction {
    /// The daemon answered after autostart + retry — proceed remotely.
    ProceedRemote,
    /// Fail-open: run the command locally (records `LocalFallback`, RCH-I011).
    LocalFallback,
    /// Proof mode: refuse local fallback (records `ProofRefusal`, RCH-I012) and
    /// exit fail-closed.
    Refuse,
}

/// Display the actual endpoint locally but mask home paths before passing
/// the explanation into the persistent terminal incident.
fn report_daemon_storage(
    full: &crate::commands::daemon::SocketStorageFull<'_>,
    reporter: &HookReporter,
    refusing: bool,
) -> String {
    let warning = full.warning();
    if refusing {
        reporter.summary_critical(&format!("[RCH] {warning}"));
    } else {
        reporter.summary(&format!("[RCH] {warning}"));
    }
    redact_path(&warning)
}

/// Decide the terminal action. `retry_succeeded` is whether the post-autostart
/// selection retry produced a usable daemon response. A successful retry always
/// wins; otherwise proof mode refuses and convenience mode falls back.
fn decide_recovery_action(retry_succeeded: bool, strict_remote: bool) -> DaemonRecoveryAction {
    if retry_succeeded {
        DaemonRecoveryAction::ProceedRemote
    } else if strict_remote {
        DaemonRecoveryAction::Refuse
    } else {
        DaemonRecoveryAction::LocalFallback
    }
}

/// Current wall-clock time as Unix epoch milliseconds. The hook is a real
/// process, so wall-clock is appropriate here (unlike the clock-free pure
/// rch-common modules); a pre-epoch clock — impossible in practice — yields 0.
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Write one crash-safe lease file for the lifetime of an `rch exec` wrapper.
/// The file is intentionally retained after completion so a later recovery
/// scan can distinguish an acknowledged terminal command from an uncertain
/// dead wrapper.
#[derive(Clone)]
pub(crate) struct DurableLeaseWriter {
    path: PathBuf,
    lease: Arc<Mutex<DurableJobLease>>,
    #[cfg(unix)]
    recovery_ownership:
        Option<Arc<transfer_orchestration::recovery::recovery_owner::RecoveryOwnership>>,
}

struct RetrySelectionIntent {
    previous: DurableJobLease,
    pending: DurableJobLease,
}

#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
#[error(
    "cannot acquire exclusive job recovery: journal is held by another handle; retry the same wrapper"
)]
pub(crate) struct JobJournalBusy;

#[derive(Debug, thiserror::Error)]
pub(crate) enum JobLookupError {
    #[error("invalid wrapper identity")]
    InvalidWrapper,
    #[error("malformed job journal")]
    Malformed,
    #[error("unsupported job journal schema or missing daemon ownership")]
    Unsupported,
    #[error("durable lease identity or schema mismatch: different wrapper")]
    IdentityMismatch,
}

/// Tests only: retry an operation that re-acquires a job-journal gate the test
/// has just released. While the gate was held, another test in this process
/// may have spawned a child, which shares every descriptor until it execs
/// (CLOEXEC only closes them at exec), so the flock'd gate can still look busy
/// for a moment. Production never re-acquires a gate it released in the same
/// process. A gate still held after the bound is a real leak and fails.
#[cfg(all(test, unix))]
pub(crate) async fn after_gate_release<T, Fut>(
    mut attempt: impl FnMut() -> Fut,
) -> anyhow::Result<T>
where
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match attempt().await {
            Err(error)
                if error.downcast_ref::<JobJournalBusy>().is_some()
                    && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            result => return result,
        }
    }
}

fn selection_is_pending(lease: &DurableJobLease) -> bool {
    matches!(
        lease.phase.as_str(),
        "selection_pending" | "selection_unconfirmed"
    )
}

fn absolute_lease_path(path: PathBuf) -> anyhow::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()
            .context("resolve relative durable journal root before admission")?
            .join(path))
    }
}

impl DurableLeaseWriter {
    pub(crate) fn load(wrapper_id: &str) -> anyhow::Result<Self> {
        let (path, lease) = Self::load_snapshot(wrapper_id)?;
        Ok(Self {
            path,
            lease: Arc::new(Mutex::new(lease)),
            #[cfg(unix)]
            recovery_ownership: None,
        })
    }

    /// Resolve and validate one wrapper without acquiring recovery ownership
    /// or cloning the recovery recipe for a read-only observation.
    pub(crate) fn load_snapshot(wrapper_id: &str) -> anyhow::Result<(PathBuf, DurableJobLease)> {
        anyhow::ensure!(
            rch_common::job_identity::canonical_wrapper(wrapper_id),
            JobLookupError::InvalidWrapper
        );
        let path = absolute_lease_path(durable_lease_path(wrapper_id))?;
        let lease = Self::read_journal(&path, wrapper_id)
            .with_context(|| format!("no readable job lease for wrapper {wrapper_id}"))?;
        Ok((path, lease))
    }

    fn read_journal(path: &Path, wrapper_id: &str) -> anyhow::Result<DurableJobLease> {
        #[cfg(unix)]
        let bytes = crate::state::primitives::read_regular_file(path)?;
        // Detached job recovery is Unix-only; retain the existing non-Unix
        // reader without claiming descriptor/nofollow parity on that platform.
        #[cfg(not(unix))]
        let bytes = std::fs::read(path)?;
        Self::decode_journal(&bytes, wrapper_id)
    }

    fn decode_journal(bytes: &[u8], wrapper_id: &str) -> anyhow::Result<DurableJobLease> {
        let lease: DurableJobLease =
            serde_json::from_slice(bytes).context(JobLookupError::Malformed)?;
        anyhow::ensure!(lease.has_supported_schema(), JobLookupError::Unsupported);
        anyhow::ensure!(
            lease.identity.local_wrapper_id == wrapper_id,
            JobLookupError::IdentityMismatch
        );
        Ok(lease)
    }

    /// Claim only the journal for terminal reconciliation. Artifact overrides
    /// apply to output recovery, never to a daemon receipt or an absence proof.
    /// A recipe discovered by the reload must remain untouched until the caller
    /// validates whether this terminal path still applies.
    #[cfg(unix)]
    pub(crate) async fn claim_terminal_recovery(&self) -> anyhow::Result<Self> {
        transfer_orchestration::recovery::recovery_owner::claim_journal(self).await
    }

    pub(crate) fn snapshot(&self) -> DurableJobLease {
        self.lease.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn admission_reference(
        &self,
        wrapper_id: &str,
        build_id: u64,
        worker_id: &WorkerId,
    ) -> anyhow::Result<ExecAdmissionReference> {
        // One consistent committed-state observation, without copying the
        // potentially large recovery recipe. Transitions publish before the
        // mutex-protected state advances, including terminal acknowledgement.
        let lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        self.admission_reference_from_lease(&lease, wrapper_id, build_id, worker_id)
    }

    fn admission_reference_from_lease(
        &self,
        lease: &DurableJobLease,
        wrapper_id: &str,
        build_id: u64,
        worker_id: &WorkerId,
    ) -> anyhow::Result<ExecAdmissionReference> {
        anyhow::ensure!(
            lease.has_supported_schema()
                && !selection_is_pending(lease)
                && build_id > 0
                && build_id < (1_u64 << 63)
                && !worker_id.as_str().trim().is_empty()
                && self.path.is_absolute()
                && !wrapper_id.is_empty()
                && lease.identity.local_wrapper_id == wrapper_id
                && lease.identity.remote_build_id == Some(build_id)
                && lease.worker_id.as_deref() == Some(worker_id.as_str()),
            "compiler admission reference does not match the current durable attempt"
        );
        Ok(ExecAdmissionReference {
            local_wrapper_id: lease.identity.local_wrapper_id.clone(),
            remote_build_id: build_id.to_string(),
            worker_id: worker_id.as_str().to_owned(),
            journal_path: self
                .path
                .to_str()
                .context("admission journal path is not UTF-8")?
                .to_owned(),
            terminal_acknowledged: lease.terminal_acknowledged,
            strict_remote: lease.strict_remote,
            caller_command_fingerprint: lease.command_fingerprint.clone(),
        })
    }

    /// Report one committed terminal observation, including its actual current
    /// admission reference. Never mix a pre-recovery identity with later exit
    /// or acknowledgement fields, and never clone the large recovery recipe.
    pub(crate) fn terminal_job_report(
        &self,
        wrapper_id: &str,
        status: &str,
        expected_exit: Option<i32>,
    ) -> anyhow::Result<serde_json::Value> {
        #[cfg(unix)]
        if let Some(ownership) = &self.recovery_ownership {
            ownership.verify()?;
        }
        let lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            matches!(status, "completed" | "recovered")
                && lease.has_supported_schema()
                && lease.identity.local_wrapper_id == wrapper_id
                && lease.terminal_acknowledged
                && !selection_is_pending(&lease),
            "job report requires the exact acknowledged terminal journal"
        );
        let exit = lease
            .exit_code
            .context("terminal job has no observed exit code")?;
        anyhow::ensure!(
            expected_exit.is_none_or(|expected| expected == exit),
            "job recovery exit differs from its committed terminal journal"
        );
        let admission = match (lease.identity.remote_build_id, lease.worker_id.as_deref()) {
            (Some(build), Some(worker)) => Some(self.admission_reference_from_lease(
                &lease,
                wrapper_id,
                build,
                &WorkerId::new(worker),
            )?),
            (None, None) => None,
            _ => anyhow::bail!("terminal job has an incomplete admission identity"),
        };
        let mut report = serde_json::json!({
            "status": status,
            "identity": lease.identity.clone(),
            "exit_code": exit,
            "terminal_acknowledged": true,
            "admission": admission,
            "job_result": retained_job_result(&lease),
        });
        if let Some(reason) = abandoned_result_destination(&lease) {
            report["abandoned_result_destination"] = reason.into();
        }
        if let Some(refusal) = ResourceRefusal::from_phase(&lease.phase) {
            anyhow::ensure!(admission.is_some(), "resource refusal without admission");
            report["status"] = "refused".into();
            report["fallback_reason"] = refusal.phase().into();
            report["command_started"] = false.into();
            if let Some(code) = refusal.error_code() {
                report["error_code"] = code.into();
            }
        }
        if let Some(daemon_exit) = recorded_daemon_exit(&lease) {
            report["daemon_exit_code"] = daemon_exit.into();
        }
        report_given_up_outputs(&lease, &mut report);
        if cancelled_build(&lease) {
            report["status"] = "cancelled".into();
        }
        #[cfg(unix)]
        if let Some(ownership) = &self.recovery_ownership {
            ownership.verify()?;
        }
        Ok(report)
    }

    fn machine_admission_reference(
        &self,
        wrapper_id: &str,
        build_id: u64,
        worker_id: &WorkerId,
    ) -> anyhow::Result<Option<ExecAdmissionReference>> {
        if !remote_result::machine_output() {
            return Ok(None);
        }
        self.admission_reference(wrapper_id, build_id, worker_id)
            .map(Some)
    }

    pub(crate) fn set_recovery(&self, recovery: serde_json::Value) -> anyhow::Result<()> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            !selection_is_pending(&lease),
            "selection is pending; stale recovery update refused"
        );
        let mut next = lease.clone();
        next.recovery = Some(recovery);
        self.publish_transition(&mut lease, next)
    }

    /// Record the wrapper's outcome, including a failed delivery after compiler
    /// success. Once acknowledged, that value is immutable; repeats are read-only.
    pub(crate) fn record_exit(&self, exit_code: i32) -> anyhow::Result<()> {
        self.record_attempt_exit(exit_code, None)
    }

    /// Only a confirmed, undelivered invocation may still need a later
    /// collection. Its command exit is durable even if saving the wrapper
    /// status fails on the same full filesystem as the output copy.
    fn pending_delivery(&self, payload_exit: i32) -> bool {
        let lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        !lease.terminal_acknowledged
            && !selection_is_pending(&lease)
            && lease.recovery.as_ref().is_some_and(|recipe| {
                recipe["execution_started"] == true
                    && recipe["exit_code"].as_i64() == Some(i64::from(payload_exit))
                    && recipe
                        .get("returned")
                        .is_some_and(serde_json::Value::is_null)
                    && recipe["retired"] == false
            })
    }

    fn record_attempt_exit(
        &self,
        exit_code: i32,
        refusal: Option<ResourceRefusal>,
    ) -> anyhow::Result<()> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            !selection_is_pending(&lease),
            "selection is pending; stale exit update refused"
        );
        if lease.terminal_acknowledged {
            anyhow::ensure!(
                lease.exit_code == Some(exit_code),
                "recorded exit contradicts the acknowledged terminal result"
            );
            return Ok(());
        }
        let mut next = lease.clone();
        if let Some(refusal) = refusal {
            anyhow::ensure!(
                lease.identity.remote_build_id.is_some() && lease.worker_id.is_some(),
                "worker refusal requires an admission"
            );
            next.phase = refusal.phase().to_owned();
        }
        next.exit_code = Some(exit_code);
        self.publish_transition(&mut lease, next)
    }

    /// The combined namespace preflight RPC runs before RecoverySession::begin,
    /// source/pair acquisition, transfer or execution. Record its failed
    /// phase before daemon release, without inventing source cleanup or a
    /// terminal result that could conflict with a concurrent daemon cancellation.
    /// Only this durable, identity-checked transition permits the typed retry
    /// classification; uncertain journal publication retains ownership instead.
    fn source_namespace_preflight_failed(
        &self,
        worker_id: &WorkerId,
        build_id: Option<u64>,
        local_wrapper_id: Option<&str>,
        stage: SourceNamespacePreflightStage,
        error: anyhow::Error,
    ) -> anyhow::Error {
        if is_remote_execution_unconfirmed(&error) {
            return error;
        }
        let checkpoint = (|| -> anyhow::Result<(u64, String)> {
            let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
            let build_id =
                build_id.context("namespace preflight failure has no admitted build identity")?;
            let wrapper_id =
                local_wrapper_id.context("namespace preflight failure has no wrapper identity")?;
            self.admission_reference_from_lease(&lease, wrapper_id, build_id, worker_id)?;
            anyhow::ensure!(
                !lease.terminal_acknowledged
                    && lease.exit_code.is_none()
                    && lease.recovery.is_none(),
                "namespace preflight failure cannot replace source ownership or an observed outcome"
            );
            let mut next = lease.clone();
            next.heartbeat("source_namespace_preflight_failed", now_unix_ms());
            self.publish_transition(&mut lease, next)?;
            Ok((build_id, wrapper_id.to_owned()))
        })();
        match checkpoint {
            Ok((build_id, local_wrapper_id)) => error.context(SourceNamespacePreflightFailure {
                local_wrapper_id,
                worker_id: worker_id.clone(),
                build_id,
                stage,
            }),
            Err(checkpoint) => error
                .context(format!(
                    "namespace preflight failure could not be durably recorded: {checkpoint:#}"
                ))
                .context(crate::transfer::RemoteExecutionUnconfirmed),
        }
    }

    fn validate_source_namespace_preflight_identity(
        &self,
        lease: &DurableJobLease,
        failure: &SourceNamespacePreflightFailure,
    ) -> anyhow::Result<()> {
        self.admission_reference_from_lease(
            lease,
            &failure.local_wrapper_id,
            failure.build_id,
            &failure.worker_id,
        )?;
        anyhow::ensure!(
            lease.recovery.is_none(),
            "namespace preflight completion cannot replace source ownership"
        );
        Ok(())
    }

    /// Publish only the exact admitted attempt's validated daemon outcome.
    /// Heartbeats may change phase during the query; admission, source evidence
    /// and observed outcomes must still agree under this same journal mutex.
    fn record_source_namespace_preflight_completion(
        &self,
        failure: &SourceNamespacePreflightFailure,
        completion: SourceNamespacePreflightCompletion,
    ) -> anyhow::Result<()> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        self.validate_source_namespace_preflight_identity(&lease, failure)?;
        let exit_code = completion.exit_code();
        anyhow::ensure!(
            lease.exit_code.is_none_or(|observed| observed == exit_code),
            "namespace preflight daemon completion contradicts the observed outcome"
        );
        if lease.terminal_acknowledged {
            anyhow::ensure!(
                lease.exit_code == Some(exit_code),
                "namespace preflight terminal journal has no matching outcome"
            );
            return Ok(());
        }
        let mut next = lease.clone();
        next.exit_code = Some(exit_code);
        if completion == SourceNamespacePreflightCompletion::Cancelled {
            next.acknowledge_terminal(now_unix_ms());
        }
        self.publish_transition(&mut lease, next)
    }

    fn create(
        command: &str,
        strict_remote: bool,
        self_healing_enabled: bool,
    ) -> anyhow::Result<Self> {
        Self::create_in(
            &default_job_lease_directory(),
            command,
            strict_remote,
            self_healing_enabled,
        )
    }

    pub(crate) fn create_in(
        directory: &Path,
        command: &str,
        strict_remote: bool,
        self_healing_enabled: bool,
    ) -> anyhow::Result<Self> {
        let mut identity = JobIdentity::new_local();
        // The caller of `--detach` already knows this job by its ID.
        if let Some(id) = crate::commands::detached::client_id() {
            identity.local_wrapper_id = id.to_owned();
        }
        let path =
            absolute_lease_path(directory.join(format!("{}.json", identity.local_wrapper_id)))?;
        let command_fingerprint = lease_command_fingerprint(command);
        let process_birth = rch_common::process_identity::current_process_identity();
        let process_start_ticks =
            process_birth
                .as_ref()
                .and_then(|identity| match identity.start {
                    rch_common::process_identity::ProcessStart::Linux { ticks } => Some(ticks),
                    _ => None,
                });
        let mut lease = DurableJobLease::new(
            identity,
            std::process::id(),
            process_start_ticks,
            process_birth
                .as_ref()
                .map(|identity| identity.boot_id.clone()),
            now_unix_ms(),
            strict_remote,
            self_healing_enabled,
            command_fingerprint,
        );
        lease.process_birth = process_birth;
        #[cfg(unix)]
        let recovery_ownership = {
            std::fs::create_dir_all(path.parent().context("job journal has no parent")?)?;
            let ownership =
                Arc::new(transfer_orchestration::recovery::recovery_owner::acquire_gate(&path)?);
            ownership.initialize(&serde_json::to_vec_pretty(&lease)?)?;
            Some(ownership)
        };
        let writer = Self {
            path,
            lease: Arc::new(Mutex::new(lease)),
            #[cfg(unix)]
            recovery_ownership,
        };
        #[cfg(not(unix))]
        writer.persist()?;
        Ok(writer)
    }

    fn wrapper_id(&self) -> String {
        self.lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .identity
            .local_wrapper_id
            .clone()
    }

    /// Persist the exact endpoint before dispatching selection. A failed
    /// connection may reroute during self-healing, but a dispatched or admitted
    /// attempt must retain its original owner even if caller config changes.
    fn bind_daemon_socket(&self, socket_path: &Path) -> anyhow::Result<String> {
        let socket_path = rch_common::job_identity::normalize_daemon_socket_path(socket_path)
            .context("resolve the admitting daemon socket")?;
        let socket = socket_path
            .to_str()
            .context("admitting daemon socket path is not UTF-8")?
            .to_owned();
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        if lease.daemon_socket_path.as_ref() == Some(&socket_path) {
            return Ok(socket);
        }
        anyhow::ensure!(
            lease.identity.remote_build_id.is_none()
                && lease.worker_id.is_none()
                && lease.recovery.is_none()
                && !lease.terminal_acknowledged
                && !selection_is_pending(&lease),
            "cannot change the daemon owning a dispatched or admitted job"
        );
        let mut next = lease.clone();
        next.daemon_socket_path = Some(socket_path);
        next.schema_version = rch_common::job_identity::DURABLE_JOB_LEASE_SCHEMA_VERSION;
        self.publish_transition(&mut lease, next)?;
        Ok(socket)
    }

    pub(crate) fn admit(&self, remote_build_id: u64, worker_id: &WorkerId) -> anyhow::Result<()> {
        anyhow::ensure!(
            remote_build_id > 0
                && remote_build_id < (1_u64 << 63)
                && !worker_id.as_str().trim().is_empty(),
            "daemon admission requires a positive supported build ID and a nonempty worker ID"
        );
        let mut lease = self
            .lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(recovery) = lease.recovery.as_ref() {
            anyhow::ensure!(
                recovery.get("retired").and_then(serde_json::Value::as_bool) == Some(true)
                    && Self::cancellation_allows_retirement(recovery),
                "previous remote source ownership is unresolved; recover this wrapper before another admission"
            );
        }
        transfer_orchestration::recovery::ensure_local_retirement_complete(
            &lease,
            self.recovery_ownership.as_deref(),
        )?;
        let mut next = lease.clone();
        next.recovery = None;
        next.exit_code = None;
        next.terminal_acknowledged = false;
        next.admit(
            remote_build_id,
            worker_id.as_str().to_string(),
            now_unix_ms(),
        );
        self.publish_transition(&mut lease, next)
    }

    fn ensure_released_for_retry(&self) -> anyhow::Result<()> {
        let lease = self.snapshot();
        if let Some(recovery) = lease.recovery.as_ref() {
            anyhow::ensure!(
                recovery.get("retired").and_then(serde_json::Value::as_bool) == Some(true)
                    && Self::cancellation_allows_retirement(recovery),
                "remote source ownership is unresolved; run rch jobs recover {} before retrying",
                lease.identity.local_wrapper_id
            );
        }
        transfer_orchestration::recovery::ensure_local_retirement_complete(
            &lease,
            self.recovery_ownership.as_deref(),
        )?;
        Ok(())
    }

    /// Grant one retry. The check and the published intent are one step under
    /// the lease mutex and the journal gate, so of several observers of one
    /// settled attempt only one gets to dispatch.
    fn begin_retry_selection(
        &self,
        released_build: Option<u64>,
    ) -> anyhow::Result<RetrySelectionIntent> {
        self.set_aside_released_attempt(released_build, "selection_pending")
    }

    /// The same step for a retry that waits for a daemon restart to finish. No
    /// query is outstanding, so the lease takes the phase the restart does not
    /// wait for. With the previous build in it, it would hold up the restart
    /// that this wrapper is waiting for.
    fn begin_retry_restart_wait(
        &self,
        released_build: Option<u64>,
    ) -> anyhow::Result<RetrySelectionIntent> {
        self.set_aside_released_attempt(released_build, "restart_admission_wait")
    }

    /// Keep a waiting retry's lease fresh. The intent follows it, because the
    /// previous attempt may only replace exactly the lease it was set aside for.
    fn renew_retry_restart_wait(&self, intent: &mut RetrySelectionIntent) -> anyhow::Result<()> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            *lease == intent.pending,
            "retry journal changed during the restart wait; retry refused"
        );
        let mut next = lease.clone();
        next.heartbeat("restart_admission_wait", now_unix_ms());
        self.publish_transition(&mut lease, next.clone())?;
        intent.pending = next;
        Ok(())
    }

    fn set_aside_released_attempt(
        &self,
        released_build: Option<u64>,
        phase: &str,
    ) -> anyhow::Result<RetrySelectionIntent> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        let released_build = released_build
            .context("previous daemon reservation release is unconfirmed; retry refused")?;
        // Another observer may have retried since. The release says nothing
        // about the build that retry admitted.
        anyhow::ensure!(
            selection_is_pending(&lease) || lease.identity.remote_build_id == Some(released_build),
            "the released build {released_build} is not this job's current admission; retry refused"
        );
        anyhow::ensure!(
            !selection_is_pending(&lease)
                && !lease.terminal_acknowledged
                && lease.identity.remote_build_id.is_some_and(|id| id > 0)
                && lease
                    .worker_id
                    .as_deref()
                    .is_some_and(|worker| !worker.is_empty()),
            "previous admission is not settled; retry refused"
        );
        if let Some(recovery) = lease.recovery.as_ref() {
            anyhow::ensure!(
                recovery.get("retired").and_then(serde_json::Value::as_bool) == Some(true)
                    && Self::cancellation_allows_retirement(recovery),
                "previous remote source ownership is unresolved; retry refused"
            );
        }
        transfer_orchestration::recovery::ensure_local_retirement_complete(
            &lease,
            self.recovery_ownership.as_deref(),
        )?;
        let previous = lease.clone();
        let mut pending = previous.clone();
        pending.identity.remote_build_id = None;
        pending.worker_id = None;
        pending.recovery = None;
        pending.exit_code = None;
        pending.terminal_acknowledged = false;
        pending.state = rch_common::job_identity::JobLifecycleState::Queued;
        pending.heartbeat(phase, now_unix_ms());
        #[cfg(unix)]
        if let Some(writer) = self.current_loaded_writer(&lease)? {
            writer.publish_transition(&mut lease, pending.clone())?;
            return Ok(RetrySelectionIntent { previous, pending });
        }
        self.publish_transition(&mut lease, pending.clone())?;
        Ok(RetrySelectionIntent { previous, pending })
    }

    /// A separately loaded writer must cooperate with the live wrapper's gate.
    /// Never overwrite a live owner's journal or act on a stale cached lease:
    /// this returns a writer holding the gate, once the journal on disk equals
    /// `lease`. `None` when `self` already owns the journal.
    #[cfg(unix)]
    fn current_loaded_writer(&self, lease: &DurableJobLease) -> anyhow::Result<Option<Self>> {
        if self.recovery_ownership.is_some() {
            return Ok(None);
        }
        let ownership = transfer_orchestration::recovery::recovery_owner::acquire_gate(&self.path)?;
        anyhow::ensure!(
            ownership.read(&lease.identity.local_wrapper_id)? == *lease,
            "job journal changed since it was loaded; reload the same wrapper"
        );
        let mut writer = self.clone();
        writer.recovery_ownership = Some(Arc::new(ownership));
        Ok(Some(writer))
    }

    fn restore_after_unadmitted_retry(&self, intent: RetrySelectionIntent) -> anyhow::Result<()> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            *lease == intent.pending,
            "retry journal changed during selection; previous admission cannot be restored"
        );
        self.publish_transition(&mut lease, intent.previous)
    }

    /// The caller has validated a daemon no-start cancellation receipt. This
    /// is the only terminal transition allowed while selection is uncertain.
    /// False means the journal acknowledgment is deferred to its held owner;
    /// it does not retract the daemon's already validated cancellation.
    pub(crate) fn confirm_selection_cancelled(&self) -> anyhow::Result<bool> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        #[cfg(unix)]
        let cancellation_writer = match self.current_loaded_writer(&lease) {
            Err(error) if error.downcast_ref::<JobJournalBusy>().is_some() => return Ok(false),
            writer => writer?,
        };
        anyhow::ensure!(
            lease.identity.remote_build_id.is_none()
                && lease.worker_id.is_none()
                && lease.recovery.is_none()
                && !lease.terminal_acknowledged,
            "no-start cancellation cannot retire an admitted or completed lease"
        );
        let mut next = lease.clone();
        next.exit_code = Some(130);
        next.acknowledge_terminal(now_unix_ms());
        #[cfg(unix)]
        if let Some(writer) = cancellation_writer {
            return writer.publish_transition(&mut lease, next).map(|()| true);
        }
        self.publish_transition(&mut lease, next).map(|()| true)
    }

    /// Selection either failed before dispatch or answered without a worker or
    /// build id (queue timeout, no admissible worker, restart barrier closed).
    /// A pre-dispatch failure cannot own a queued row; definitive refusals are
    /// sent after the daemon dropped that row. Record this no-start proof before
    /// the local run or refusal: a nonterminal lease of a live wrapper blocks
    /// daemon restart for the whole local fallback, and stays `queued` in
    /// `rch jobs` forever once the wrapper exits. No exit code is recorded,
    /// because no remote command ran.
    pub(crate) fn confirm_failed_before_admission(&self) -> anyhow::Result<()> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            !selection_is_pending(&lease)
                && lease.identity.remote_build_id.is_none()
                && lease.worker_id.is_none()
                && lease.recovery.is_none()
                && lease.exit_code.is_none()
                && !lease.terminal_acknowledged,
            "a selection refusal cannot retire a pending, admitted or completed lease"
        );
        let mut next = lease.clone();
        next.state = rch_common::job_identity::JobLifecycleState::FailedBeforeAdmission;
        next.heartbeat("failed_before_admission", now_unix_ms());
        next.terminal_acknowledged = true;
        self.publish_transition(&mut lease, next)
    }

    /// Settle a pre-admission lease whose owner process is gone after the 24h
    /// daemon-absence window (`bd-7e3bt`). Unlike `confirm_failed_before_admission`,
    /// which requires immediate no-start proof on the live path, this requires
    /// `daemon_absence_is_conclusive` and also settles abandoned `selection_pending`
    /// or `selection_unconfirmed` journals.
    pub(crate) fn settle_abandoned_pre_admission(&self, now_unix_ms: u64) -> anyhow::Result<()> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            daemon_absence_is_conclusive(&lease, now_unix_ms),
            "original wrapper is absent before daemon admission; acknowledgement waits until the lease is 24h old"
        );
        anyhow::ensure!(
            rch_common::job_identity::pre_admission_settlement_candidate(&lease, now_unix_ms),
            "pre-admission recovery requires an unfinished queued journal without execution or recovery evidence; journal retained"
        );
        #[cfg(unix)]
        {
            let owner = self
                .recovery_ownership
                .as_ref()
                .context("pre-admission recovery requires exclusive journal ownership")?;
            anyhow::ensure!(
                owner.read_fully_modeled(&lease.identity.local_wrapper_id)? == *lease,
                "pre-admission journal changed under its recovery owner; journal retained"
            );
        }
        let mut next = lease.clone();
        next.state = rch_common::job_identity::JobLifecycleState::FailedBeforeAdmission;
        next.heartbeat("failed_before_admission", now_unix_ms);
        next.terminal_acknowledged = true;
        self.publish_transition(&mut lease, next)
    }

    /// Only a wrapper with no outstanding selection or remote ownership may
    /// advertise that it is waiting outside restart admission. This phase is
    /// used by the daemon to exclude new arrivals from the work being drained.
    fn begin_restart_admission_wait(&self) -> anyhow::Result<()> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            !selection_is_pending(&lease)
                && lease.state == rch_common::job_identity::JobLifecycleState::Queued
                && lease.identity.remote_build_id.is_none()
                && lease.worker_id.is_none()
                && lease.recovery.is_none()
                && lease.exit_code.is_none()
                && !lease.terminal_acknowledged,
            "restart admission wait cannot hide pending selection or remote ownership"
        );
        let mut next = lease.clone();
        next.heartbeat("restart_admission_wait", now_unix_ms());
        self.publish_transition(&mut lease, next)
    }

    pub(crate) fn heartbeat(&self, phase: &str) -> anyhow::Result<()> {
        let mut lease = self
            .lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // An aborted heartbeat task of the previous attempt may still write once.
        let current = if lease.phase == "restart_admission_wait" {
            matches!(phase, "restart_admission_wait" | "admission")
        } else {
            !selection_is_pending(&lease) || phase == "selection_unconfirmed"
        };
        anyhow::ensure!(
            !lease.terminal_acknowledged && current,
            "selection is pending; stale heartbeat refused"
        );
        let mut next = lease.clone();
        // A late heartbeat or lost release reply must not erase the only
        // local proof that the supervisor refused this particular attempt.
        if ResourceRefusal::from_phase(&lease.phase).is_some() && lease.exit_code.is_some() {
            next.heartbeat_unix_ms = now_unix_ms();
        } else {
            next.heartbeat(phase, now_unix_ms());
        }
        self.publish_transition(&mut lease, next)
    }

    /// A terminal acknowledgement requires observed delivery completion: the
    /// exact wrapper result is recorded and agrees with retained delivery,
    /// no validated retrieval recipe is
    /// outstanding (or it reports fully-returned outputs), and no later
    /// heartbeats are expected. Refuses to fake completion otherwise.
    pub(crate) fn acknowledge_terminal(&self) -> anyhow::Result<()> {
        let mut lease = self
            .lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let exit_code = lease
            .exit_code
            .or_else(|| {
                let recovery = lease.recovery.as_ref()?;
                if recovery.get("retired").and_then(serde_json::Value::as_bool) != Some(true) {
                    return None;
                }
                recovery
                    .get("returned")
                    .and_then(serde_json::Value::as_i64)
                    .and_then(|returned| i32::try_from(returned).ok())
            })
            .context("terminal command exit is not observed; acknowledgement refused")?;
        Self::ensure_terminal_evidence(&lease, exit_code, self.recovery_ownership.as_deref())?;
        let mut next = lease.clone();
        // A retired delivery receipt is an observed result too. Publish its
        // exact finite exit and acknowledgement in the same transition.
        next.exit_code = Some(exit_code);
        next.acknowledge_terminal(now_unix_ms());
        if ResourceRefusal::from_phase(&lease.phase).is_some() {
            next.phase.clone_from(&lease.phase);
        }
        self.publish_transition(&mut lease, next)
    }

    /// A heartbeat can finish observing an old cancellation while failover
    /// admits the next attempt. Bind the observation and the exit/ack write
    /// to the same exact build and worker under one ownership lock.
    pub(crate) fn acknowledge_observed_completion(
        &self,
        observed: &DurableJobLease,
        exit_code: i32,
    ) -> anyhow::Result<()> {
        let mut lease = self.lease.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            observed.identity.remote_build_id.is_some_and(|id| id > 0)
                && observed
                    .worker_id
                    .as_deref()
                    .is_some_and(|worker| !worker.is_empty())
                && lease.identity == observed.identity
                && lease.worker_id == observed.worker_id
                && lease.daemon_socket_path == observed.daemon_socket_path,
            "observed completion belongs to another admission; acknowledgement refused"
        );
        Self::ensure_terminal_evidence(&lease, exit_code, self.recovery_ownership.as_deref())?;
        if lease.terminal_acknowledged {
            anyhow::ensure!(
                lease.exit_code == Some(exit_code),
                "observed completion contradicts the acknowledged exit"
            );
            return Ok(());
        }
        let mut next = lease.clone();
        next.exit_code = Some(exit_code);
        next.acknowledge_terminal(now_unix_ms());
        if ResourceRefusal::from_phase(&lease.phase).is_some() && lease.exit_code == Some(exit_code)
        {
            next.phase.clone_from(&lease.phase);
        }
        self.publish_transition(&mut lease, next)
    }

    fn cancellation_allows_retirement(recovery: &serde_json::Value) -> bool {
        match recovery.get("source_cancellation_settled") {
            Some(serde_json::Value::Bool(true)) => {
                // A settlement receipt is valid only after the failed result
                // and every cancellation resource were durably retired.
                // Raw readmission/acknowledgement paths must enforce the
                // same invariant as the typed recovery loader.
                recovery
                    .get("returned")
                    .and_then(serde_json::Value::as_i64)
                    .and_then(|exit| i32::try_from(exit).ok())
                    .is_some_and(|exit| exit != 0)
                    && rch_common::job_identity::source_recovery_resources_retired(recovery)
            }
            None | Some(serde_json::Value::Null) => {
                // Existing acknowledged journals remain readable, but a
                // known legacy source cancellation cannot get a NEW ack or
                // lose its current recovery authority through readmission.
                recovery
                    .get("preparation_cancelled")
                    .and_then(serde_json::Value::as_bool)
                    != Some(true)
                    || recovery
                        .get("source_roots")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(Vec::is_empty)
            }
            // Explicitly pending and malformed evidence both fail closed.
            _ => false,
        }
    }

    fn ensure_terminal_evidence(
        lease: &DurableJobLease,
        exit_code: i32,
        ownership: Option<&transfer_orchestration::recovery::recovery_owner::RecoveryOwnership>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            !selection_is_pending(lease),
            "selection is pending; terminal acknowledgement refused"
        );
        anyhow::ensure!(
            lease.exit_code.is_none_or(|observed| observed == exit_code),
            "daemon completion contradicts the observed wrapper result; acknowledgement refused"
        );
        if let Some(recovery) = lease.recovery.as_ref()
            && (recovery
                .get("returned")
                .and_then(serde_json::Value::as_i64)
                .is_none()
                || recovery.get("retired").and_then(serde_json::Value::as_bool) != Some(true))
        {
            anyhow::bail!(
                "durable retrieval or source release evidence is incomplete; terminal acknowledgement refused (state stays recoverable)"
            );
        }
        if let Some(recovery) = lease.recovery.as_ref() {
            anyhow::ensure!(
                Self::cancellation_allows_retirement(recovery),
                "worker source cancellation settlement is incomplete; terminal acknowledgement refused"
            );
            anyhow::ensure!(
                recovery.get("returned").and_then(serde_json::Value::as_i64)
                    == Some(i64::from(exit_code)),
                "terminal command result contradicts durable delivery; acknowledgement refused"
            );
        }
        transfer_orchestration::recovery::ensure_local_retirement_complete(lease, ownership)?;
        Ok(())
    }

    /// Call while holding the lease mutex. Advance memory only after both the
    /// file and its directory entry are durable. A post-rename sync failure
    /// leaves disk visibility uncertain and is fatal before any new dispatch.
    fn publish_transition(
        &self,
        lease: &mut DurableJobLease,
        mut next: DurableJobLease,
    ) -> anyhow::Result<()> {
        if let Some(release) = &lease.custody_release {
            // Once payload deletion is authorized, this epoch cannot acquire
            // another recovery obligation or relinquish its final receipt.
            release.validate_for(&next)?;
            anyhow::ensure!(
                next.custody_release.as_ref() == Some(release)
                    && next.identity == lease.identity
                    && next.worker_id == lease.worker_id
                    && next.daemon_socket_path == lease.daemon_socket_path,
                "final custody release cannot be superseded"
            );
        }
        #[cfg(unix)]
        if !lease.terminal_acknowledged
            && next.terminal_acknowledged
            && next.custody_release.is_none()
            && let Some(owner) = self.recovery_ownership.as_deref()
        {
            match transfer_orchestration::recovery::completed_custody_release(
                &next, &self.path, owner,
            ) {
                Ok(Some(release)) if owner.reserve_custody_release() => {
                    next.custody_release = Some(release);
                }
                Ok(_) => {}
                Err(error) => {
                    // Reclamation is optional; an uncertain payload must not
                    // turn a completed command into another execution attempt.
                    tracing::debug!(%error, "retaining completed job recovery custody");
                }
            }
        }
        let bytes = serde_json::to_vec_pretty(&next)?;
        let supersedes_recovery = lease.recovery.is_some() && next.recovery.is_none();
        #[cfg(unix)]
        if let Some(ownership) = &self.recovery_ownership {
            if supersedes_recovery {
                ownership.retain_snapshot(lease)?;
            }
            ownership.publish(&bytes)?;
            *lease = next;
            return Ok(());
        }
        #[cfg(unix)]
        if supersedes_recovery {
            // Loaded observations and older fixtures may not already own the
            // gate. Preserve the same exact current epoch and publish its
            // successor while holding one temporary exclusive owner, never
            // skip custody preservation on this path.
            let ownership =
                transfer_orchestration::recovery::recovery_owner::acquire_gate(&self.path)?;
            ownership.retain_snapshot(lease)?;
            ownership.publish(&bytes)?;
            *lease = next;
            return Ok(());
        }
        #[cfg(not(unix))]
        anyhow::ensure!(
            !supersedes_recovery,
            "cannot supersede recovery custody without descriptor-bound journal snapshots on this platform"
        );
        // A loaded (ownerless) writer still publishes a private journal:
        // recovery refuses one that grants group or other write.
        atomic_write_private(&self.path, &bytes)?;
        // Unix atomic_write already synchronizes and verifies its held parent;
        // reopening the pathname here adds no durability to that publication.
        #[cfg(not(unix))]
        {
            let parent = self
                .path
                .parent()
                .context("lease has no parent directory")?;
            std::fs::File::open(parent)
                .with_context(|| {
                    format!("open lease directory for durability: {}", parent.display())
                })?
                .sync_all()
                .context("sync lease directory before advancing ownership")?;
        }
        *lease = next;
        Ok(())
    }

    // Unix wrappers publish through their journal gate from creation on; a
    // full-snapshot persist remains for other platforms and test fixtures.
    #[cfg(any(not(unix), test))]
    fn persist(&self) -> anyhow::Result<()> {
        #[cfg(unix)]
        if let Some(ownership) = &self.recovery_ownership {
            return self.persist_snapshot(|_, bytes| ownership.publish(bytes));
        }
        self.persist_snapshot(atomic_write_private)
    }

    #[cfg(any(not(unix), test))]
    fn persist_snapshot(
        &self,
        publish: impl FnOnce(&Path, &[u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        // Keep publication inside the same mutex as snapshot serialization.
        // Otherwise a heartbeat can write its older Preparing snapshot after
        // execution admission was durably recorded, enabling unsafe recovery.
        let lease = self
            .lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bytes = serde_json::to_vec_pretty(&*lease)?;
        publish(&self.path, &bytes)
    }
}

/// Only failures known to precede queued ownership may reach autorecovery or
/// local fallback. The typed marker survives anyhow context layers.
fn selection_error_for_recovery(
    error: anyhow::Error,
    lease: &DurableLeaseWriter,
) -> anyhow::Result<anyhow::Error> {
    if error
        .downcast_ref::<daemon_ipc::SelectionOutcomeUnconfirmed>()
        .is_none()
    {
        return Ok(error);
    }
    if let Err(persist_error) = lease.heartbeat("selection_unconfirmed") {
        return Err(error.context(format!(
            "selection remains unconfirmed; could not persist lease phase: {persist_error}"
        )));
    }
    Err(error.context(format!(
        "selection remains unconfirmed for {}; lease retained for inspection or same-identity cancellation; command will not be replayed",
        lease.wrapper_id()
    )))
}

fn durable_lease_path(local_wrapper_id: &str) -> PathBuf {
    default_job_lease_directory().join(format!("{local_wrapper_id}.json"))
}

/// Build the structured incident for a daemon-socket failure (RCH-I010). The
/// `selected_mode` is recorded as `Local` because at detection time the build
/// has not yet been steered; the terminal local-fallback / proof-refusal
/// incident records the final disposition.
fn build_socket_failure_incident(
    kind: SocketFailureKind,
    mismatch: Option<&SocketPathMismatch>,
    project: &str,
    command_fingerprint: &str,
    strict_remote: bool,
    allow_local_fallback: bool,
    now_ms: u64,
) -> IncidentEvent {
    let mut event = IncidentEvent::new(
        IncidentEventType::Selection,
        IncidentReasonCode::DaemonSocketRefused,
        IncidentSource::Hook,
        project,
        command_fingerprint,
        SelectedMode::Local,
        // #114: `compilation.allow_local_fallback = false` forbids the local
        // exit as surely as proof mode does.
        !strict_remote && allow_local_fallback,
        now_ms,
    )
    .with_detail("socket_failure", kind.as_str())
    .with_control(ControlState {
        strict_remote_policy: strict_remote,
        ..ControlState::default()
    });
    if let Some(m) = mismatch {
        event = event
            .with_detail("socket_path_mismatch", "true")
            .with_detail("configured_socket", redact_path(&m.configured))
            .with_detail("canonical_socket", redact_path(&m.canonical))
            .with_detail("canonical_socket_exists", m.canonical_exists.to_string());
    }
    event
}

/// Build the terminal incident after autostart + retry could not restore the
/// daemon: `ProofRefusal` (RCH-I012) when proof mode forbids local fallback,
/// else `LocalFallback` (RCH-I011).
fn build_recovery_terminal_incident(
    strict_remote: bool,
    project: &str,
    command_fingerprint: &str,
    detail_reason: &str,
    now_ms: u64,
) -> IncidentEvent {
    let (reason_code, event_type) = if strict_remote {
        (IncidentReasonCode::ProofRefusal, IncidentEventType::Proof)
    } else {
        (
            IncidentReasonCode::LocalFallback,
            IncidentEventType::Fallback,
        )
    };
    IncidentEvent::new(
        event_type,
        reason_code,
        IncidentSource::Hook,
        project,
        command_fingerprint,
        SelectedMode::Local,
        !strict_remote,
        now_ms,
    )
    .with_detail("reason", detail_reason.to_string())
    .with_control(ControlState {
        strict_remote_policy: strict_remote,
        ..ControlState::default()
    })
}

/// The incident recorded by every terminal local fallback: `LocalFallback`
/// (RCH-I011) when the command runs locally, `ProofRefusal` (RCH-I012) when a
/// remote-required policy refuses it. The fallback reason goes in `details`;
/// the command is recorded only as a secret-redacted fingerprint.
fn build_local_fallback_incident(
    command: &str,
    reason: &str,
    refused: bool,
    now_ms: u64,
    error: Option<&str>,
) -> IncidentEvent {
    let event = build_recovery_terminal_incident(
        refused,
        &extract_project_name(),
        &redact_secrets(command),
        reason,
        now_ms,
    );
    match error {
        Some(error) => event.with_detail("error", bounded_incident_error(error)),
        None => event,
    }
}

/// The error detail for a build whose remote retries ran out. The ledger keeps
/// only the last worker's error, which cannot show where the retries went
/// (bd-qtz55, bd-1tash), so lead with every worker the build was placed on:
/// ahead of the error, the length bound on that detail cannot cut it off.
fn exhausted_retry_error(tried_workers: &[WorkerId], error: Option<&str>) -> Option<String> {
    if tried_workers.is_empty() {
        return error.map(str::to_owned);
    }
    let tried = tried_workers
        .iter()
        .map(WorkerId::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    Some(match error {
        Some(error) => format!("tried workers [{tried}]; {error}"),
        None => format!("tried workers [{tried}]"),
    })
}

/// A lost completion or release acknowledgement belongs with unresolved
/// admitted jobs (RCH-I015). RCH-I001 would claim that nothing ran. Use
/// only the current lease identity and typed evidence, never raw stderr.
/// `phase` is the last phase the attempt reported. In `execute` the command's
/// end was not seen; in `finalize` only the steps after collection were left.
fn unconfirmed_attempt_incident(
    writer: &DurableLeaseWriter,
    project: &str,
    phase: &str,
    error: Option<&anyhow::Error>,
    release_acknowledged: bool,
    now_ms: u64,
) -> Option<IncidentEvent> {
    if release_acknowledged {
        return None;
    }
    let reason = match error {
        Some(error) if is_remote_execution_unconfirmed(error) => "remote_completion_unconfirmed",
        // A failed receipt or pending local retirement does not imply a
        // missing remote completion.
        Some(error) if requires_recovery_before_release(error) => return None,
        _ => "daemon_release_unconfirmed",
    };
    // Copy only the correlation fields. Drop this guard before ledger I/O.
    let lease = writer.lease.lock().unwrap_or_else(|p| p.into_inner());
    let worker = lease.worker_id.as_deref()?;
    let build = lease.identity.remote_build_id?;
    let mut event = IncidentEvent::new(
        IncidentEventType::WorkerLifecycle,
        IncidentReasonCode::QueueAmbiguity,
        IncidentSource::Hook,
        project,
        &lease.command_fingerprint,
        SelectedMode::Remote,
        false,
        now_ms,
    )
    .with_worker_id(worker)
    .with_detail("reason", reason)
    .with_detail("phase", phase)
    .with_detail("build_id", build.to_string())
    .with_detail("local_wrapper_id", &lease.identity.local_wrapper_id)
    .with_control(ControlState {
        strict_remote_policy: lease.strict_remote,
        ..ControlState::default()
    });
    if let Some(phase) = error.and_then(|error| reported_refusal_phase(error, worker)) {
        event = event.with_detail("reported_refusal", phase);
    }
    if let Some(exit) = error.and_then(|error| {
        pending_release_exit(error, worker, build, &lease.identity.local_wrapper_id)
    }) {
        event = event
            .with_detail("reason", "source_release_unconfirmed")
            .with_detail("payload_exit_code", exit.to_string());
    }
    Some(event)
}

/// The incident for a build whose retries ran out because worker admission
/// refused it before launch on the last tried worker (disk RCH-E330 or CPU).
/// That build surfaces the worker's exit code and never falls back to local,
/// so it recorded no incident: the ledger could not show how many builds were
/// lost to fleet-wide reservations (bd-qtz55, bd-1tash, bd-yl5uv). It is
/// RCH-I001, since no tried worker admitted it; nothing ran, here or there.
fn build_exhausted_admission_refusal_incident(
    command: &str,
    refusal: ResourceRefusal,
    exit_code: i32,
    tried_workers: &[WorkerId],
    last_refusal: &str,
    strict_remote: bool,
    now_ms: u64,
) -> IncidentEvent {
    let event = IncidentEvent::new(
        IncidentEventType::Admission,
        IncidentReasonCode::NoAdmissibleWorkers,
        IncidentSource::Hook,
        extract_project_name(),
        redact_secrets(command),
        SelectedMode::Remote,
        false,
        now_ms,
    )
    .with_detail(
        "reason",
        "worker admission refused before launch; remote retries exhausted",
    )
    .with_detail("refusal", refusal.phase())
    .with_detail("exit_code", exit_code.to_string())
    .with_control(ControlState {
        strict_remote_policy: strict_remote,
        ..ControlState::default()
    });
    let event = match refusal.error_code() {
        Some(code) => event.with_detail("error_code", code),
        None => event,
    };
    match exhausted_retry_error(tried_workers, Some(last_refusal)) {
        Some(error) => event.with_detail("error", bounded_incident_error(&error)),
        None => event,
    }
}

/// The incident for a remote-failure local exit refused by
/// `compilation.allow_local_fallback = false` (#114): RCH-I012 with
/// `local_fallback_allowed = false`. The `policy` detail names the config
/// gate, and the strict-remote control flag stays unset because neither proof
/// mode nor `RCH_REQUIRE_REMOTE` was in force.
fn build_disabled_local_fallback_incident(
    command: &str,
    reason: &str,
    now_ms: u64,
    error: Option<&str>,
) -> IncidentEvent {
    build_local_fallback_incident(command, reason, true, now_ms, error)
        .with_detail("policy", "compilation.allow_local_fallback=false")
        .with_control(ControlState::default())
}

/// Secret-redacted, length-bounded error chain for an incident record.
fn bounded_incident_error(error: &str) -> String {
    const MAX_CHARS: usize = 600;
    let redacted = redact_secrets(error);
    match redacted.char_indices().nth(MAX_CHARS) {
        Some((cut, _)) => format!("{}…", &redacted[..cut]),
        None => redacted,
    }
}

/// The incident ledger as `[remediation.incident_ledger]` configures it
/// (path and retention), or the defaults when config cannot load.
pub(crate) fn configured_incident_ledger() -> IncidentLedger {
    let config = crate::config::load_config()
        .map(|config| IncidentLedgerConfig::from(&config.remediation.incident_ledger))
        .unwrap_or_default();
    IncidentLedger::new(config)
}

/// Append `event` to the durable incident ledger, best-effort. Incident logging
/// must never break a build, so a write failure is logged and swallowed. A
/// tracing breadcrumb is always emitted so the incident is visible even when the
/// ledger write fails. The ledger lives off the hot path, so the append cost
/// (one buffered line) does not affect the classification budgets.
fn record_hook_incident(event: &IncidentEvent) {
    // A local fallback (RCH-I011) is already announced by the
    // `[RCH] local (<reason>)` summary and a refusal (RCH-I012) by its critical
    // `remote required; refusing local fallback` line. Every one of them is now
    // recorded, so a WARN here would add multi-line stderr noise to each.
    if matches!(
        event.reason_code,
        IncidentReasonCode::LocalFallback | IncidentReasonCode::ProofRefusal
    ) {
        debug!(
            target: "rch::hook::incident",
            reason_code = %event.reason_code,
            selected_mode = ?event.selected_mode,
            "hook incident recorded",
        );
    } else {
        warn!(
            target: "rch::hook::incident",
            reason_code = %event.reason_code,
            failure_class = event.reason_code.failure_class(),
            selected_mode = ?event.selected_mode,
            local_fallback_allowed = event.local_fallback_allowed,
            "hook incident recorded",
        );
    }
    if let Err(e) = configured_incident_ledger().append(event) {
        // Best-effort by contract. An unwritable state dir (sandbox, unset
        // HOME) would otherwise print this on every fallback and refusal.
        debug!(
            target: "rch::hook::incident",
            error = %e,
            "failed to append incident to ledger (continuing)",
        );
    }
}

pub(crate) fn normalize_repository_relative_path(
    label: &str,
    path: &Path,
) -> anyhow::Result<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!(
                    "{label} must be repository-relative without '..': {}",
                    path.display()
                );
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        anyhow::bail!("{label} must not be empty or the repository root");
    }
    let normalized_label = normalized
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} must be valid UTF-8: {}", path.display()))?;
    if !normalized_label.is_ascii() {
        anyhow::bail!(
            "{label} must contain only ASCII characters to avoid cross-platform filesystem aliases: {}",
            path.display()
        );
    }
    if normalized_label.contains('\\') || normalized_label.chars().any(char::is_control) {
        anyhow::bail!(
            "{label} may not contain backslashes or control characters: {}",
            path.display()
        );
    }
    Ok(normalized)
}

/// Normalize a clean-overlay overlay path (shared rules with result dirs).
fn normalize_clean_overlay_path(path: &Path) -> anyhow::Result<PathBuf> {
    normalize_repository_relative_path("clean-overlay path", path)
}

/// Normalize and dedupe declared job result directories (`rch exec --job
/// --result-dir`, bd-p0yoo). Same repository-relative safety rules as
/// clean-overlay paths: no traversal, no absolute paths, ASCII-only, no
/// backslashes or control characters — these strings are interpolated into
/// remote rsync source specs, so an adversarial value must not be able to
/// escape the synced project tree.
fn validate_job_result_dirs(dirs: Vec<PathBuf>) -> anyhow::Result<Vec<PathBuf>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut validated = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let normalized = normalize_repository_relative_path("--result-dir", &dir)?;
        if seen.insert(normalized.clone()) {
            validated.push(normalized);
        }
    }
    Ok(validated)
}

fn exit_invalid_job_results(command: &str, duration_ms: u64, error: &anyhow::Error) -> ! {
    let reporter = HookReporter::new(OutputVisibility::Summary);
    reporter.summary_critical(&format!("[RCH-E001] {error}"));
    emit_exec_envelope(&ExecResultEnvelope {
        api_version: "1.0",
        command,
        outcome: "collection_error",
        location: "local",
        fallback_reason: None,
        worker_id: None,
        remote_exit_code: None,
        measurements: ExecMeasurements::duration_only(Some(duration_ms)),
        result_dirs: None,
        error_code: Some("RCH-E001"),
        admission: None,
        refusal: None,
    });
    exit_process(2);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CleanBaseTreeEntry {
    mode: u32,
    object_id: String,
    path: PathBuf,
}

fn parse_clean_base_tree(output: &[u8]) -> anyhow::Result<Vec<CleanBaseTreeEntry>> {
    let mut entries = Vec::new();
    for record in output
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
    {
        let Some(tab) = record.iter().position(|byte| *byte == b'\t') else {
            anyhow::bail!("clean-overlay base tree contains a malformed ls-tree record");
        };
        let metadata = std::str::from_utf8(&record[..tab])
            .context("clean-overlay base tree metadata is not UTF-8")?;
        let mut fields = metadata.split_ascii_whitespace();
        let mode = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("clean-overlay base tree record has no mode"))?;
        let object_type = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("clean-overlay base tree record has no object type"))?;
        let object_id = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("clean-overlay base tree record has no object ID"))?;
        if fields.next().is_some() {
            anyhow::bail!("clean-overlay base tree contains unexpected metadata fields");
        }
        if object_id.is_empty() || !object_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            anyhow::bail!("clean-overlay base tree contains an invalid object ID");
        }
        let mode = u32::from_str_radix(mode, 8).context("parse clean-overlay Git tree mode")?;
        if object_type != "blob" && !(mode == 0o160000 && object_type == "commit") {
            anyhow::bail!("clean-overlay base tree contains unsupported object type {object_type}");
        }
        let path = std::str::from_utf8(&record[tab + 1..])
            .context("clean-overlay base contains a non-UTF-8 Git path")?;
        entries.push(CleanBaseTreeEntry {
            mode,
            object_id: object_id.to_owned(),
            path: PathBuf::from(path),
        });
    }
    Ok(entries)
}

fn clean_overlay_path_has_exact_spelling(
    project_root: &Path,
    relative: &Path,
) -> anyhow::Result<bool> {
    let mut parent = project_root.to_path_buf();
    for component in relative.components() {
        let requested = component.as_os_str();
        let mut found = false;
        for entry in std::fs::read_dir(&parent)
            .with_context(|| format!("read clean-overlay path parent {}", parent.display()))?
        {
            if entry?.file_name() == requested {
                found = true;
                break;
            }
        }
        if !found {
            return Ok(false);
        }
        parent.push(requested);
    }
    Ok(true)
}

fn validate_clean_overlay_live_path(project_root: &Path, relative: &Path) -> anyhow::Result<()> {
    if !clean_overlay_path_has_exact_spelling(project_root, relative)? {
        anyhow::bail!(
            "clean-overlay path spelling does not exactly match the filesystem entry: {}",
            relative.display()
        );
    }
    let mut absolute = project_root.to_path_buf();
    for component in relative.components() {
        absolute.push(component.as_os_str());
        let metadata = std::fs::symlink_metadata(&absolute).with_context(|| {
            format!(
                "clean-overlay live input is missing and was not an admitted deletion: {}",
                relative.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            anyhow::bail!(
                "clean-overlay overlays do not support symlinks: {}",
                relative.display()
            );
        }
    }
    Ok(())
}

/// Prove absence without following a symlink or treating a case-only rename as
/// a deletion. The first missing component also identifies removed directories
/// inside a selected directory overlay.
fn clean_overlay_missing_prefix(
    project_root: &Path,
    relative: &Path,
) -> anyhow::Result<Option<PathBuf>> {
    let mut parent = project_root.to_path_buf();
    let mut prefix = PathBuf::new();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let requested = component.as_os_str();
        prefix.push(requested);
        let mut exact = false;
        let mut alias = false;
        for entry in std::fs::read_dir(&parent)
            .with_context(|| format!("read clean-overlay path parent {}", parent.display()))?
        {
            let name = entry?.file_name();
            exact |= name == requested;
            alias |= name
                .to_string_lossy()
                .eq_ignore_ascii_case(&requested.to_string_lossy());
        }
        if !exact {
            anyhow::ensure!(
                !alias,
                "clean-overlay path spelling does not exactly match the filesystem entry; case-only overlays are unsupported: {}",
                relative.display()
            );
            return Ok(Some(prefix));
        }
        parent.push(requested);
        let metadata = std::fs::symlink_metadata(&parent)
            .with_context(|| format!("inspect clean-overlay path {}", relative.display()))?;
        anyhow::ensure!(
            !metadata.file_type().is_symlink(),
            "clean-overlay overlays do not support symlinks: {}",
            relative.display()
        );
        anyhow::ensure!(
            components.peek().is_none() || metadata.is_dir(),
            "clean-overlay parent changes a base directory into a file: {}",
            prefix.display()
        );
    }
    Ok(None)
}

fn validate_clean_overlay_against_base(
    project_root: &Path,
    overlay_paths: &[PathBuf],
    base_entries: &[CleanBaseTreeEntry],
) -> anyhow::Result<Vec<PathBuf>> {
    let mut deletions = BTreeSet::new();
    for overlay in overlay_paths {
        let overlay_label = overlay
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("clean-overlay path must be valid UTF-8"))?;
        let overlay_components = overlay_label.split('/').collect::<Vec<_>>();
        for entry in base_entries {
            let base_label = entry
                .path
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("clean-overlay base path must be valid UTF-8"))?;
            let base_components = base_label.split('/').collect::<Vec<_>>();
            for (base, selected) in base_components.iter().zip(&overlay_components) {
                if base == selected {
                    continue;
                }
                if base.eq_ignore_ascii_case(selected) {
                    anyhow::bail!(
                        "clean-overlay path {} aliases differently spelled base path {}; case-only overlays are unsupported",
                        overlay.display(),
                        entry.path.display()
                    );
                }
                break;
            }
        }
        let overlay_prefix = format!("{overlay_label}/");
        let exact = base_entries
            .iter()
            .find(|entry| entry.path == overlay.as_path());
        let descendants = base_entries
            .iter()
            .filter(|entry| {
                entry
                    .path
                    .to_str()
                    .is_some_and(|path| path.starts_with(&overlay_prefix))
            })
            .collect::<Vec<_>>();

        if clean_overlay_missing_prefix(project_root, overlay)?.is_some() {
            anyhow::ensure!(
                exact.is_some_and(|entry| matches!(entry.mode, 0o100644 | 0o100755))
                    || (exact.is_none()
                        && !descendants.is_empty()
                        && descendants
                            .iter()
                            .all(|entry| matches!(entry.mode, 0o100644 | 0o100755))),
                "missing clean-overlay path must select a tracked regular file or directory of regular files in the base: {}",
                overlay.display()
            );
            // A selected file does not grant authority over its absent parent
            // or over unselected siblings within that directory.
            deletions.insert(overlay.clone());
            anyhow::ensure!(
                deletions.len() <= crate::transfer::MAX_CLEAN_OVERLAY_DELETIONS,
                "clean-overlay deletion inventory exceeds its admission bound"
            );
            continue;
        }
        let metadata = std::fs::symlink_metadata(project_root.join(overlay))
            .with_context(|| format!("inspect clean-overlay path {}", overlay.display()))?;
        if metadata.is_dir() {
            if exact.is_some() {
                anyhow::bail!(
                    "clean-overlay path changes a base file into a directory, which is unsupported: {}",
                    overlay.display()
                );
            }
            for entry in descendants {
                if let Some(missing) = clean_overlay_missing_prefix(project_root, &entry.path)? {
                    anyhow::ensure!(
                        matches!(entry.mode, 0o100644 | 0o100755),
                        "clean-overlay deletion cannot remove a base symlink or submodule: {}",
                        entry.path.display()
                    );
                    anyhow::ensure!(
                        missing.starts_with(overlay) && missing != *overlay,
                        "clean-overlay selected directory disappeared during admission"
                    );
                    // All base descendants are visited, so a removed subtree
                    // containing a symlink cannot hide behind a regular file.
                    deletions.insert(missing);
                    anyhow::ensure!(
                        deletions.len() <= crate::transfer::MAX_CLEAN_OVERLAY_DELETIONS,
                        "clean-overlay deletion inventory exceeds its admission bound"
                    );
                    continue;
                }
                let local = std::fs::symlink_metadata(project_root.join(&entry.path))
                    .with_context(|| {
                        format!("inspect base path under overlay {}", entry.path.display())
                    })?;
                let base_is_symlink = entry.mode == 0o120000;
                if base_is_symlink != local.file_type().is_symlink()
                    || (!base_is_symlink && !local.is_file())
                {
                    anyhow::bail!(
                        "clean-overlay directory changes the type of base path {}, which is unsupported",
                        entry.path.display()
                    );
                }
            }
        } else {
            if !descendants.is_empty() {
                anyhow::bail!(
                    "clean-overlay path changes a base directory into a file, which is unsupported: {}",
                    overlay.display()
                );
            }
            if let Some(entry) = exact {
                let base_is_symlink = entry.mode == 0o120000;
                if base_is_symlink != metadata.file_type().is_symlink()
                    || (!base_is_symlink && !metadata.is_file())
                {
                    anyhow::bail!(
                        "clean-overlay path changes the type of a base path, which is unsupported: {}",
                        overlay.display()
                    );
                }
            }
        }
    }
    let mut minimal = BTreeSet::new();
    for deletion in deletions {
        normalize_clean_overlay_path(&deletion)?;
        if !deletion
            .ancestors()
            .skip(1)
            .any(|parent| minimal.contains(parent))
        {
            minimal.insert(deletion);
        }
    }
    Ok(minimal.into_iter().collect())
}

fn hash_clean_overlay_path(
    project_root: &Path,
    relative: &Path,
    deletions: &[PathBuf],
    hasher: &mut blake3::Hasher,
) -> anyhow::Result<()> {
    let relative_label = relative.to_str().ok_or_else(|| {
        anyhow::anyhow!(
            "clean-overlay directory contains a non-UTF-8 path: {}",
            relative.display()
        )
    })?;
    if !relative_label.is_ascii() {
        anyhow::bail!(
            "clean-overlay paths must contain only ASCII characters to avoid cross-platform filesystem aliases: {}",
            relative.display()
        );
    }
    if relative_label.contains('\\') || relative_label.chars().any(char::is_control) {
        anyhow::bail!(
            "clean-overlay paths may not contain backslashes or control characters: {}",
            relative.display()
        );
    }
    if relative.components().any(|component| {
        component
            .as_os_str()
            .to_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(".git"))
    }) {
        anyhow::bail!(
            "clean-overlay paths may not contain Git metadata: {}",
            relative.display()
        );
    }
    let absolute = project_root.join(relative);
    let metadata = std::fs::symlink_metadata(&absolute)
        .with_context(|| format!("inspect clean-overlay input {}", relative.display()))?;
    hasher.update(&(relative_label.len() as u64).to_le_bytes());
    hasher.update(relative_label.as_bytes());
    hasher.update(&(metadata.permissions().mode() & 0o7777).to_le_bytes());

    if metadata.file_type().is_symlink() {
        anyhow::bail!(
            "clean-overlay overlays do not support symlinks: {}",
            relative.display()
        );
    } else if metadata.is_dir() {
        hasher.update(b"directory\0");
        let mut children = std::fs::read_dir(&absolute)
            .with_context(|| format!("read clean-overlay directory {}", relative.display()))?
            .map(|entry| entry.map(|entry| relative.join(entry.file_name())))
            .collect::<Result<Vec<_>, _>>()?;
        children.sort();
        if children.is_empty() && !deletions.iter().any(|path| path.starts_with(relative)) {
            anyhow::bail!(
                "clean-overlay overlays do not support empty directories: {}",
                relative.display()
            );
        }
        for child in children {
            hash_clean_overlay_path(project_root, &child, deletions, hasher)?;
        }
    } else if metadata.is_file() {
        hasher.update(b"file\0");
        hasher.update(&metadata.len().to_le_bytes());
        let mut file = std::fs::File::open(&absolute)
            .with_context(|| format!("open clean-overlay input {}", relative.display()))?;
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = file
                .read(&mut buffer)
                .with_context(|| format!("read clean-overlay input {}", relative.display()))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
    } else {
        anyhow::bail!(
            "clean-overlay path has unsupported file type: {}",
            relative.display()
        );
    }
    Ok(())
}

fn clean_overlay_fingerprint(
    project_root: &Path,
    overlay_paths: &[PathBuf],
    deletions: &[PathBuf],
) -> anyhow::Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rch-clean-overlay-input-v1\0");
    for path in overlay_paths {
        if crate::transfer::clean_overlay_path_is_deleted(deletions, path) {
            continue;
        }
        validate_clean_overlay_live_path(project_root, path)?;
        hash_clean_overlay_path(project_root, path, deletions, &mut hasher)?;
        validate_clean_overlay_live_path(project_root, path)?;
    }
    let overlay = hasher.finalize().to_hex().to_string();
    if deletions.is_empty() {
        return Ok(overlay);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rch-clean-overlay-deletions-v1\0");
    hasher.update(overlay.as_bytes());
    for deletion in deletions {
        anyhow::ensure!(
            clean_overlay_missing_prefix(project_root, deletion)?.is_some(),
            "clean-overlay deleted input reappeared after admission: {}",
            deletion.display()
        );
        let bytes = deletion.as_os_str().as_encoded_bytes();
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn clean_overlay_selected_fingerprint(
    project_root: &Path,
    overlay_paths: &[PathBuf],
    deletions: &[PathBuf],
    submodules: &[CleanOverlaySubmodule],
) -> anyhow::Result<String> {
    let overlay = clean_overlay_fingerprint(project_root, overlay_paths, deletions)?;
    if submodules.is_empty() {
        return Ok(overlay);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rch-clean-overlay-submodules-v1\0");
    for bytes in
        std::iter::once(overlay.as_bytes()).chain(submodules.iter().flat_map(|submodule| {
            [
                submodule.path.as_os_str().as_encoded_bytes(),
                submodule.base_commit.as_bytes(),
                submodule.tree_object.as_bytes(),
            ]
        }))
    {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// An empty/uninitialized gitlink directory makes `git -C` discover its parent
/// repository. Require its own worktree and reject aliasing before reading any
/// object, otherwise the selected pin could be resolved in the wrong database.
async fn clean_overlay_submodule_root(project_root: &Path, path: &Path) -> anyhow::Result<PathBuf> {
    validate_clean_overlay_live_path(project_root, path).with_context(|| {
        format!(
            "clean-overlay submodule {} must be initialized at its selected path",
            path.display()
        )
    })?;
    let root = project_root.join(path);
    let toplevel = git_output(&root, &["rev-parse", "--show-toplevel"])
        .await
        .with_context(|| format!("inspect initialized submodule {}", path.display()))?;
    anyhow::ensure!(
        std::fs::canonicalize(&root)? == std::fs::canonicalize(&toplevel)?,
        "clean-overlay submodule {} is not initialized as its own Git worktree",
        path.display()
    );
    Ok(root)
}

/// Traverse gitlinks from selected objects, never from the working index or a
/// submodule's current HEAD. No fetch/update is performed: missing pins refuse
/// admission, while dirty and newer checkouts remain completely untouched.
async fn select_clean_overlay_submodules(
    project_root: &Path,
    base_entries: &[CleanBaseTreeEntry],
) -> anyhow::Result<Vec<CleanOverlaySubmodule>> {
    let mut pending = Vec::new();
    queue_clean_overlay_submodules(base_entries, Path::new(""), 1, 0, &mut pending)?;
    let mut selected = Vec::new();
    let mut prefixes = std::collections::BTreeMap::new();
    while let Some((path, base_commit, depth)) = pending.pop() {
        let path = normalize_clean_overlay_path(&path)?;
        anyhow::ensure!(
            !path.components().any(|component| component
                .as_os_str()
                .to_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(".git"))),
            "clean-overlay submodule path contains Git metadata: {}",
            path.display()
        );
        let mut prefix = PathBuf::new();
        for component in path.components() {
            prefix.push(component.as_os_str());
            if let Some(existing) = prefixes.insert(
                prefix.to_string_lossy().to_ascii_lowercase(),
                prefix.clone(),
            ) {
                anyhow::ensure!(
                    existing == prefix,
                    "clean-overlay submodules have case-aliased paths: {} and {}",
                    existing.display(),
                    prefix.display()
                );
            }
        }
        let root = clean_overlay_submodule_root(project_root, &path).await?;
        let commit = git_output(
            &root,
            &["rev-parse", "--verify", &format!("{base_commit}^{{commit}}")],
        )
        .await
        .with_context(|| {
            format!(
                "clean-overlay submodule {} is missing pinned commit {base_commit}; initialize/fetch it before execution",
                path.display()
            )
        })?;
        anyhow::ensure!(
            commit == base_commit,
            "submodule pin did not resolve exactly"
        );
        validate_clean_overlay_archive_attributes(&root, &base_commit).await?;
        let tree_object = git_output(
            &root,
            &["rev-parse", "--verify", &format!("{base_commit}^{{tree}}")],
        )
        .await?;
        let tree =
            git_output_bytes(&root, &["ls-tree", "-rz", "--full-tree", &base_commit]).await?;
        queue_clean_overlay_submodules(
            &parse_clean_base_tree(&tree)?,
            &path,
            depth + 1,
            selected.len() + 1,
            &mut pending,
        )?;
        selected.push(CleanOverlaySubmodule {
            path,
            base_commit,
            tree_object,
        });
    }
    selected.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(selected)
}

const MAX_CLEAN_OVERLAY_SUBMODULES: usize = 1_024;
const MAX_CLEAN_OVERLAY_SUBMODULE_DEPTH: usize = 32;

fn queue_clean_overlay_submodules(
    entries: &[CleanBaseTreeEntry],
    prefix: &Path,
    depth: usize,
    selected_count: usize,
    pending: &mut Vec<(PathBuf, String, usize)>,
) -> anyhow::Result<()> {
    for entry in entries.iter().filter(|entry| entry.mode == 0o160000) {
        anyhow::ensure!(
            depth <= MAX_CLEAN_OVERLAY_SUBMODULE_DEPTH
                && selected_count + pending.len() < MAX_CLEAN_OVERLAY_SUBMODULES,
            "clean-overlay submodule inventory exceeds the limit of {} repositories or {} nested submodules",
            MAX_CLEAN_OVERLAY_SUBMODULES,
            MAX_CLEAN_OVERLAY_SUBMODULE_DEPTH
        );
        pending.push((prefix.join(&entry.path), entry.object_id.clone(), depth));
    }
    Ok(())
}

async fn git_output_bytes(project_root: &Path, args: &[&str]) -> anyhow::Result<Vec<u8>> {
    let mut command = Command::new("git");
    configure_clean_git_command(&mut command);
    let output = command
        .current_dir(project_root)
        .args(args)
        .output()
        .await
        .with_context(|| format!("failed to run git in {}", project_root.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(output.stdout)
}

async fn git_output(project_root: &Path, args: &[&str]) -> anyhow::Result<String> {
    Ok(
        String::from_utf8(git_output_bytes(project_root, args).await?)
            .context("git returned non-UTF-8 output")?
            .trim()
            .to_string(),
    )
}

// Match source_fidelity's 8 GiB bound without a smaller per-manifest limit.
const MAX_CLEAN_OVERLAY_GIT_BLOB_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const CLEAN_OVERLAY_GIT_BATCH_TIMEOUT: Duration = Duration::from_secs(180);

/// Validate ordinary --batch framing and exact object identities; preserve raw bytes.
async fn read_git_blob_batch<R>(
    stdout: R,
    object_ids: &[String],
    max_bytes: u64,
) -> anyhow::Result<std::collections::BTreeMap<String, Vec<u8>>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stdout);
    let mut blobs = std::collections::BTreeMap::new();
    let mut remaining = max_bytes;
    for object_id in object_ids {
        // Bound the header before reading any declared payload.
        let mut header = Vec::with_capacity(128);
        loop {
            let byte = reader
                .read_u8()
                .await
                .with_context(|| format!("read Git batch header for {object_id}"))?;
            anyhow::ensure!(header.len() < 128, "oversized Git batch header");
            if byte == b'\n' {
                break;
            }
            header.push(byte);
        }
        let header = std::str::from_utf8(&header).context("non-UTF-8 Git batch header")?;
        let mut fields = header.split(' ');
        anyhow::ensure!(
            fields.next() == Some(object_id.as_str()) && fields.next() == Some("blob"),
            "Git batch did not return requested blob {object_id}: {header:?}"
        );
        let declared = fields.next().context("Git batch blob has no byte length")?;
        let size = declared
            .parse::<u64>()
            .context("invalid Git batch blob byte length")?;
        anyhow::ensure!(
            fields.next().is_none() && declared == size.to_string(),
            "noncanonical Git batch header: {header:?}"
        );
        anyhow::ensure!(
            size <= remaining,
            "selected Git blobs exceed the {max_bytes}-byte source-content bound"
        );
        usize::try_from(size).context("Git batch blob does not fit address space")?;
        let mut bytes = Vec::new();
        // Allocate only as bytes arrive, never from an untrusted declaration.
        (&mut reader)
            .take(size)
            .read_to_end(&mut bytes)
            .await
            .with_context(|| format!("read Git batch blob {object_id}"))?;
        anyhow::ensure!(
            bytes.len() as u64 == size,
            "truncated Git batch blob {object_id}"
        );
        anyhow::ensure!(
            reader
                .read_u8()
                .await
                .context("read Git batch blob delimiter")?
                == b'\n',
            "invalid Git batch blob delimiter"
        );
        remaining -= size;
        anyhow::ensure!(
            blobs.insert(object_id.clone(), bytes).is_none(),
            "duplicate requested Git batch blob"
        );
    }
    let mut extra = [0_u8; 1];
    anyhow::ensure!(
        reader.read(&mut extra).await? == 0,
        "unexpected trailing Git batch output"
    );
    Ok(blobs)
}

/// Batch pinned ls-tree object IDs within one repository and selection phase.
async fn git_blob_batch(
    project_root: &Path,
    object_ids: &[String],
) -> anyhow::Result<std::collections::BTreeMap<String, Vec<u8>>> {
    for object_id in object_ids {
        anyhow::ensure!(
            matches!(object_id.len(), 40 | 64)
                && object_id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "Git batch request must be a full canonical hexadecimal object ID"
        );
    }
    let object_ids = object_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if object_ids.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }
    let mut command = Command::new("git");
    configure_clean_git_command(&mut command);
    let mut child = command
        .current_dir(project_root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("start pinned Git blob batch in {}", project_root.display()))?;
    let mut stdin =
        tokio::io::BufWriter::new(child.stdin.take().context("Git batch stdin is not piped")?);
    let stdout = child
        .stdout
        .take()
        .context("Git batch stdout is not piped")?;
    let stderr = child
        .stderr
        .take()
        .context("Git batch stderr is not piped")?;
    let result = timeout(CLEAN_OVERLAY_GIT_BATCH_TIMEOUT, async {
        // Drain both outputs while writing to avoid pipe-buffer deadlocks.
        let (_, blobs, stderr, status) = tokio::try_join!(
            async {
                for object_id in &object_ids {
                    stdin.write_all(object_id.as_bytes()).await?;
                    stdin.write_all(b"\n").await?;
                }
                stdin.shutdown().await?;
                drop(stdin);
                Ok::<_, anyhow::Error>(())
            },
            read_git_blob_batch(stdout, &object_ids, MAX_CLEAN_OVERLAY_GIT_BLOB_BYTES),
            async {
                crate::transfer::read_bounded_output_stream(stderr, 64 * 1024)
                    .await
                    .context("read bounded Git batch diagnostics")
            },
            async { child.wait().await.context("wait for Git blob batch") },
        )?;
        anyhow::ensure!(
            status.success(),
            "Git blob batch failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        );
        Ok::<_, anyhow::Error>(blobs)
    })
    .await;
    let error = match result {
        Ok(Ok(blobs)) => return Ok(blobs),
        Ok(Err(error)) => error.context("read selected pinned Git blobs"),
        Err(error) => anyhow::Error::new(error).context("pinned Git blob batch timed out"),
    };
    // Pipe futures are dropped; reap this exact child. Cancellation kills on drop.
    let _ = child.kill().await;
    let _ = child.wait().await;
    Err(error)
}

fn git_archive_attributes_require_refusal(contents: &str) -> bool {
    // Git parses attribute lines as C strings. A NUL can terminate an active
    // attribute name before suffix bytes that this text scanner would retain,
    // e.g. `export-ignore\0hidden`. Refuse binary attribute input rather than
    // accepting an archive whose selected paths or bytes Git may transform.
    if contents.contains('\0') {
        return true;
    }
    contents.lines().any(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        line.split_ascii_whitespace().skip(1).any(|token| {
            let name = token
                .trim_start_matches(['-', '!'])
                .split_once('=')
                .map_or(token.trim_start_matches(['-', '!']), |(name, _)| name);
            matches!(name, "export-ignore" | "export-subst")
        })
    })
}

async fn validate_clean_overlay_archive_attributes(
    project_root: &Path,
    commit: &str,
) -> anyhow::Result<()> {
    let tree = git_output_bytes(project_root, &["ls-tree", "-rz", "--full-tree", commit]).await?;
    // Parse the complete inventory, retaining the existing non-UTF-8-path
    // refusal even when the offending path is not an attributes file.
    let attributes = parse_clean_base_tree(&tree)?
        .into_iter()
        .filter(|entry| {
            entry
                .path
                .file_name()
                .is_some_and(|name| name == ".gitattributes")
        })
        .collect::<Vec<_>>();
    let object_ids = attributes
        .iter()
        .map(|entry| entry.object_id.clone())
        .collect::<Vec<_>>();
    let blobs = git_blob_batch(project_root, &object_ids).await?;
    for entry in attributes {
        let path = entry.path.display();
        let contents = std::str::from_utf8(
            blobs
                .get(&entry.object_id)
                .context("selected attributes blob is missing")?,
        )
        .with_context(|| format!("{path} in clean-overlay base is not UTF-8"))?;
        if git_archive_attributes_require_refusal(contents) {
            anyhow::bail!(
                "clean-overlay base has NUL bytes or export-ignore/export-subst in {path}; refusing a non-checkout-equivalent Git archive"
            );
        }
    }

    let info_attributes = git_output(
        project_root,
        &["rev-parse", "--git-path", "info/attributes"],
    )
    .await?;
    let info_attributes = if Path::new(&info_attributes).is_absolute() {
        PathBuf::from(info_attributes)
    } else {
        project_root.join(info_attributes)
    };
    match std::fs::read_to_string(&info_attributes) {
        Ok(contents) if git_archive_attributes_require_refusal(&contents) => {
            anyhow::bail!(
                "clean-overlay repository info/attributes has NUL bytes or export-ignore/export-subst; refusing a non-checkout-equivalent Git archive"
            );
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "read clean-overlay repository attributes {}",
                    info_attributes.display()
                )
            });
        }
    }
    Ok(())
}

#[cfg(test)]
async fn git_show_optional(
    project_root: &Path,
    commit: &str,
    relative: &str,
) -> anyhow::Result<Option<String>> {
    let object = format!("{commit}:{relative}");
    let mut command = Command::new("git");
    configure_clean_git_command(&mut command);
    let output = command
        .current_dir(project_root)
        .args(["show", "--no-ext-diff", &object])
        .output()
        .await
        .with_context(|| format!("read {relative} from clean-overlay base {commit}"))?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8(output.stdout).with_context(
        || format!("{relative} in clean-overlay base is not UTF-8"),
    )?))
}

fn is_selected_cargo_metadata(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        name == "Cargo.toml" || name == "rust-toolchain" || name == "rust-toolchain.toml"
    }) || (path
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == ".cargo")
        && path
            .file_name()
            .is_some_and(|name| name == "config" || name == "config.toml"))
}

/// Inventory only the immutable base and explicitly selected overlays. Never
/// discover dependency manifests by walking the ambient working tree.
async fn selected_clean_overlay_cargo_tree(
    project_root: &Path,
    spec: &CleanOverlaySpec,
    retain_cargo_metadata: bool,
) -> anyhow::Result<
    std::collections::BTreeMap<PathBuf, rch_common::cargo_path_deps::SelectedCargoEntry>,
> {
    use rch_common::cargo_path_deps::{SelectedCargoEntry, SelectedCargoPathResolver};
    use std::collections::BTreeMap;

    fn add_overlay(
        root: &Path,
        relative: &Path,
        deletions: &[PathBuf],
        entries: &mut BTreeMap<PathBuf, SelectedCargoEntry>,
    ) -> anyhow::Result<()> {
        if crate::transfer::clean_overlay_path_is_deleted(deletions, relative) {
            return Ok(());
        }
        let metadata = std::fs::symlink_metadata(root.join(relative))?;
        if metadata.file_type().is_symlink() {
            anyhow::bail!(
                "clean-overlay selected path became a symlink: {}",
                relative.display()
            );
        }
        if metadata.is_dir() {
            for child in std::fs::read_dir(root.join(relative))? {
                add_overlay(root, &relative.join(child?.file_name()), deletions, entries)?;
            }
        } else if metadata.is_file() {
            entries.insert(relative.to_path_buf(), SelectedCargoEntry::File(None));
        } else {
            anyhow::bail!(
                "unsupported clean-overlay source entry: {}",
                relative.display()
            );
        }
        Ok(())
    }

    spec.verify_overlay_unchanged()?;
    let mut entries = BTreeMap::new();
    let mut base_objects = BTreeMap::new();
    let repositories = std::iter::once((Path::new(""), spec.base_commit())).chain(
        spec.submodules
            .iter()
            .map(|submodule| (submodule.path.as_path(), submodule.base_commit.as_str())),
    );
    for (prefix, commit) in repositories {
        let root = if prefix.as_os_str().is_empty() {
            project_root.to_path_buf()
        } else {
            clean_overlay_submodule_root(project_root, prefix).await?
        };
        let tree = git_output_bytes(&root, &["ls-tree", "-rz", "--full-tree", commit]).await?;
        let tree = parse_clean_base_tree(&tree)?;
        let symlink_ids = tree
            .iter()
            .filter(|entry| entry.mode == 0o120000)
            .map(|entry| entry.object_id.clone())
            .collect::<Vec<_>>();
        let symlinks = git_blob_batch(&root, &symlink_ids).await?;
        for entry in tree {
            let path = prefix.join(&entry.path);
            if spec.is_deleted(&path) {
                continue;
            }
            if entry.mode == 0o160000 {
                anyhow::ensure!(
                    spec.submodules.iter().any(|submodule| {
                        submodule.path == path && submodule.base_commit == entry.object_id
                    }),
                    "selected Git tree contains an unbound submodule: {}",
                    path.display()
                );
                continue;
            }
            let selected = match entry.mode {
                0o100644 | 0o100755 => SelectedCargoEntry::File(None),
                0o120000 => SelectedCargoEntry::Symlink(
                    String::from_utf8(
                        symlinks
                            .get(&entry.object_id)
                            .context("selected symlink blob is missing")?
                            .clone(),
                    )
                    .with_context(|| format!("non-UTF-8 selected symlink {}", path.display()))?,
                ),
                _ => anyhow::bail!("unsupported selected Git mode for {}", path.display()),
            };
            anyhow::ensure!(
                entries.insert(path.clone(), selected).is_none(),
                "overlapping selected submodule inventory: {}",
                path.display()
            );
            base_objects.insert(path, (root.clone(), entry.object_id));
        }
    }
    for overlay in spec.overlay_paths() {
        if !spec.is_deleted(overlay) {
            add_overlay(
                spec.overlay_root(),
                overlay,
                &spec.overlay_deletions,
                &mut entries,
            )?;
        }
    }
    if !retain_cargo_metadata {
        spec.verify_overlay_unchanged()?;
        return Ok(entries);
    }
    let metadata_paths = {
        let resolver = SelectedCargoPathResolver::new(&entries)?;
        let mut paths: Vec<_> = entries
            .keys()
            .filter(|path| is_selected_cargo_metadata(path))
            .cloned()
            .collect();
        for (path, entry) in &entries {
            if path.file_name().is_some_and(|name| name == ".cargo")
                && matches!(entry, SelectedCargoEntry::Symlink(_))
            {
                for name in ["config", "config.toml"] {
                    let candidate = path.join(name);
                    if resolver.resolve(&candidate).is_ok() {
                        paths.push(candidate);
                    }
                }
            }
        }
        paths
            .iter()
            .map(|path| resolver.resolve(path))
            .collect::<Result<Vec<_>, _>>()?
    };
    let mut selected_objects: BTreeMap<PathBuf, BTreeMap<String, BTreeSet<PathBuf>>> =
        BTreeMap::new();
    for target in metadata_paths {
        if spec
            .overlay_paths()
            .iter()
            .any(|overlay| target.starts_with(overlay))
        {
            let bytes = std::fs::read(spec.overlay_root().join(&target))
                .with_context(|| format!("read selected Cargo metadata {}", target.display()))?;
            entries.insert(
                target,
                SelectedCargoEntry::File(String::from_utf8(bytes).ok()),
            );
        } else {
            let (root, object_id) = base_objects.get(&target).ok_or_else(|| {
                anyhow::anyhow!(
                    "selected Cargo metadata has no base object: {}",
                    target.display()
                )
            })?;
            selected_objects
                .entry(root.clone())
                .or_default()
                .entry(object_id.clone())
                .or_default()
                .insert(target);
        }
    }
    // Resolve metadata symlinks only after the complete selected namespace is
    // known. A Cargo.toml or .cargo/config link may target an arbitrary blob
    // name in another selected repository; paths alone cannot select this batch.
    for (root, objects) in selected_objects {
        let object_ids = objects.keys().cloned().collect::<Vec<_>>();
        let mut blobs = git_blob_batch(&root, &object_ids).await?;
        for (object_id, mut targets) in objects {
            let bytes = blobs
                .remove(&object_id)
                .context("selected Cargo metadata blob is missing")?;
            // Unreferenced Cargo.toml files may be arbitrary fixture bytes.
            // Reachable manifests and all selected configs still require text
            // when the inventory-only semantic traversal admits them. Consume
            // each unique blob without duplicating its potentially large bytes;
            // only distinct selected paths sharing one object require clones.
            let text = String::from_utf8(bytes).ok();
            let last = targets
                .pop_last()
                .context("selected metadata blob has no path")?;
            for target in targets {
                entries.insert(target, SelectedCargoEntry::File(text.clone()));
            }
            entries.insert(last, SelectedCargoEntry::File(text));
        }
    }
    spec.verify_overlay_unchanged()?;
    Ok(entries)
}

/// Combine the selected repositories in their actual remote layout. Source
/// containment is a property of this complete inventory, not of one archive:
/// explicitly selected sibling roots may refer to one another through symlinks.
async fn selected_clean_overlay_source_tree(
    project_root: &Path,
    spec: &CleanOverlaySpec,
    retain_cargo_metadata: bool,
) -> anyhow::Result<
    std::collections::BTreeMap<PathBuf, rch_common::cargo_path_deps::SelectedCargoEntry>,
> {
    let primary_directory = spec.primary_directory.as_deref().unwrap_or(Path::new(""));
    let mut entries = selected_clean_overlay_cargo_tree(project_root, spec, retain_cargo_metadata)
        .await?
        .into_iter()
        .map(|(path, entry)| (primary_directory.join(path), entry))
        .collect::<std::collections::BTreeMap<_, _>>();
    for (root, selected) in &spec.dependencies {
        let directory = root
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("missing dependency directory"))?;
        for (path, entry) in
            selected_clean_overlay_cargo_tree(root, selected, retain_cargo_metadata).await?
        {
            anyhow::ensure!(
                entries
                    .insert(Path::new(directory).join(path), entry)
                    .is_none(),
                "overlapping selected dependency inventory"
            );
        }
    }
    Ok(entries)
}

async fn validate_clean_overlay_cargo_sources(
    project_root: &Path,
    spec: &CleanOverlaySpec,
    command: &str,
) -> anyhow::Result<()> {
    use rch_common::cargo_path_deps::{
        SelectedCargoEntry, validate_selected_cargo_config_at, validate_selected_cargo_path,
        validate_selected_cargo_tree_at,
    };

    let primary_directory = spec.primary_directory.as_deref().unwrap_or(Path::new(""));
    let entries = selected_clean_overlay_source_tree(project_root, spec, true).await?;
    let invocation_directory = primary_directory.join(&spec.invocation_directory);
    let mut primary_manifest = None;
    let mut manifest_selected = false;
    let mut inline_configs = Vec::new();
    let (tokens, cargo_index) = cargo_target_dir::managed_clean_overlay_cargo_tokens(command)?;
    // Changing cwd also changes Cargo's configuration search. Until that
    // search is represented in the selected-source plan, do not guess.
    for token in &tokens[..cargo_index] {
        if token == "-C" || token == "--chdir" || token.starts_with("--chdir=") {
            anyhow::bail!("clean-overlay Cargo source validation does not support wrapper chdir");
        }
    }
    let mut index = cargo_index + 1;
    while let Some(token) = tokens.get(index) {
        if token == "--" {
            break;
        }
        if token.starts_with("-C") {
            anyhow::bail!("clean-overlay Cargo source validation does not support Cargo -C");
        }
        let value = if token == "--manifest-path" || token == "--config" {
            index += 1;
            Some(
                tokens
                    .get(index)
                    .ok_or_else(|| anyhow::anyhow!("missing {token} value"))?
                    .as_str(),
            )
        } else {
            token
                .strip_prefix("--manifest-path=")
                .or_else(|| token.strip_prefix("--config="))
        };
        if let Some(value) = value {
            if token.starts_with("--manifest-path") {
                anyhow::ensure!(
                    Path::new(value)
                        .file_name()
                        .is_some_and(|name| name == "Cargo.toml"),
                    "clean-overlay --manifest-path must select a Cargo.toml manifest"
                );
                anyhow::ensure!(
                    !Path::new(value).is_absolute(),
                    "absolute manifest path is not selected"
                );
                let path =
                    validate_selected_cargo_path(&entries, &invocation_directory.join(value))?;
                anyhow::ensure!(
                    matches!(entries.get(&path), Some(SelectedCargoEntry::File(Some(_)))),
                    "Cargo manifest argument is not selected Cargo metadata: {}",
                    path.display()
                );
                anyhow::ensure!(
                    !manifest_selected,
                    "multiple Cargo manifest selectors are not admitted"
                );
                manifest_selected = true;
                // Retain the selected logical manifest location. The common
                // validator refuses file aliases whose Cargo-relative source
                // base would differ from the resolved metadata location.
                primary_manifest = Some(invocation_directory.join(value));
            } else {
                // Inline TOML is parsed by the same dependency-path validator.
                // File-based --config needs an explicit selected-file mapping;
                // never read it from the ambient controller or worker tree.
                let _: toml::Value = toml::from_str(value).context(
                    "clean-overlay supports inline TOML --config only; config files are not admitted",
                )?;
                inline_configs.push(value);
            }
        }
        index += 1;
    }
    let primary_manifest = match primary_manifest {
        Some(path) => path,
        None => {
            selected_clean_overlay_manifest(&entries, &invocation_directory, primary_directory)?
        }
    };
    validate_selected_cargo_tree_at(&entries, &primary_manifest)?;
    for value in inline_configs {
        validate_selected_cargo_config_at(
            &entries,
            &primary_manifest,
            &invocation_directory,
            value,
        )?;
    }
    spec.verify_overlay_unchanged()?;
    Ok(())
}

/// Match Cargo's upward manifest search within the selected primary Git root.
/// A dirty or untracked nearer manifest cannot alter this search.
fn selected_clean_overlay_manifest(
    entries: &std::collections::BTreeMap<PathBuf, rch_common::cargo_path_deps::SelectedCargoEntry>,
    invocation_directory: &Path,
    repository_directory: &Path,
) -> anyhow::Result<PathBuf> {
    for directory in invocation_directory.ancestors() {
        anyhow::ensure!(
            directory.starts_with(repository_directory),
            "clean-overlay Cargo manifest search escaped the selected Git root"
        );
        let candidate = directory.join("Cargo.toml");
        if entries.contains_key(&candidate) {
            return Ok(candidate);
        }
        if directory == repository_directory {
            break;
        }
    }
    anyhow::bail!(
        "no selected Cargo.toml in invocation directory {} or its selected ancestors",
        invocation_directory.display()
    )
}

async fn detect_clean_overlay_toolchain(
    project_root: &Path,
    spec: &CleanOverlaySpec,
) -> anyhow::Result<Option<ToolchainInfo>> {
    use rch_common::cargo_path_deps::{SelectedCargoEntry, validate_selected_cargo_path};

    let entries = selected_clean_overlay_cargo_tree(project_root, spec, true).await?;
    for directory in spec.invocation_directory.ancestors() {
        for name in ["rust-toolchain", "rust-toolchain.toml"] {
            let path = directory.join(name);
            if !entries.contains_key(&path) {
                continue;
            }
            let resolved = validate_selected_cargo_path(&entries, &path)?;
            anyhow::ensure!(
                resolved == path,
                "selected toolchain file may not be a symlink: {}",
                path.display()
            );
            let Some(SelectedCargoEntry::File(Some(contents))) = entries.get(&path) else {
                anyhow::bail!("selected toolchain file is not UTF-8: {}", path.display());
            };
            if let Ok(document) = toml::from_str::<toml::Value>(contents)
                && let Some(channel) = document
                    .get("toolchain")
                    .and_then(|toolchain| toolchain.get("channel"))
                    .and_then(toml::Value::as_str)
            {
                return Ok(Some(parse_channel_string(channel)?));
            }
            anyhow::ensure!(
                name != "rust-toolchain.toml",
                "selected rust-toolchain.toml has no valid toolchain.channel: {}",
                path.display()
            );
            let channel = contents.trim();
            anyhow::ensure!(!channel.is_empty(), "selected rust-toolchain is empty");
            return Ok(Some(parse_channel_string(channel)?));
        }
    }

    // The selected source names no toolchain. The caller then asks Rustup for a
    // clean checkout; a rust-toolchain file that only lies in the worktree must
    // not influence the clean run.
    Ok(None)
}

async fn prepare_clean_overlay_spec(
    project_root: &Path,
    base: Option<String>,
    clean_overlay: bool,
    overlay_paths: Vec<PathBuf>,
    no_overlay: bool,
) -> anyhow::Result<Option<CleanOverlaySpec>> {
    if !clean_overlay {
        if base.is_some() || !overlay_paths.is_empty() || no_overlay {
            anyhow::bail!("--base, --overlay-path, and --no-overlay require --clean-overlay");
        }
        return Ok(None);
    }

    let base = base.ok_or_else(|| anyhow::anyhow!("--clean-overlay requires --base <COMMIT>"))?;
    if base.trim().is_empty() || base.chars().any(char::is_control) {
        anyhow::bail!("--base must be a non-empty Git revision without control characters");
    }
    if no_overlay == !overlay_paths.is_empty() {
        anyhow::bail!(
            "--clean-overlay requires exactly one of --no-overlay or at least one --overlay-path"
        );
    }

    let git_toplevel = git_output(project_root, &["rev-parse", "--show-toplevel"]).await?;
    let git_toplevel = std::fs::canonicalize(&git_toplevel)
        .with_context(|| format!("canonicalize Git toplevel {git_toplevel}"))?;
    let canonical_invocation_root = std::fs::canonicalize(project_root)
        .with_context(|| format!("canonicalize project root {}", project_root.display()))?;
    let relative_invocation = canonical_invocation_root
        .strip_prefix(&git_toplevel)
        .context("clean-overlay invocation is outside its Git toplevel")?;
    let invocation_directory = if relative_invocation.as_os_str().is_empty() {
        PathBuf::new()
    } else {
        let relative = normalize_repository_relative_path(
            "clean-overlay invocation directory",
            relative_invocation,
        )?;
        anyhow::ensure!(
            !relative.to_string_lossy().ends_with(' '),
            "clean-overlay invocation directory may not end in whitespace"
        );
        relative
    };
    let canonical_project_root = git_toplevel;

    let commit_expression = format!("{base}^{{commit}}");
    let base_commit = git_output(
        &canonical_project_root,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &commit_expression,
        ],
    )
    .await?;
    if base_commit.is_empty() || !base_commit.chars().all(|ch| ch.is_ascii_hexdigit()) {
        anyhow::bail!("--base did not resolve to a hexadecimal commit object ID");
    }
    validate_clean_overlay_archive_attributes(&canonical_project_root, &base_commit).await?;
    let tree_object = git_output(
        &canonical_project_root,
        &["rev-parse", "--verify", &format!("{base_commit}^{{tree}}")],
    )
    .await?;
    let base_tree = git_output_bytes(
        &canonical_project_root,
        &["ls-tree", "-rz", "--full-tree", &base_commit],
    )
    .await?;
    let base_entries = parse_clean_base_tree(&base_tree)?;
    let submodules =
        select_clean_overlay_submodules(&canonical_project_root, &base_entries).await?;

    let mut normalized_paths = BTreeSet::new();
    for path in overlay_paths {
        let normalized = normalize_clean_overlay_path(&path)?;
        if normalized.components().any(|component| {
            component
                .as_os_str()
                .to_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(".git"))
        }) {
            anyhow::bail!(
                "clean-overlay paths may not contain Git metadata: {}",
                normalized.display()
            );
        }
        if let Some(submodule) = submodules.iter().find(|submodule| {
            normalized.starts_with(&submodule.path) || submodule.path.starts_with(&normalized)
        }) {
            anyhow::bail!(
                "clean-overlay path {} overlaps pinned submodule {}; submodule overlays are unsupported",
                normalized.display(),
                submodule.path.display()
            );
        }
        normalized_paths.insert(normalized);
    }

    let overlay_paths = normalized_paths.into_iter().collect::<Vec<_>>();
    let overlay_deletions = validate_clean_overlay_against_base(
        &canonical_project_root,
        &overlay_paths,
        &base_entries,
    )?;
    let overlay_copy = if overlay_paths.is_empty() {
        None
    } else {
        let present = overlay_paths
            .iter()
            .filter(|path| {
                !crate::transfer::clean_overlay_path_is_deleted(&overlay_deletions, path)
            })
            .cloned()
            .collect::<Vec<_>>();
        let copy = overlay_copy::OverlayCopy::capture(&canonical_project_root, &present)?;
        // A file that vanished between the two steps would come back from the
        // base commit instead of staying deleted.
        anyhow::ensure!(
            validate_clean_overlay_against_base(copy.root(), &overlay_paths, &base_entries)?
                == overlay_deletions,
            "clean-overlay files changed while they were copied; run the command again"
        );
        Some(copy)
    };
    let overlay_fingerprint = clean_overlay_selected_fingerprint(
        overlay_copy
            .as_ref()
            .map_or(&*canonical_project_root, overlay_copy::OverlayCopy::root),
        &overlay_paths,
        &overlay_deletions,
        &submodules,
    )?;
    validate_clean_overlay_invocation_directory(
        &canonical_project_root,
        &invocation_directory,
        &base_entries,
        &overlay_paths,
    )?;

    Ok(Some(CleanOverlaySpec {
        repository_root: canonical_project_root,
        invocation_directory,
        base_commit,
        tree_object,
        overlay_paths,
        overlay_deletions,
        overlay_fingerprint,
        overlay_copy,
        submodules,
        dependencies: Vec::new(),
        primary_directory: None,
    }))
}

/// The command's cwd must exist in the selected snapshot, with the same exact
/// directory spelling. An unselected local directory or a selected symlink
/// cannot silently redirect execution into different source bytes.
fn validate_clean_overlay_invocation_directory(
    repository_root: &Path,
    relative: &Path,
    base_entries: &[CleanBaseTreeEntry],
    overlays: &[PathBuf],
) -> anyhow::Result<()> {
    if relative.as_os_str().is_empty() {
        return Ok(());
    }
    anyhow::ensure!(
        !relative.components().any(|component| component
            .as_os_str()
            .to_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(".git"))),
        "clean-overlay invocation may not enter Git metadata"
    );
    validate_clean_overlay_live_path(repository_root, relative)?;
    anyhow::ensure!(
        repository_root.join(relative).is_dir(),
        "clean-overlay invocation must be a directory"
    );
    for entry in base_entries {
        anyhow::ensure!(
            !relative.starts_with(&entry.path),
            "clean-overlay invocation directory crosses a selected file or symlink: {}",
            entry.path.display()
        );
        for (selected, requested) in entry.path.components().zip(relative.components()) {
            if selected == requested {
                continue;
            }
            anyhow::ensure!(
                !selected
                    .as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&requested.as_os_str().to_string_lossy()),
                "clean-overlay invocation aliases differently spelled selected path: {}",
                entry.path.display()
            );
            break;
        }
    }
    anyhow::ensure!(
        base_entries
            .iter()
            .any(|entry| entry.path.starts_with(relative))
            || overlays
                .iter()
                .any(|overlay| { overlay.starts_with(relative) || relative.starts_with(overlay) }),
        "clean-overlay invocation directory is absent from the selected base and overlays: {}",
        relative.display()
    );
    Ok(())
}

/// Bind every external repository explicitly; never infer a sibling revision
/// from ambient working-tree bytes. The first supported layout is sibling Git
/// roots, materialized together under one leased container.
async fn bind_clean_overlay_dependencies(
    invocation_root: &Path,
    spec: &mut CleanOverlaySpec,
    bindings: &[String],
) -> anyhow::Result<()> {
    if bindings.is_empty() {
        return Ok(());
    }
    let invocation_root = std::fs::canonicalize(invocation_root)?;
    anyhow::ensure!(
        invocation_root == spec.invocation_root(),
        "clean-overlay invocation directory changed before dependency selection"
    );
    let primary = &spec.repository_root;
    let parent = primary
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing primary parent"))?;
    let primary_name = normalize_clean_overlay_path(Path::new(
        primary
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("missing primary directory name"))?,
    ))?;
    let mut roots = BTreeSet::new();
    let mut names = BTreeSet::from([primary_name.to_string_lossy().to_ascii_lowercase()]);
    for binding in bindings {
        let (path, revision) = binding
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--dependency-base requires PATH=REV"))?;
        anyhow::ensure!(
            !path.is_empty() && !revision.is_empty(),
            "empty dependency path or revision"
        );
        let root = std::fs::canonicalize(invocation_root.join(path))
            .with_context(|| format!("resolve selected dependency root {path}"))?;
        anyhow::ensure!(
            &root != primary && root.parent() == Some(parent),
            "--dependency-base currently requires sibling Git roots: {}",
            root.display()
        );
        let name = normalize_clean_overlay_path(Path::new(
            root.file_name()
                .ok_or_else(|| anyhow::anyhow!("missing dependency directory name"))?,
        ))?;
        anyhow::ensure!(
            names.insert(name.to_string_lossy().to_ascii_lowercase()),
            "ambiguous dependency directory"
        );
        anyhow::ensure!(
            roots.insert(root.clone()),
            "duplicate dependency binding: {}",
            root.display()
        );
        let selected = prepare_clean_overlay_spec(&root, Some(revision.into()), true, vec![], true)
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing dependency selection"))?;
        spec.dependencies.push((root, selected));
    }
    spec.dependencies.sort_by(|a, b| a.0.cmp(&b.0));
    spec.primary_directory = Some(primary_name);
    Ok(())
}

fn is_clean_overlay_cargo_fmt_check(command_parts: &[String]) -> bool {
    let mut parts = command_parts.iter();
    let Some(program) = parts.next() else {
        return false;
    };
    if Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        != Some("cargo")
    {
        return false;
    }
    let Some(mut subcommand) = parts.next() else {
        return false;
    };
    if subcommand.starts_with('+') {
        let Some(next) = parts.next() else {
            return false;
        };
        subcommand = next;
    }
    subcommand == "fmt" && parts.any(|part| part == "--check")
}

fn is_isolated_source_cargo_fmt_check(
    clean_overlay: bool,
    source_content_receipt: bool,
    command_parts: &[String],
) -> bool {
    (clean_overlay || source_content_receipt) && is_clean_overlay_cargo_fmt_check(command_parts)
}

/// Execute the command passed directly to `rch exec` or rewritten by the hook.
/// The synchronous hook can return before the remote build runs.
#[allow(clippy::too_many_arguments)] // Pipeline wiring favors explicit params
pub async fn run_exec(
    base: Option<String>,
    dependency_bases: Vec<String>,
    clean_overlay: bool,
    overlay_paths: Vec<PathBuf>,
    no_overlay: bool,
    source_content_receipt: bool,
    sync_only: bool,
    job: bool,
    result_dirs: Vec<PathBuf>,
    result_digests: Vec<PathBuf>,
    result_dest: Option<PathBuf>,
    fresh_result_dirs: bool,
    required_tools: Vec<String>,
    exact_worker: Option<WorkerId>,
    caller_requires_remote: bool,
    command_parts: Vec<String>,
    out_ctx: &std::sync::Arc<crate::ui::context::OutputContext>,
) -> anyhow::Result<()> {
    let exec_start = std::time::Instant::now();
    let corpus_start = rabs_recorder::Boundary::now();
    // bd-uoh4x: machine consumers (`--json` / `--format`) get a result
    // envelope on stdout at every terminal path. Remote command output keeps
    // streaming to stderr, so stdout stays envelope-only.
    set_machine_output(out_ctx);
    let command = join_exec_command(&command_parts);
    if command.is_empty() {
        anyhow::bail!("No command provided to exec");
    }
    anyhow::ensure!(
        !sync_only
            || (!job
                && result_dirs.is_empty()
                && result_dest.is_none()
                && !fresh_result_dirs
                && !clean_overlay
                && !source_content_receipt
                && base.is_none()
                && dependency_bases.is_empty()
                && overlay_paths.is_empty()
                && !no_overlay),
        "--sync-only requires ordinary working-tree sources and conflicts with jobs, result collection, clean overlays, and source-content receipts"
    );
    let unsupported_form = shell_operator_refusal(&command_parts)
        .map(|message| ("shell operator in a single argument", message))
        .or_else(|| {
            shell_wrapped_cargo_command(&command_parts).then(|| {
                (
                    "shell-wrapped cargo command",
                    "refusing shell-wrapped cargo command: RCH cannot safely synchronize its artifacts; invoke `rch exec -- cargo ...` directly"
                        .to_string(),
                )
            })
        });
    if let Some((reason, message)) = unsupported_form {
        let reporter = HookReporter::new(OutputVisibility::Summary);
        let refusal = ExecRefusal::new(RefusalSource::Classification);
        reporter.summary_critical(&format!(
            "[{}] {message}",
            ErrorCode::BuildUnknownCommand.code_string()
        ));
        emit_exec_envelope(&ExecResultEnvelope {
            api_version: "1.0",
            command: &command,
            outcome: "refused",
            location: "local",
            fallback_reason: Some(reason),
            worker_id: None,
            remote_exit_code: None,
            measurements: ExecMeasurements::default().finish(exec_start.elapsed()),
            result_dirs: None,
            error_code: refusal.error_code().as_deref(),
            admission: None,
            refusal: Some(refusal),
        });
        exit_process(EXIT_BUILD_ERROR);
    }
    // A clean-overlay request can never fall back to the ambient local tree,
    // even if the caller omitted RCH_REQUIRE_REMOTE. Doing so would silently
    // defeat the entire peer-dirt exclusion guarantee.
    // Opt-in through the canonical Cargo shim without modifying its installed
    // body. Hook protocol and machine envelopes keep their stdout contracts.
    let cargo_json_stdout =
        std::env::var("RCH_CARGO_JSON_STDOUT").is_ok_and(|value| env_flag_enabled(&value));
    if cargo_json_stdout {
        anyhow::ensure!(
            !out_ctx.is_json() && !job && !sync_only,
            "RCH_CARGO_JSON_STDOUT conflicts with machine envelopes, arbitrary jobs, and --sync-only"
        );
        let classified = classify_command(&command);
        anyhow::ensure!(
            cargo_output_contract::CargoOutputCapture::for_caller_json(classified.kind, &command)
                .is_some(),
            "RCH_CARGO_JSON_STDOUT requires cargo build --bin/--example or --lib with -p PACKAGE, cargo test --no-run --test, or cargo bench --no-run --bench with literal named targets and an explicit JSON message format"
        );
        artifact_patterns::cargo_bins::caller_packages(classified.kind, &command)?;
    }
    let exact_worker_requested = exact_worker.is_some();
    // `--require-remote` (#123) is the per-call RCH_REQUIRE_REMOTE=1. Being
    // an explicit argument rather than an inherited env value (the shim bakes
    // RCH_REQUIRE_REMOTE=1 into every agent), it also outranks config local
    // policy below, as `--worker` does.
    let caller_requires_remote =
        caller_requires_remote || inline_remote_program(&command).is_some();
    let caller_requires_remote = caller_requires_remote
        || clean_overlay
        || source_content_receipt
        || sync_only
        || cargo_json_stdout
        || exact_worker_requested
        || result_dest.is_some()
        || !result_digests.is_empty()
        || fresh_result_dirs
        || !required_tools.is_empty();
    let require_remote = exec_requires_remote() || caller_requires_remote;

    // Job admission (`rch exec --job`, bd-bu3fb) bypasses the compilation
    // classifier. The hook can delegate this mode only through an explicitly
    // enabled, validated jobs.rules match; the default remains compilation-only.

    // Declared job result directories (bd-p0yoo) are validated up front so an
    // unsafe path fails before any worker selection or transfer happens.
    let (result_dirs, result_destination) = match (|| -> anyhow::Result<_> {
        if !result_digests.is_empty() {
            anyhow::ensure!(
                job && !sync_only && !clean_overlay && !source_content_receipt && out_ctx.is_json(),
                "--result-digest requires --job with JSON or TOON output"
            );
            anyhow::ensure!(
                !rch_common::mock::is_mock_enabled(),
                "--result-digest requires guarded remote publication"
            );
            result_inspection::validate_digest_request(&result_dirs, &result_digests)?;
        }
        let dirs = validate_job_result_dirs(result_dirs)?;
        if fresh_result_dirs {
            anyhow::ensure!(
                job && !clean_overlay && !source_content_receipt,
                "--fresh-result-dirs requires an ordinary working-tree --job"
            );
            fresh_job_results::validate_directories(&dirs)?;
            rch_common::admit_preflight::validate_fresh_result_command(&command)
                .map_err(anyhow::Error::msg)?;
        }
        anyhow::ensure!(
            result_dest.is_none() || (job && !dirs.is_empty()),
            "--result-dest requires --job and at least one --result-dir"
        );
        let destination = result_dest
            .as_deref()
            .map(transfer_orchestration::recovery::JobResultDestination::resolve)
            .transpose()?;
        if let Some(destination) = destination.as_ref() {
            destination.verify_separate_from(&std::env::current_dir()?)?;
            destination.verify_separate_from(&default_job_lease_directory())?;
            for (index, directory) in dirs.iter().enumerate() {
                anyhow::ensure!(
                    dirs[..index].iter().all(|prior| {
                        !directory.starts_with(prior) && !prior.starts_with(directory)
                    }),
                    "mapped result directories must not overlap"
                );
            }
        }
        Ok((dirs, destination))
    })() {
        Ok(validated) => validated,
        Err(error) => {
            exit_invalid_job_results(&command, exec_start.elapsed().as_millis() as u64, &error)
        }
    };
    if fresh_result_dirs
        && let Err(error) =
            fresh_job_results::validate_local_sources(&std::env::current_dir()?, &result_dirs).await
    {
        exit_invalid_job_results(&command, exec_start.elapsed().as_millis() as u64, &error);
    }
    // rchd records the classification time sent with this command's admission
    // as its compilation decision latency (bd-bjk4l). A job skips
    // classification and sends none; so does a clean-overlay fmt check, which
    // classifies as a non-compilation command.
    let (classification, classification_elapsed) = if job {
        let classification = Classification::compilation(
            CompilationKind::Job,
            1.0,
            "explicit `rch exec --job` admission",
        );
        (classification, None)
    } else {
        let classify_start = Instant::now();
        let classification = classify_command(&command);
        let elapsed = classify_start.elapsed();
        let measured = classification.is_compilation.then_some(elapsed);
        (classification, measured)
    };
    let classification_us = classification_elapsed.map(reported_classification_us);
    let clean_overlay_fmt_check =
        is_isolated_source_cargo_fmt_check(clean_overlay, source_content_receipt, &command_parts);
    if !classification.is_compilation && !clean_overlay_fmt_check {
        // This should not normally happen because the hook only rewrites
        // compilations. Preserve the ordinary local behavior, but honor
        // RCH_REQUIRE_REMOTE for explicit `rch exec` invocations.
        warn!("exec called with non-compilation command: {}", command);
        let reporter = HookReporter::new(OutputVisibility::Summary);
        if require_remote {
            // Scripts have repeated such a command for hours: say what was
            // read, and that asking again changes nothing.
            reporter.summary_critical(&format!(
                "[RCH] {}; the same command will be refused every time",
                classification.reason
            ));
        }
        exit_with_local_fallback_recording(
            &command,
            &reporter,
            "non-compilation command",
            require_remote,
            Some(&classification.reason),
            ExecRefusal::new(RefusalSource::Classification),
        );
    }

    let mut config = match load_config() {
        Ok(cfg) => cfg,
        // A request for verification must never silently turn into a local build.
        Err(e) if crate::config::is_artifact_verification_error(&e) => exit_with_local_fallback(
            &command,
            &HookReporter::new(OutputVisibility::Summary),
            &e.to_string(),
            true,
            RefusalSource::Configuration,
        ),
        Err(e) => {
            warn!("Failed to load config: {}, running locally", e);
            let reporter = HookReporter::new(OutputVisibility::Summary);
            exit_with_local_fallback(
                &command,
                &reporter,
                "config unavailable",
                require_remote,
                RefusalSource::Configuration,
            );
        }
    };
    // Before anything reads the topology: a project outside the canonical
    // root is mirrored off-root rather than compiled here.
    if let Ok(cwd) = std::env::current_dir() {
        crate::config::adopt_automatic_off_root(&mut config, &cwd);
    }

    // A project's `[jobs] required_tools` is a statement that its jobs cannot
    // run without those tools, so it ADDS to `--require-tool` rather than being
    // replaced by it. Job mode only: a project-wide requirement that silently
    // narrowed every ordinary build's worker pool would be a surprising way to
    // lose the fleet. Duplicates collapse so the daemon sees each name once.
    let required_tools = {
        let mut tools = required_tools;
        if job {
            for tool in &config.jobs.required_tools {
                let tool = tool.trim();
                if !tool.is_empty() && !tools.iter().any(|existing| existing == tool) {
                    tools.push(tool.to_string());
                }
            }
        }
        tools
    };
    let required_tools_requested = !required_tools.is_empty();
    let require_remote = require_remote || required_tools_requested;

    // Issue #55: honor the same config knobs the hook honors, so
    // `general.force_local` / `general.enabled` / `execution.allowlist` mean the
    // same thing whether a build arrives via the hook, the cargo shim, or an
    // explicit `rch exec`. Explicit config outranks the shim's baked
    // RCH_REQUIRE_REMOTE=1, but never a mode whose guarantee cannot be met by
    // a local run (clean overlay, source-content receipt).
    let caller_requires_remote = caller_requires_remote || required_tools_requested;
    if let Some(policy) = command_local_policy(&config, &classification, caller_requires_remote) {
        let reporter = HookReporter::new(config.output.visibility);
        let reason = policy.reason();
        let refuse_local = local_fallback_forbidden(
            Some(policy),
            caller_requires_remote,
            require_remote || role_requires_remote(config.general.role),
        );
        if policy.overrides_require_remote() && require_remote && !refuse_local {
            warn!("RCH_REQUIRE_REMOTE is set but config says {reason}; running locally per config");
        }
        if !refuse_local {
            reporter.summary(&format!("[RCH] local ({reason})"));
        }
        exit_with_local_fallback(
            &command,
            &reporter,
            &reason,
            refuse_local,
            RefusalSource::Policy,
        );
    }

    // bd-wywsj: a dispatcher box defaults offloadable builds to
    // fail-closed + queue — box policy, not a per-call env. Explicit
    // env (even RCH_REQUIRE_REMOTE=0) remains the per-call override.
    let require_remote = require_remote || role_requires_remote(config.general.role);
    if role_requires_remote(config.general.role) {
        info!("role=dispatcher: offloadable build defaults to fail-closed + queue");
    }

    let reporter = HookReporter::new(config.output.visibility)
        .with_cargo_json_stdout(cargo_json_stdout)
        .with_program_stdout(!machine_output() && !requests_cargo_json(&command));

    // Build path topology policy from loaded config so that any normalization
    // warnings reference the configured roots rather than compiled-in defaults.
    let topology_policy = config.path_topology.to_policy();
    let materialized_source = clean_overlay || source_content_receipt;
    let mut source_mode = daemon_ipc::SourceMode {
        isolated: materialized_source || topology_policy.is_off_root(),
        cold_budget_only: materialized_source,
        no_toolchain_file: false,
    };
    let source_topology = rch_common::SourceTopology::for_worker_namespace(
        &topology_policy,
        source_mode.isolated,
        &config.transfer.remote_base,
    )
    .map_err(anyhow::Error::msg)?;

    // bd-raobv: transfer cannot mirror a project outside the canonical root.
    // Decide that before a worker slot is reserved, with a reason an operator
    // can act on, and record it like every other fallback. A mode that forbids
    // local execution refuses instead.
    if let Ok(cwd) = std::env::current_dir()
        && let Some(reason) = project_topology_local_reason(&topology_policy, &cwd)
    {
        let refuse_local = require_remote || clean_overlay || source_content_receipt;
        if !refuse_local {
            reporter.summary(&format!("[RCH] local ({reason})"));
        }
        exit_with_local_fallback_recording(
            &command,
            &reporter,
            &reason,
            refuse_local,
            None,
            ExecRefusal::new(RefusalSource::ProjectTopology),
        );
    }

    // Extract project name honoring configured path topology.
    let project = extract_project_name_with_policy(&topology_policy);

    // bd-2spi4: the speed gate may place a build locally only when the
    // caller and configuration permit it. Resolved strict admission (including
    // the canonical shim and dispatcher default) remains remote-only even
    // when local speed measurements are enabled.
    let caller_force_remote = std::env::var("RCH_FORCE_REMOTE")
        .is_ok_and(|value| env_flag_enabled(&value))
        || config.general.force_remote
        || require_remote;
    if let Some((reason, _local_slot)) = speed_gate::evaluate(
        &config,
        &project,
        speed_gate::SpeedGateInputs {
            local_slots: config.compilation.local_slots,
            kind: classification.kind,
            job,
            strict_remote_mode: clean_overlay
                || source_content_receipt
                || sync_only
                || cargo_json_stdout
                || exact_worker_requested
                || required_tools_requested,
            caller_force_remote,
        },
    ) {
        // `_local_slot` stays held until this process exits with the build.
        reporter.summary(&format!("[RCH] local ({reason})"));
        exit_with_local_run(
            &command,
            &reporter,
            &reason,
            caller_force_remote,
            None,
            Some(LocalRunTiming {
                project: &project,
                kind: classification.kind,
            }),
            ExecRefusal::new(RefusalSource::Policy),
        );
    }

    // Layer 0 pack (bd-bqu38): resolve knob env pairs once; empty unless the
    // `[layer0]` section enables the pack.
    let layer0_env = layer0_env_for_lane(
        &config.layer0,
        clean_overlay || source_content_receipt,
        std::env::current_dir().ok().as_deref(),
    );

    // Estimate cores needed
    let estimated_cores =
        estimate_cores_for_command(classification.kind, &command, &config.compilation);
    // Only a job sized by the configured default may be capped at a smaller
    // explicitly requested worker; a stated job count never is (bd-8csrs).
    let core_request = daemon_ipc::CoreRequest {
        cores: estimated_cores,
        job_default: classification.kind == Some(CompilationKind::Job)
            && command_parsing::job_estimate_is_default(&command),
    };
    // Detect toolchain — ONLY for Rust kinds.
    //
    // `detect_toolchain` returns the ambient rustup toolchain (e.g. from
    // rust-toolchain.toml, or the active default). Attaching it to a NON-Rust
    // request is actively harmful: rchd runs a per-worker toolchain preflight, and
    // a worker that does not happen to have that exact nightly installed fails it
    // and is excluded as a HARD preflight failure. With every worker excluded the
    // build falls back to LOCAL — so a `go build` on a box whose rustup default is
    // `nightly-2026-07-11` would silently keep running on the orchestrator, which
    // is precisely the bug this feature exists to fix. Go/TS/Bun/Nix builds need no
    // rustup toolchain, so send none.
    let project_root = std::env::current_dir().ok();
    let mut clean_overlay_spec = prepare_clean_overlay_spec(
        project_root.as_deref().unwrap_or_else(|| Path::new(".")),
        base,
        clean_overlay,
        overlay_paths,
        no_overlay,
    )
    .await?;
    if !dependency_bases.is_empty() {
        anyhow::ensure!(
            clean_overlay_fmt_check
                || classify_command(&command)
                    .kind
                    .is_some_and(|kind| kind.command_base() == "cargo"),
            "--dependency-base requires a directly classified Cargo command"
        );
        let spec = clean_overlay_spec
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("--dependency-base requires --clean-overlay"))?;
        bind_clean_overlay_dependencies(
            project_root.as_deref().unwrap_or_else(|| Path::new(".")),
            spec,
            &dependency_bases,
        )
        .await?;
    }
    if let Some(destination) = result_destination.as_ref() {
        // Ordinary jobs also transfer enclosing Cargo workspace metadata,
        // including an explicit package.workspace outside the invocation tree.
        // Validate with the transfer planner before creating a lease or asking
        // the daemon to select a worker; cwd alone is not the source boundary.
        let validation = (|| -> anyhow::Result<()> {
            let normalized = normalize_project_path_with_policy(
                project_root.as_deref().unwrap_or_else(|| Path::new(".")),
                &topology_policy,
            )?;
            let primary = normalized.canonical_path().to_path_buf();
            // This check consumes only local roots, not the remote identity.
            let plan = dependency_closure::build_sync_closure_plan(
                std::slice::from_ref(&primary),
                &primary,
                "",
                &topology_policy,
            );
            destination.verify_source_roots(plan.iter().map(|entry| entry.local_root.as_path()))
        })();
        if let Err(error) = validation {
            exit_invalid_job_results(&command, exec_start.elapsed().as_millis() as u64, &error);
        }
    }
    // Issue #63: `--job` bypasses classification (kind = Job), so the request
    // used to carry NO toolchain even for a delegated `cargo clippy` — and the
    // daemon's clippy component gate then fail-closed EVERY worker as
    // `capability_missing:rustup_component:<unknown>:clippy` and the build
    // silently ran locally. Derive the toolchain for Rust-shaped job commands
    // exactly like the classified rail does.
    let required_runtime = if clean_overlay_fmt_check {
        RequiredRuntime::Rust
    } else if job {
        required_runtime_for_job(&command)
    } else {
        required_runtime_for_kind(classification.kind)
    };
    let toolchain = resolve_command_toolchain(
        &command,
        required_runtime,
        project_root.as_deref(),
        clean_overlay_spec.as_ref(),
    )
    .await?;
    // A toolchain file in the selected source always gives a name or an error.
    source_mode.no_toolchain_file = toolchain.is_none()
        && clean_overlay_spec.is_some()
        && matches!(
            rch_common::rustup_toolchain_from_command(&command),
            Ok(None)
        );
    let forwarded_cargo_target_dir = resolve_forwarded_cargo_target_dir(
        classification.kind,
        project_root.as_deref().unwrap_or_else(|| Path::new(".")),
        &reporter,
        Some(&command_parts),
    );
    let remote_command = rewrite_cargo_target_dir_command_for_remote(
        &command,
        Some(&command_parts),
        forwarded_cargo_target_dir.as_ref(),
        &reporter,
    );
    let remote_command = bind_cargo_profile_command(
        &remote_command,
        &config.environment,
        &layer0_env,
        std::env::vars_os()
            .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?))),
    );
    let selection_project = if clean_overlay_spec.is_none() && clean_overlay_fmt_check {
        selection_project_for_source_content_fmt_check(&project, uuid::Uuid::new_v4())
    } else {
        let reuse = forwarded_cargo_target_dir.is_some()
            && config.remediation.pooled_target.pooling_enabled
            && !cargo_target_dir::target_reuse_disabled();
        let pool = clean_overlay_spec
            .as_ref()
            .and_then(|spec| clean_overlay_pool(spec, toolchain.as_ref(), &remote_command, reuse));
        selection_project_for_execution(
            &project,
            clean_overlay_spec.as_ref(),
            uuid::Uuid::new_v4(),
            pool.as_deref(),
        )
    };
    let mut unsent_settings = if sync_only {
        Vec::new()
    } else {
        unsent_build_settings(
            &remote_command,
            classification.kind,
            &config.environment.allowlist,
            |name| std::env::var_os(name).is_some(),
        )
    };

    let command_priority = command_priority_from_env(&reporter);
    let wait_for_worker = queue_when_busy_enabled();
    let remote_only = remote_failure_local_policy(
        strict_remote_for_exhausted_admission(require_remote, job),
        config.compilation.allow_local_fallback,
    ) != RemoteFailureLocalPolicy::RunLocal;
    let worker_wait = daemon_ipc::WorkerWait {
        wait: wait_for_worker,
        remote_only,
        waited: Duration::ZERO,
        asks_again: false,
    };
    // A CLI pin is a singleton admission constraint, never the environment /
    // project preference union. Every retry keeps this same allowed set.
    let preferred_workers =
        exec_worker_preferences(exact_worker, command_parsing::preferred_workers);
    let durable_lease = DurableLeaseWriter::create(
        &command,
        require_remote,
        config.self_healing.hook_starts_daemon,
    )?;
    let wrapper_id = durable_lease.wrapper_id();
    if !sync_only {
        crate::command_ledger::start(&wrapper_id, &project);
    }

    config.general.socket_path =
        durable_lease.bind_daemon_socket(Path::new(&config.general.socket_path))?;

    let mut admission_start = Instant::now();
    // A daemon restart closes admission for its drain window. Wait for it
    // (bounded) instead of failing every build that arrives meanwhile.
    if await_restart_admission(
        &config.general.socket_path,
        false,
        &durable_lease,
        &reporter,
    )
    .await?
        == RestartAdmissionWait::StillClosed
    {
        durable_lease.confirm_failed_before_admission()?;
        return Err(anyhow::anyhow!(
            "remote build admission could not be verified open before the wait expired; inspect `rch daemon admission status --json` for maintenance ownership, recovery deadline, or durable ownership failure"
        ));
    }

    // Query daemon for worker selection
    let response = match query_daemon(
        &config.general.socket_path,
        &selection_project,
        core_request,
        config.compilation.disk_headroom_gib,
        &remote_command,
        toolchain.as_ref(),
        required_runtime,
        command_priority,
        classification_us,
        Some(std::process::id()),
        Some(&wrapper_id),
        worker_wait,
        &preferred_workers,
        classification.kind == Some(CompilationKind::Job),
        &required_tools,
        Some(&source_topology),
        source_mode,
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => {
            let e = selection_error_for_recovery(e, &durable_lease)?;
            warn!("Failed to query daemon: {}, attempting recovery", e);

            // Classify the failure and detect a configured-vs-canonical socket
            // mismatch, then record a durable structured incident (RCH-I010)
            // so postmortems can see *why* the hook could not reach the daemon.
            let socket_path = config.general.socket_path.clone();
            let socket_exists = Path::new(&socket_path).exists();
            let failure_kind = classify_socket_failure(&e, socket_exists);
            let strict_remote = require_remote;
            let canonical_socket = default_socket_path();
            let canonical_exists = Path::new(&canonical_socket).exists();
            let mismatch =
                detect_socket_path_mismatch(&socket_path, &canonical_socket, canonical_exists);
            // Privacy-safe fingerprint (secrets and home paths masked).
            let command_fingerprint = redact_secrets(&command);

            record_hook_incident(&build_socket_failure_incident(
                failure_kind,
                mismatch.as_ref(),
                &project,
                &command_fingerprint,
                strict_remote,
                config.compilation.allow_local_fallback,
                now_unix_ms(),
            ));

            // Recover one daemon, then keep that endpoint for selection,
            // heartbeats, retries and releases throughout this operation.
            let retry = if let Ok(recovered_socket) =
                auto_start::try_auto_start_daemon(&config.self_healing, Path::new(&socket_path))
                    .await
            {
                config.general.socket_path = durable_lease.bind_daemon_socket(&recovered_socket)?;
                // The original endpoint's restart gate says nothing about
                // a daemon discovered in another runtime-directory context.
                if await_restart_admission(
                    &config.general.socket_path,
                    false,
                    &durable_lease,
                    &reporter,
                )
                .await?
                    == RestartAdmissionWait::StillClosed
                {
                    durable_lease.confirm_failed_before_admission()?;
                    anyhow::bail!(
                        "remote build admission could not be verified open before the wait expired; inspect `rch daemon admission status --json` for maintenance ownership, recovery deadline, or durable ownership failure"
                    );
                }
                // Every dispatched selection that fails is unconfirmed and
                // returned above, so the failed one was never sent: this
                // request reports the classification time.
                match query_daemon(
                    &config.general.socket_path,
                    &selection_project,
                    core_request,
                    config.compilation.disk_headroom_gib,
                    &remote_command,
                    toolchain.as_ref(),
                    required_runtime,
                    command_priority,
                    classification_us,
                    Some(std::process::id()),
                    Some(&wrapper_id),
                    worker_wait,
                    &preferred_workers,
                    classification.kind == Some(CompilationKind::Job),
                    &required_tools,
                    Some(&source_topology),
                    source_mode,
                )
                .await
                {
                    Ok(response) => Some(response),
                    Err(error) => {
                        let _ = selection_error_for_recovery(error, &durable_lease)?;
                        None
                    }
                }
            } else {
                None
            };

            let storage_warning = if retry.is_none() {
                // Every selection failure passed the unconfirmed-outcome gate
                // above, so no admission request was dispatched. Retire
                // this wrapper before the terminal policy can run locally or
                // exit: process::exit does not run lease cleanup.
                durable_lease.confirm_failed_before_admission()?;
                // Recovery may have selected an alternate socket. Diagnose
                // the final endpoint only on failure, keeping the reason
                // stable for receipts and local-fallback aggregation.
                crate::commands::daemon::SocketStorageFull::inspect(Path::new(
                    &config.general.socket_path,
                ))
                .map(|full| {
                    report_daemon_storage(
                        &full,
                        &reporter,
                        require_remote || !config.compilation.allow_local_fallback,
                    )
                })
            } else {
                None
            };

            let refusal = ExecRefusal::new(RefusalSource::Daemon).with_history(&wrapper_id, &[]);
            match decide_recovery_action(retry.is_some(), strict_remote) {
                // Daemon came back after autostart + retry — proceed remotely.
                // ProceedRemote implies `retry` is Some; fail open defensively
                // rather than panicking if that invariant is ever violated.
                DaemonRecoveryAction::ProceedRemote => retry.unwrap_or_else(|| {
                    exit_with_gated_local_fallback(
                        &command,
                        &reporter,
                        "daemon unavailable",
                        require_remote,
                        config.compilation.allow_local_fallback,
                        None,
                        refusal,
                    );
                }),
                // Fail-open convenience lane: run local unless the operator set
                // allow_local_fallback = false (#114). The local run records the
                // RCH-I011 incident (bd-qawj7).
                DaemonRecoveryAction::LocalFallback => {
                    exit_with_gated_local_fallback(
                        &command,
                        &reporter,
                        "daemon unavailable",
                        require_remote,
                        config.compilation.allow_local_fallback,
                        storage_warning.as_deref(),
                        refusal,
                    );
                }
                // Proof lane: fail closed. The gate refuses under proof mode,
                // prints the explicit "remote required" refusal summary, and
                // records the RCH-I012 incident (bd-qawj7). Every exit after
                // selection begins goes through the same gate (#114).
                DaemonRecoveryAction::Refuse => {
                    exit_with_gated_local_fallback(
                        &command,
                        &reporter,
                        "daemon unavailable",
                        require_remote,
                        config.compilation.allow_local_fallback,
                        storage_warning.as_deref(),
                        refusal,
                    );
                }
            }
        }
    };

    // FIX 1: capacity-aware remote-failure fallback loop.
    //
    // A worker-fault failure (OOM/signal-kill, missing worker system dependency,
    // missing toolchain, or a generic pipeline error) must NOT immediately revert
    // the heavy compile to the local orchestrator (which floods the box that runs
    // the whole fleet). Instead we retry on a different, higher-capacity worker
    // ranked from daemon telemetry; local execution is a last resort gated by
    // `compilation.allow_local_fallback`. Genuine build/test failures and
    // SSH-timeout fail-closed cases stay terminal (retrying wastes fleet cycles).
    let allow_local_fallback = config.compilation.allow_local_fallback;
    let mut retry_budget = RemoteRetryBudget::new(
        std::env::var(RCH_MAX_REMOTE_ATTEMPTS_ENV).ok().as_deref(),
        source_content_receipt,
        admission_start,
        RetryRestartWait::new(restart_admission_wait_bound(), wait_for_worker),
    );
    let mut tried_workers: Vec<WorkerId> = Vec::new();
    let mut dispatch = rabs_recorder::DispatchWindow::tagged(&wrapper_id);
    let mut attempts = Vec::new();
    let mut cold_disk_retried = false;
    // The worker set requested for the CURRENT `response`. Attempt 1 uses the
    // operator's env pin (`RCH_WORKER(S)`); each retry pins the chosen bigger
    // worker so the daemon reserves exactly it.
    let mut current_query_preferred = preferred_workers.clone();
    let mut response = response;

    // bd-5pmwm: the barrier can close after the pre-check, or while this build
    // waits in the daemon's queue. Before any admission the same wrapper may
    // simply ask again, as daemon recovery does, so wait for admission to
    // reopen and re-query instead of failing (or building locally).
    for _ in 0..3 {
        if !is_restart_barrier_refusal(&response) {
            break;
        }
        if await_restart_admission(&config.general.socket_path, true, &durable_lease, &reporter)
            .await?
            == RestartAdmissionWait::StillClosed
        {
            break;
        }
        // The refused request carried the classification time; asking again
        // is not another classification. It is not another build either, so
        // it keeps the age it had in the queue (bd-qk7wt).
        response = match query_daemon(
            &config.general.socket_path,
            &selection_project,
            core_request,
            config.compilation.disk_headroom_gib,
            &remote_command,
            toolchain.as_ref(),
            required_runtime,
            command_priority,
            None,
            Some(std::process::id()),
            Some(&wrapper_id),
            daemon_ipc::WorkerWait {
                waited: admission_start.elapsed(),
                ..worker_wait
            },
            &preferred_workers,
            classification.kind == Some(CompilationKind::Job),
            &required_tools,
            Some(&source_topology),
            source_mode,
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                let error = selection_error_for_recovery(error, &durable_lease)?;
                durable_lease.confirm_failed_before_admission()?;
                return Err(error);
            }
        };
    }

    loop {
        let admission_elapsed = admission_start.elapsed();
        // Retry selection also preserves an explicit no-start cancellation.
        if selection_cancelled_before_start(&response) {
            durable_lease.confirm_selection_cancelled()?;
            reporter.summary("[RCH] cancelled before remote admission");
            crate::command_ledger::end(CommandResult::Cancelled, Some(130));
            exit_process(130);
        }
        let Some(worker) = response.worker.clone() else {
            if let Some(summary) = source_topology_selection_refusal(&response) {
                durable_lease.confirm_failed_before_admission()?;
                reporter.summary_critical(&summary);
                let refusal =
                    ExecRefusal::selection(&response, None).with_history(&wrapper_id, &attempts);
                emit_exec_envelope(&ExecResultEnvelope {
                    api_version: "1.0",
                    command: &remote_command,
                    outcome: "refused",
                    location: "remote",
                    fallback_reason: Some("source_topology_incompatible"),
                    worker_id: None,
                    remote_exit_code: None,
                    measurements: ExecMeasurements::default(),
                    result_dirs: None,
                    error_code: refusal.error_code().as_deref(),
                    admission: None,
                    refusal: Some(refusal),
                });
                exit_process(EXIT_BUILD_ERROR);
            }
            if let Some(hold) = response.diagnostics.as_ref().and_then(|diagnostics| {
                diagnostics.workers.iter().find(|worker| {
                    worker
                        .reason_codes
                        .iter()
                        .any(|code| code == "project.source_fenced")
                })
            }) {
                reporter
                    .summary_critical(&format!("[RCH] {}: {}", hold.worker_id, hold.final_reason));
            }
            let requested_refusal = requested_worker_refusal(&preferred_workers, &response);
            // A pin that could not be honored is the exact failure the allow-set fix
            // exists for; record a durable incident row so postmortems have a trace
            // even when the summary line is suppressed at stock visibility (rch#35).
            if let Some(refusal) = requested_refusal.as_ref() {
                let incident = build_requested_worker_refusal_incident(
                    refusal.reason_code,
                    &preferred_workers,
                    &project,
                    &redact_secrets(&command),
                    require_remote,
                    // The same decision the gate below applies (#114).
                    remote_failure_local_policy(
                        strict_remote_for_exhausted_admission(require_remote, job),
                        allow_local_fallback,
                    ) == RemoteFailureLocalPolicy::RunLocal,
                    now_unix_ms(),
                );
                record_hook_incident(&with_refusal_cause(incident, &response));
            }
            let refusal = ExecRefusal::selection(&response, requested_refusal.as_ref())
                .with_history(&wrapper_id, &attempts);
            let context = BlockerContext::for_refusal(requested_refusal.is_some());
            let reason = requested_refusal
                .map(|refusal| refusal.summary)
                .unwrap_or_else(|| response.reason.to_string());
            let mut reason = no_worker_reason(reason, &response, context, job);
            // Issue #63(c): an explicit --job admission with no admissible
            // worker refuses instead of silently compiling locally on the
            // orchestrator. Preserve the admission retry class through this prefix.
            if job && !require_remote {
                reason = format!("job admission exhausted: {reason}");
            }
            durable_lease.confirm_failed_before_admission()?;
            exit_with_gated_local_fallback(
                &command,
                &reporter,
                &reason,
                strict_remote_for_exhausted_admission(require_remote, job),
                allow_local_fallback,
                None,
                refusal,
            );
        };

        let Some(remote_build_id) = response.build_id else {
            // A worker reservation without a daemon build identity cannot be
            // correlated to this durable wrapper lease.  Release it rather
            // than executing an untrackable build; the lease intentionally
            // remains nonterminal because release evidence was not obtained.
            let release = release_worker(
                &config.general.socket_path,
                &worker.id,
                estimated_cores,
                None,
                Some(EXIT_BUILD_ERROR),
                None,
                None,
                None,
                Some(&wrapper_id),
            )
            .await;
            if let Err(error) = release {
                warn!(
                    "Worker {} selected without build id and release was not acknowledged: {}",
                    worker.id, error
                );
            }
            anyhow::bail!(
                "daemon selected worker {} without a durable build id; refusing untrackable execution",
                worker.id
            );
        };
        if let Err(error) = durable_lease.admit(remote_build_id, &worker.id) {
            let warning = rch_common::job_recovery::diagnose_stuck_wrapper(
                &durable_lease.snapshot().identity,
                &rch_common::job_recovery::WrapperState::waiting(
                    rch_common::job_identity::JobLifecycleState::Queued,
                )
                .reservation_failed(),
            );
            reporter.summary_critical(&serde_json::to_string(&warning)?);
            release_worker(&config.general.socket_path, &worker.id, estimated_cores,
                Some(remote_build_id), Some(EXIT_BUILD_ERROR), None, None, None, Some(&wrapper_id)).await
                .context("reservation release failed after durable admission failure; command was not executed")?;
            attempts.push(RefusalAttempt::new(
                remote_build_id,
                &worker.id,
                RefusalSource::Reservation,
                true,
            ));
            exit_with_gated_local_fallback(
                &command,
                &reporter,
                &format!("durable reservation persistence failed: {error}"),
                require_remote || job,
                allow_local_fallback,
                None,
                ExecRefusal::new(RefusalSource::Reservation).with_history(&wrapper_id, &attempts),
            );
        }
        crate::command_ledger::has_worker();
        if !selected_worker_is_requested(&worker.id, &current_query_preferred) {
            let requested = current_query_preferred
                .iter()
                .map(WorkerId::as_str)
                .collect::<Vec<_>>()
                .join(",");
            let reason = format!(
                "[RCH-I001] daemon selected unrequested worker '{}' for requested set [{}]; upgrade and restart rchd to the same version as rch, or {}",
                worker.id,
                requested,
                rch_common::placement::DROP_WORKER_REQUEST
            );

            // A pre-fix daemon may already have reserved slots and opened an
            // active-build record for the out-of-set worker. Release both before
            // refusing so the client-side mixed-version guard cannot leak capacity.
            let release_error = release_worker(
                &config.general.socket_path,
                &worker.id,
                estimated_cores,
                response.build_id,
                Some(EXIT_BUILD_ERROR),
                None,
                None,
                None,
                Some(&wrapper_id),
            )
            .await
            .err();
            if let Some(error) = release_error.as_ref() {
                warn!(
                    "Failed to release unrequested worker {} after selection refusal: {}",
                    worker.id, error
                );
            } else if let Err(error) = durable_lease
                // This is the explicit pre-execution refusal sent with release,
                // not an inferred compiler exit. Persist it before acknowledging.
                .record_exit(EXIT_BUILD_ERROR)
                .and_then(|_| durable_lease.acknowledge_terminal())
            {
                warn!(
                    "Failed to persist acknowledged durable lease terminal state: {}",
                    error
                );
            }
            attempts.push(RefusalAttempt::new(
                remote_build_id,
                &worker.id,
                RefusalSource::Reservation,
                release_error.is_none(),
            ));
            let reason = if let Some(error) = release_error {
                format!(
                    "{reason}; reservation release was not acknowledged ({error}); restart rchd and verify capacity before retrying"
                )
            } else {
                reason
            };
            exit_with_gated_local_fallback(
                &command,
                &reporter,
                &reason,
                require_remote,
                allow_local_fallback,
                None,
                ExecRefusal::new(RefusalSource::Reservation).with_history(&wrapper_id, &attempts),
            );
        }

        info!(
            local_wrapper_id = %wrapper_id,
            build_id = remote_build_id,
            pipeline_attempt = tried_workers.len() + 1,
            admission_ms = admission_elapsed.as_millis() as u64,
            selection_us = ?worker.selection_us,
            "Selected worker: {} at {}@{} ({} slots remaining after reservation, speed {:.1}){}",
            worker.id,
            worker.user,
            worker.host,
            worker.slots_available,
            worker.speed_score,
            if retry_budget.attempt > 1 {
                format!(
                    " [remote retry {}/{}]",
                    retry_budget.attempt, retry_budget.max_attempts
                )
            } else {
                String::new()
            }
        );

        tried_workers.push(worker.id.clone());
        // Only now is it certain that a worker, not this host, runs the build.
        // A retry on another worker does not repeat it.
        if !unsent_settings.is_empty() {
            let names = std::mem::take(&mut unsent_settings);
            // The variable replaces the configured list, so name that too.
            let sent: Vec<&str> = config
                .environment
                .allowlist
                .iter()
                .map(String::as_str)
                .chain(names.iter().copied())
                .collect();
            reporter.summary_critical(&format!(
                "[RCH] set here but not sent to the worker: {}. If the result depends on it, add it to [environment] allowlist or set RCH_ENV_ALLOWLIST={}",
                names.join(", "),
                sent.join(","),
            ));
        }

        // Execute remote compilation pipeline (topology_policy was built earlier
        // from the loaded config so diagnostics reference configured roots).
        let attempt_start = dispatch
            .as_mut()
            .map(|window| window.admit(worker.id.as_str(), remote_build_id));
        let remote_start = Instant::now();
        // On the heap: the wrappers around this future, below and in `observe`,
        // would otherwise hold further copies of it. A debug build overflowed
        // the main thread's stack that way (bd-s7iqc).
        let pipeline = Box::pin(execute_remote_compilation(
            &worker,
            &remote_command,
            config.transfer.clone(),
            config.environment.allowlist.clone(),
            config.environment.forward_cargo_profile_settings,
            forwarded_cargo_target_dir.clone(),
            &config.compilation,
            toolchain.as_ref(),
            classification.kind,
            &reporter,
            &config.general.socket_path,
            config.output.color_mode,
            Some(remote_build_id),
            Some(&wrapper_id),
            Some(&durable_lease),
            &topology_policy,
            clean_overlay_spec.as_ref(),
            source_content_receipt,
            sync_only,
            &result_dirs,
            result_destination.as_ref(),
            fresh_result_dirs,
            &layer0_env,
            config.remediation.pooled_target.reaper_pooled_idle_hours,
            config.remediation.pooled_target.store_base.as_deref(),
            config.remediation.pooled_target.pooling_enabled,
        ));
        let (result, uploads) = crate::transfer::upload_evidence::observe(
            &wrapper_id,
            tried_workers.len(),
            worker.id.as_str(),
            remote_build_id,
            async {
                // Mock endpoints bypass the publication journal. Refuse before
                // transfer and let the normal release path settle this attempt.
                anyhow::ensure!(
                    result_digests.is_empty() || !rch_common::mock::is_mock_host(&worker.host),
                    "--result-digest requires a real worker with guarded publication"
                );
                pipeline.await
            },
        )
        .await;
        let remote_elapsed = remote_start.elapsed();
        let cleanup_start = Instant::now();
        let corpus_end = rabs_recorder::Boundary::now();
        if let (Some(window), Some(start)) = (&mut dispatch, attempt_start) {
            window.observe(
                tried_workers.len(),
                (start, corpus_end),
                admission_elapsed,
                worker.selection_us,
                worker.queue_timing_v1.as_deref().copied(),
                result.as_ref().ok(),
            );
        }
        // bd-uoh4x: snapshot for envelope emission — the match below may move
        // `result`, and transport-failure paths have no successful result at
        // all (their envelopes carry None for both).
        let exec_transfer = remote_release_transfer(&result);
        let exec_dir_stats = result.as_ref().ok().map(|r| r.result_dirs.clone());
        // How far the attempt got. The heartbeat below overwrites it.
        let attempt_phase = durable_lease.snapshot().phase;
        if let Err(error) = durable_lease.heartbeat("finalize") {
            warn!(
                "Failed to persist durable lease finalize heartbeat: {}",
                error
            );
        }
        // Execution uncertainty and pending local retirement both retain this
        // reservation. Generic failure release must not authorize replay of a
        // completed command whose original cleanup receipt is still needed.
        let retain_recovery_ownership = result
            .as_ref()
            .err()
            .is_some_and(requires_recovery_before_release);
        let release_exit_code = result
            .as_ref()
            .map(|ok| ok.exit_code)
            .unwrap_or_else(remote_failure_exit_code);
        let resource = result.as_ref().err().and_then(|error| {
            ResourceRefusal::observed(error, &worker.id)
                .map(|cause| (cause, ExecRefusal::resource(cause, error)))
        });
        let resource_refusal = resource.map(|(cause, _)| cause);
        if let Some(trace) = uploads {
            trace.finish(upload_outcome(&result, resource_refusal));
        }
        // A daemon can commit a release even if the reply is lost. Persist
        // no-start evidence first, but still free the worker if the local
        // journal write fails. Surface that failure before considering retry.
        let refusal_record = resource_refusal
            .map(|refusal| durable_lease.record_attempt_exit(release_exit_code, Some(refusal)));
        // Count actual pipeline entries. A cold re-admission can reuse the
        // same worker without consuming another worker-fault retry.
        let measurements = ExecMeasurements::remote(
            result.as_ref().ok().map(|r| r.timing.clone()),
            exec_transfer,
            tried_workers.len(),
            classification_elapsed,
            worker.selection_us,
            admission_elapsed,
            remote_elapsed,
        );
        let release_timing = measurements
            .release_timing()
            .filter(|_| result.as_ref().is_ok_and(|ok| ok.source_sync.is_none()));
        // A worker-caused failure must not warm that worker's cache for the
        // project (review of GH #81), or the next build is routed back to it.
        let runtime_signal = result.as_ref().ok().and_then(|completed| {
            retryable_runtime_signal(completed, classification.kind, &command)
        });
        let runtime_fault = runtime_signal.is_some_and(|s| is_runtime_fault_signal(s.number()));
        let mut release_faults = remote_release_faults(&result, &worker.id);
        release_faults.worker_fault |= runtime_fault;
        // Report while this build still authenticates the worker association.
        // A proven, gated setup refusal can then release normally; its worker
        // remains ineligible until an actual lifecycle probe succeeds.
        // Windows has native Job Object ownership and no POSIX recovery probe.
        if result
            .as_ref()
            .err()
            .is_some_and(is_remote_process_observation_failure)
            && !worker
                .declared_os
                .as_deref()
                .is_some_and(|os| os.eq_ignore_ascii_case("windows"))
            && let Err(error) = daemon_ipc::report_process_observation_failure(
                &config.general.socket_path,
                &worker.id,
                remote_build_id,
                Some(&wrapper_id),
            )
            .await
        {
            warn!(worker = %worker.id, %error, "Could not persist process-observation bypass");
        }
        // Authenticate automatic SIGILL health reports before release retires
        // this admitted owner. Recovery is a temporary health obligation;
        // administrative disable and the workload's release proof stay separate.
        // A job's SIGILL is the arbitrary workload's own exit, not evidence
        // about the worker: like the signal retry arms (2fcf6f46), it must not
        // put the worker under a recovery obligation.
        if !job
            && runtime_fault
            && let Err(error) = daemon_ipc::report_runtime_execution_failure(
                &config.general.socket_path,
                &worker.id,
                remote_build_id,
                Some(&wrapper_id),
            )
            .await
        {
            warn!(worker = %worker.id, %error, "Could not persist SIGILL runtime bypass");
        }
        let release_acknowledged = if retain_recovery_ownership {
            warn!(
                "Invocation requires recovery before release; retaining build {} ownership",
                remote_build_id
            );
            false
        } else {
            match release_worker_with_fault(
                &config.general.socket_path,
                &worker.id,
                estimated_cores,
                Some(remote_build_id),
                Some(release_exit_code),
                None,
                exec_transfer,
                release_timing,
                Some(&wrapper_id),
                release_faults,
            )
            .await
            {
                Ok(()) => true,
                Err(error) => {
                    warn!("Failed to release worker slots: {}", error);
                    false
                }
            }
        };
        if let Some(incident) = unconfirmed_attempt_incident(
            &durable_lease,
            &project,
            &attempt_phase,
            result.as_ref().err(),
            release_acknowledged,
            now_unix_ms(),
        ) {
            record_hook_incident(&incident);
        }
        if let Some(record) = refusal_record {
            record?;
        } else if let Ok(result) = result.as_ref() {
            // Persist the observed command result even when the daemon's release
            // acknowledgement is lost. Recovery then knows the command outcome
            // without pretending its reservation/ownership was retired.
            if let Err(error) = durable_lease.record_exit(result.exit_code) {
                if !error.is::<io::Error>()
                    || result.collection_failure.is_none()
                    || !durable_lease.pending_delivery(result.payload_exit_code())
                {
                    return Err(error);
                }
                reporter.summary_critical(&format!(
                    "[RCH] Delivery remains pending for {wrapper_id}. Could not save wrapper status: {error:#}"
                ));
            }
        } else if let Err(error) = result.as_ref()
            && !retain_recovery_ownership
            && (error.is::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
                || error.is::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
                || error.is::<crate::transfer::RemoteBuildCancelled>())
        {
            durable_lease.record_exit(release_exit_code)?;
        }
        if !retain_recovery_ownership && !release_acknowledged {
            let release_error = release_unconfirmed_error(
                &worker.id,
                remote_build_id,
                &wrapper_id,
                result.as_ref().err(),
            );
            if let Err(persist_error) = durable_lease.heartbeat("release_unconfirmed") {
                return Err(release_error.context(format!(
                    "could not persist release uncertainty in the durable lease: {persist_error}"
                )));
            }
            return Err(release_error);
        }

        let measurements = measurements.with_cleanup(cleanup_start.elapsed());

        if !retain_recovery_ownership
            && let Err(error) = result.as_ref()
            && let Some(failure) = error.downcast_ref::<SourceNamespacePreflightFailure>()
        {
            let completion = confirm_source_namespace_preflight_release(
                &durable_lease,
                failure,
                release_acknowledged,
                &config.general.socket_path,
            )
            .await?;
            if completion == SourceNamespacePreflightCompletion::Cancelled {
                reporter.summary("[RCH] cancelled during source namespace initialization");
                emit_exec_envelope(&ExecResultEnvelope {
                    api_version: "1.0",
                    command: &remote_command,
                    outcome: "completed",
                    location: "remote",
                    fallback_reason: None,
                    worker_id: Some(worker.id.as_str()),
                    remote_exit_code: Some(130),
                    measurements: measurements.finish(exec_start.elapsed()),
                    result_dirs: exec_dir_stats.as_deref(),
                    error_code: None,
                    refusal: None,
                    admission: durable_lease.machine_admission_reference(
                        &wrapper_id,
                        remote_build_id,
                        &worker.id,
                    )?,
                });
                exit_process(130);
            }
        }

        // Capture every admission before a cold retry can reuse the same
        // worker. A successful release alone says nothing about payload start.
        let attempt_source = match result.as_ref() {
            Err(error) => RefusalSource::pipeline(error, &worker.id, resource_refusal),
            Ok(_) => RefusalSource::Pipeline,
        };
        if remote_result::machine_output() {
            attempts.push(RefusalAttempt::new(
                remote_build_id,
                &worker.id,
                attempt_source,
                release_acknowledged,
            ));
        }

        // Pool state is verified by the supervisor before starting the command.
        // If it changed since learning, obtain a NEW, fully funded reservation;
        // never increase the worker's allowance behind durable admission's back.
        if let Err(error) = result.as_ref()
            && let Some(cold_gib) =
                cold_disk_retry_gib(error, &worker, release_acknowledged, cold_disk_retried)
        {
            cold_disk_retried = true;
            durable_lease.ensure_released_for_retry()?;
            info!(
                local_wrapper_id = %wrapper_id,
                build_id = remote_build_id,
                worker = %worker.id,
                cold_gib,
                "Target pool changed before launch, requesting a new disk reservation"
            );
            admission_start = Instant::now();
            reporter.verbose(&format!(
                "[RCH] target pool changed on {}; requesting a cold disk reservation",
                worker.id
            ));
            // Completion fences the old capacity sample even for a prelaunch
            // refusal. Use the existing daemon probe path; an unsuccessful
            // refresh cannot waive the selector's strict freshness check.
            let refresh_start = Instant::now();
            let refresh_result = crate::commands::refresh_cold_retry_capacity(
                Path::new(&config.general.socket_path),
                &worker.id,
            )
            .await;
            info!(
                local_wrapper_id = %wrapper_id,
                build_id = remote_build_id,
                worker = %worker.id,
                refresh_ms = refresh_start.elapsed().as_millis() as u64,
                "Cold retry capacity request finished"
            );
            if let Err(error) = refresh_result {
                warn!(%error, "Could not refresh capacity before cold disk admission");
            }
            // This build has spent its one cold retry. A second warm offer, now
            // or after a later failure, would end it.
            source_mode.cold_budget_only = true;
            let same_worker = std::slice::from_ref(&worker.id);
            let released_build = release_acknowledged.then_some(remote_build_id);
            let ask = async |workers: &[WorkerId], wait: bool| {
                select_for_retry(
                    &durable_lease,
                    released_build,
                    &config.general.socket_path,
                    &retry_budget.restart,
                    &reporter,
                    async || {
                        daemon_ipc::query_daemon_with_mode(
                            &config.general.socket_path,
                            &selection_project,
                            core_request,
                            cold_gib.max(config.compilation.disk_headroom_gib),
                            &remote_command,
                            toolchain.as_ref(),
                            required_runtime,
                            command_priority,
                            None, // the first selection reported the classification time
                            Some(std::process::id()),
                            Some(&wrapper_id),
                            daemon_ipc::WorkerWait {
                                wait,
                                remote_only,
                                // The build has not started (bd-4irrn).
                                waited: retry_budget.waiting_since.elapsed(),
                                asks_again: false,
                            },
                            workers,
                            classification.kind == Some(CompilationKind::Job),
                            &required_tools,
                            daemon_ipc::SelectionQueryIntent::Retry {
                                original_workers: &preferred_workers,
                            },
                            Some(&source_topology),
                            source_mode,
                        )
                        .await
                    },
                )
                .await
            };
            if let Some((next_response, workers)) = readmit_with_full_disk_budget(
                same_worker,
                &preferred_workers,
                wait_for_worker,
                ask,
                |reason| {
                    reporter.summary_critical(&format!(
                        "[RCH] retry with the full disk budget: {reason}"
                    ));
                },
            )
            .await?
            {
                current_query_preferred = workers.to_vec();
                response = next_response;
                continue;
            }
        }

        // Classify the outcome. Terminal cases (success, real build/test failure,
        // preflight/transfer-skip decisions, SSH-timeout fail-closed) exit here;
        // worker-fault cases yield a `RetryableRemoteFault` handled below.
        let fault: RetryableRemoteFault = match result {
            Ok(result) => {
                if let Some(source_sync) = result.source_sync.as_ref() {
                    anyhow::ensure!(
                        sync_only && result.exit_code == 0,
                        "unexpected source-only completion for this invocation"
                    );
                    durable_lease.acknowledge_terminal().context(
                        "source upload completed but durable terminal acknowledgment failed",
                    )?;
                    reporter.summary_critical(&format!(
                        "[RCH] synchronized {} source root(s) on {} ({}); command was not executed",
                        source_sync.roots.len(),
                        worker.id,
                        format_duration_ms(remote_elapsed)
                    ));
                    for root in &source_sync.roots {
                        reporter.summary_critical(&format!(
                            "[RCH] {} -> {} ({})",
                            root.local_root.display(),
                            root.remote_root,
                            root.mode
                        ));
                    }
                    emit_source_sync_envelope(
                        &ExecResultEnvelope {
                            api_version: "1.0",
                            command: &remote_command,
                            outcome: "synced",
                            location: "remote",
                            fallback_reason: None,
                            worker_id: Some(worker.id.as_str()),
                            remote_exit_code: None,
                            measurements: measurements.finish(exec_start.elapsed()),
                            result_dirs: None,
                            error_code: None,
                            refusal: None,
                            admission: durable_lease.machine_admission_reference(
                                &wrapper_id,
                                remote_build_id,
                                &worker.id,
                            )?,
                        },
                        source_sync,
                    );
                    exit_process(0);
                }
                anyhow::ensure!(
                    !sync_only,
                    "source-only invocation returned without a completed source upload report"
                );
                // RABS B002: completed exec-path invocations join the
                // corpus too (off the latency path; fail-open inside).
                {
                    let argv_for_corpus = exec_argv(&command_parts);
                    let cwd_for_corpus =
                        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                    let kind_for_corpus = classification.kind;
                    let completion = rabs_recorder::Completion::from_result(&result);
                    let duration_ms = result.duration_ms;
                    let window = dispatch
                        .as_mut()
                        .map(rabs_recorder::DispatchWindow::snapshot);
                    let recording = tokio::task::spawn_blocking(move || {
                        record_invocation(
                            rabs_recorder::Arguments::Words(&argv_for_corpus),
                            &cwd_for_corpus,
                            kind_for_corpus,
                            completion,
                            duration_ms,
                            (corpus_start, corpus_end),
                            window,
                        );
                    });
                    // process::exit below skips runtime teardown. Give the
                    // append a bounded chance to finish even on fast failures.
                    if !matches!(
                        tokio::time::timeout(std::time::Duration::from_millis(100), recording)
                            .await,
                        Ok(Ok(()))
                    ) {
                        debug!("rabs-recorder: spool task failed or exceeded its time budget");
                    }
                }
                if cargo_json_stdout {
                    // The compiler-output API never replays a completed
                    // workload after inspecting its diagnostics. Release and
                    // durable acknowledgment precede every stdout byte.
                    if result.exit_code == 0
                        && let Err(error) = record_build(
                            &config.general.socket_path,
                            &worker.id,
                            &selection_project,
                            false,
                        )
                        .await
                    {
                        warn!("Failed to record build: {}", error);
                    }
                    // Pending delivery cannot acknowledge retirement. Only
                    // skip that transition when no stdout will be released.
                    if result.cargo_stdout.is_some()
                        || result.collection_failure.is_none()
                        || !durable_lease.pending_delivery(result.payload_exit_code())
                    {
                        durable_lease.acknowledge_terminal().context(
                            "compiler stdout remains withheld: durable terminal acknowledgment failed",
                        )?;
                    }
                    if let Some(bytes) = result.cargo_stdout.as_deref() {
                        let mut stdout = io::stdout().lock();
                        stdout
                            .write_all(bytes)
                            .context("write verified Cargo stdout")?;
                        stdout.flush().context("flush verified Cargo stdout")?;
                    } else {
                        anyhow::ensure!(
                            result.exit_code != 0,
                            "successful Cargo delivery supplied no verified compiler stdout"
                        );
                        reporter.summary_critical(
                            "[RCH] compiler output withheld because delivery failed",
                        );
                    }
                    // No envelope is built here to take the result from.
                    let end = match remote_run_result(&result.stderr, result.exit_code) {
                        CommandResult::Answered if result.cargo_stdout.is_none() => {
                            CommandResult::NoResult
                        }
                        end => end,
                    };
                    crate::command_ledger::end(end, Some(result.exit_code));
                    exit_process(result.exit_code);
                }
                let emit_completed = |env: &ExecResultEnvelope<'_>| {
                    remote_result::emit_terminal_result(env, None, &durable_lease, &result_digests);
                };
                if result.exit_code == 0 {
                    reporter.summary(&format!(
                        "[RCH] remote {} ({})",
                        worker.id,
                        format_duration_ms(remote_elapsed)
                    ));
                    if let Some(spec) = clean_overlay_spec.as_ref() {
                        // A clean-overlay caller opted into a content-bound
                        // execution. Keep the receipt visible even when normal
                        // progress output is suppressed, so a successful remote
                        // run remains attributable to the exact bytes executed.
                        reporter.summary_critical(&spec.execution_receipt());
                    }
                    // Record successful build
                    let is_test = classification
                        .kind
                        .map(|kind| kind.is_test_command())
                        .unwrap_or(false);
                    // Under the name the worker was selected with: an overlay
                    // build warms its own target, not the project's.
                    if let Err(e) = record_build(
                        &config.general.socket_path,
                        &worker.id,
                        &selection_project,
                        is_test,
                    )
                    .await
                    {
                        warn!("Failed to record build: {}", e);
                    }
                    if release_acknowledged && let Err(error) = durable_lease.acknowledge_terminal()
                    {
                        warn!(
                            "Failed to persist acknowledged durable lease terminal state: {}",
                            error
                        );
                    }
                    // bd-2spi4: the speed gate compares this end-to-end time
                    // (queueing, sync and retrieval included) with local runs.
                    if config.compilation.local_slots > 0 {
                        record_build_timing(
                            &project,
                            classification.kind,
                            u64::try_from(exec_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                            true,
                        );
                    }
                    emit_completed(&ExecResultEnvelope {
                        api_version: "1.0",
                        command: &remote_command,
                        outcome: "completed",
                        location: "remote",
                        fallback_reason: None,
                        worker_id: Some(worker.id.as_str()),
                        remote_exit_code: Some(result.exit_code),
                        measurements: measurements.finish(exec_start.elapsed()),
                        result_dirs: Some(&result.result_dirs),
                        error_code: None,
                        refusal: None,
                        admission: durable_lease.machine_admission_reference(
                            &wrapper_id,
                            remote_build_id,
                            &worker.id,
                        )?,
                    });
                    exit_process(0);
                } else if let Some(failure) = &result.collection_failure {
                    // The command already ran. A diagnostic in its stderr must
                    // never trigger a second execution after a delivery error.
                    if release_acknowledged && let Err(error) = durable_lease.acknowledge_terminal()
                    {
                        warn!("Output delivery remains unacknowledged: {error}");
                    }
                    // A build stopped at its limit often has no outputs to deliver,
                    // so name the cause here too.
                    let limit = if result.deadline_triggered {
                        format!(
                            " It was stopped at its time limit. {}.",
                            time_limit_advice(&config.compilation, classification.kind)
                        )
                    } else {
                        String::new()
                    };
                    reporter.summary_critical(&format!(
                        "[RCH] Worker {} build {remote_build_id} returned {}.{limit} Delivery failed. \
                         Inspect `rch jobs show {wrapper_id}` and verify the files. \
                         Use `rch jobs recover {wrapper_id}` only for pending delivery.",
                        worker.id, failure.payload_exit_code,
                    ));
                    remote_result::emit_terminal_result(
                        &ExecResultEnvelope {
                            api_version: "1.0",
                            command: &remote_command,
                            outcome: "collection_error",
                            location: "remote",
                            fallback_reason: None,
                            worker_id: Some(worker.id.as_str()),
                            remote_exit_code: Some(result.exit_code),
                            measurements: measurements.finish(exec_start.elapsed()),
                            result_dirs: exec_dir_stats.as_deref(),
                            error_code: Some(&failure.code.code_string()),
                            refusal: None,
                            admission: durable_lease.machine_admission_reference(
                                &wrapper_id,
                                remote_build_id,
                                &worker.id,
                            )?,
                        },
                        Some(failure.payload_exit_code),
                        &durable_lease,
                        &result_digests,
                    );
                    exit_process(result.exit_code);
                // A completed job's exit status is terminal truth. Build-specific
                // toolchain, dependency and signal heuristics must neither rerun
                // an arbitrary workload nor quarantine its worker from that
                // workload's diagnostic text. Jobs retain the deadline outcome
                // before ordinary failure reporting and otherwise finish below
                // with their exact exit status and already-collected outputs.
                } else if result.deadline_triggered {
                    // Exit 137 alone reads like an out-of-memory kill, so this
                    // line must reach the agent even at stock visibility.
                    reporter.summary_critical(&format!(
                        "[RCH] remote {} exceeded its configured deadline (exit {}); not retrying. {}",
                        worker.id,
                        result.exit_code,
                        time_limit_advice(&config.compilation, classification.kind)
                    ));
                    if release_acknowledged && let Err(error) = durable_lease.acknowledge_terminal()
                    {
                        warn!("Failed to persist acknowledged deadline terminal state: {error}");
                    }
                    emit_completed(&ExecResultEnvelope {
                        api_version: "1.0",
                        command: &remote_command,
                        outcome: "deadline_exceeded",
                        location: "remote",
                        fallback_reason: None,
                        worker_id: Some(worker.id.as_str()),
                        remote_exit_code: Some(result.exit_code),
                        measurements: measurements.finish(exec_start.elapsed()),
                        result_dirs: exec_dir_stats.as_deref(),
                        error_code: None,
                        refusal: None,
                        admission: durable_lease.machine_admission_reference(
                            &wrapper_id,
                            remote_build_id,
                            &worker.id,
                        )?,
                    });
                    exit_process(result.exit_code);
                } else if !job
                    && is_toolchain_failure(&result.stderr, result.exit_code)
                    && compiler_retry_allowed(classification.kind, &command)
                {
                    // Worker missing the toolchain — another worker may have it.
                    warn!(
                        "Remote toolchain failure on {}; will retry on another worker if available",
                        worker.id
                    );
                    RetryableRemoteFault::new(
                        "remote toolchain missing".to_string(),
                        worker.id.clone(),
                        RemoteFaultExhaustAction::GatedLocalFallback {
                            reason: format!("toolchain missing on {}", worker.id),
                            error: None,
                        },
                    )
                } else if !job
                    && let Some(env_failure) =
                        detect_worker_system_dependency_failure(&result.stderr, result.exit_code)
                    && compiler_retry_allowed(classification.kind, &command)
                {
                    // Worker missing a system dependency — another worker may have it.
                    let error = ErrorCode::BuildEnvError;
                    warn!(
                        "Remote worker build-environment failure on {} [{}]: {}; will retry on another worker if available",
                        worker.id,
                        error.code_string(),
                        env_failure.log_detail()
                    );
                    RetryableRemoteFault::new(
                        format!(
                            "worker build-environment failure ({})",
                            env_failure.summary()
                        ),
                        worker.id.clone(),
                        RemoteFaultExhaustAction::ExitWithEnvRemediation {
                            code: result.exit_code,
                            summary: format!(
                                "[RCH] remote {} failed [{}] {}",
                                worker.id,
                                error.code_string(),
                                env_failure.summary()
                            ),
                            remediation: format!(
                                "[RCH] remediation [{}]: {}",
                                error.code_string(),
                                env_failure.remediation()
                            ),
                        },
                    )
                } else if !job
                    && let Some(RuntimeSignal::Supervised(signal)) = runtime_signal
                    && is_runtime_fault_signal(signal)
                {
                    // The pre-release report requests temporary bypass with
                    // fresh runtime recovery. The signal alone does not say
                    // whether the worker, toolchain or workload is at fault.
                    warn!(
                        "Remote build killed by SIGILL (exit {}) on {}; cause unverified, runtime bypass requested; retrying elsewhere",
                        result.exit_code, worker.id
                    );
                    RetryableRemoteFault::new(
                        format!(
                            "SIGILL observed (exit {}); runtime cause unverified",
                            result.exit_code
                        ),
                        worker.id.clone(),
                        RemoteFaultExhaustAction::ExitWithCode {
                            code: result.exit_code,
                            error_code: None,
                            summary: format!(
                                "[RCH] remote {} killed (SIGILL; cause unverified)",
                                worker.id
                            ),
                        },
                    )
                } else if !job
                    && let Some(RuntimeSignal::CargoChild(signal)) = runtime_signal
                    && is_runtime_fault_signal(signal)
                {
                    // Cargo wraps a child's SIGILL as exit 101. Its typed
                    // health report was sent while this build still owned the
                    // endpoint; preserve the existing bounded retry behavior.
                    warn!(
                        "Remote build child killed by {} on {} (cargo exit {}); cause unverified, runtime bypass requested; retrying elsewhere",
                        signal_name(signal),
                        worker.id,
                        result.exit_code
                    );
                    RetryableRemoteFault::new(
                        format!(
                            "{} observed in Cargo child (exit {}); runtime cause unverified",
                            signal_name(signal),
                            result.exit_code
                        ),
                        worker.id.clone(),
                        RemoteFaultExhaustAction::ExitWithCode {
                            code: result.exit_code,
                            error_code: None,
                            summary: format!(
                                "[RCH] remote {} build child killed ({}; cause unverified)",
                                worker.id,
                                signal_name(signal)
                            ),
                        },
                    )
                } else if !job && let Some(signal) = runtime_signal.map(RuntimeSignal::number) {
                    // Neither the exit code nor Cargo's report of a killed
                    // compiler (exit 101) can distinguish OOM from an external
                    // kill or SSH/session cleanup. Preserve the retry policy.
                    warn!(
                        "Remote build killed by {} (exit {}) on {} — cause unconfirmed; inspect worker OOM and SSH/session logs; will retry on another worker if available",
                        signal_name(signal),
                        result.exit_code,
                        worker.id
                    );
                    RetryableRemoteFault {
                        killed_with_memory: result.largest_process_bytes.filter(|_| signal == 9),
                        ..RetryableRemoteFault::new(
                            format!(
                                "killed by {} (exit {})",
                                signal_name(signal),
                                result.exit_code
                            ),
                            worker.id.clone(),
                            RemoteFaultExhaustAction::ExitWithCode {
                                code: result.exit_code,
                                error_code: None,
                                summary: format!(
                                    "[RCH] remote {} killed ({}) — cause unconfirmed; inspect worker OOM and SSH/session logs",
                                    worker.id,
                                    signal_name(signal)
                                ),
                            },
                        )
                    }
                } else {
                    // Genuine build/test failure retains its observed status;
                    // finish the existing ack attempt before exposing state.
                    reporter.summary(&format!(
                        "[RCH] remote {} failed (exit {}){}",
                        worker.id,
                        result.exit_code,
                        killed_compiler_note(result.exit_code, &result.stderr)
                    ));
                    if release_acknowledged && let Err(error) = durable_lease.acknowledge_terminal()
                    {
                        warn!(
                            "Failed to persist acknowledged durable lease terminal state: {}",
                            error
                        );
                    }
                    if worker_failed_the_command(&result.stderr, result.exit_code) {
                        crate::command_ledger::end(CommandResult::NoResult, Some(result.exit_code));
                    }
                    emit_completed(&ExecResultEnvelope {
                        api_version: "1.0",
                        command: &remote_command,
                        outcome: "completed",
                        location: "remote",
                        fallback_reason: None,
                        worker_id: Some(worker.id.as_str()),
                        remote_exit_code: Some(result.exit_code),
                        measurements: measurements.finish(exec_start.elapsed()),
                        result_dirs: exec_dir_stats.as_deref(),
                        error_code: None,
                        refusal: None,
                        admission: durable_lease.machine_admission_reference(
                            &wrapper_id,
                            remote_build_id,
                            &worker.id,
                        )?,
                    });
                    exit_process(result.exit_code);
                }
            }
            Err(e) => {
                if let Some(failure) = SourceReceiptFailure::confirmed(&e) {
                    reporter.summary_critical(&format!(
                        "[RCH] remote {}: {failure} Ownership retained. Inspect with `rch jobs show {wrapper_id}` before recovery. Do not replay.",
                        worker.id
                    ));
                    emit_exec_envelope(&failure.envelope(
                        &remote_command,
                        worker.id.as_str(),
                        measurements.finish(exec_start.elapsed()),
                        durable_lease.machine_admission_reference(
                            &wrapper_id,
                            remote_build_id,
                            &worker.id,
                        )?,
                    ));
                    exit_process(remote_failure_exit_code(&e));
                }
                if classify_remote_pipeline_failure(&e)
                    == RemotePipelineFailurePolicy::AllowLocalFallback
                    && (e.is::<DependencyPreflightFailure>()
                        || matches!(
                            e.downcast_ref::<TransferError>(),
                            Some(TransferError::TransferSkipped { .. })
                        ))
                {
                    let completion = confirm_pre_execution_release(
                        &durable_lease,
                        release_acknowledged,
                        &config.general.socket_path,
                    )
                    .await
                    .with_context(|| format!("pre-execution refusal: {e:#}"))?;
                    if completion == SourceNamespacePreflightCompletion::Cancelled {
                        reporter.summary("[RCH] cancelled before remote execution");
                        emit_exec_envelope(&ExecResultEnvelope {
                            api_version: "1.0",
                            command: &remote_command,
                            outcome: "completed",
                            location: "remote",
                            fallback_reason: None,
                            worker_id: Some(worker.id.as_str()),
                            remote_exit_code: Some(130),
                            measurements: measurements.finish(exec_start.elapsed()),
                            result_dirs: exec_dir_stats.as_deref(),
                            error_code: None,
                            refusal: None,
                            admission: durable_lease.machine_admission_reference(
                                &wrapper_id,
                                remote_build_id,
                                &worker.id,
                            )?,
                        });
                        exit_process(130);
                    }
                }

                if classify_remote_pipeline_failure(&e)
                    == RemotePipelineFailurePolicy::AllowLocalFallback
                    && let Some(preflight_err) = e.downcast_ref::<DependencyPreflightFailure>()
                {
                    // Project-specific: retrying a different worker cannot help.
                    let evidence_summary = preflight_err.evidence_summary();
                    warn!(
                        "Dependency preflight blocked remote execution [{}]: {}; evidence='{}'",
                        preflight_err.reason_code, preflight_err.remediation, evidence_summary
                    );
                    // Say what blocked the remote run, not where the command
                    // goes next: the gate below prints "[RCH] local (...)" or
                    // the refusal, so a refused build never claims "local" (#114).
                    reporter.summary(&format!(
                        "[RCH] dependency preflight blocked remote execution ({}: {})",
                        preflight_err.reason_code, preflight_err.remediation
                    ));
                    reporter.verbose(&format!(
                        "[RCH] dependency preflight report: {}",
                        preflight_err.report_json()
                    ));
                    let fallback_reason =
                        format!("dependency preflight failed: {evidence_summary}");
                    exit_with_gated_local_fallback(
                        &command,
                        &reporter,
                        &fallback_reason,
                        require_remote,
                        allow_local_fallback,
                        None,
                        ExecRefusal::dependency(preflight_err).with_history(&wrapper_id, &attempts),
                    );
                }

                // Transfer skip (a "run locally instead" decision, not a failure).
                if classify_remote_pipeline_failure(&e)
                    == RemotePipelineFailurePolicy::AllowLocalFallback
                    && let Some(skip_err) = e.downcast_ref::<TransferError>()
                    && let TransferError::TransferSkipped { reason } = skip_err
                {
                    exit_with_gated_local_fallback(
                        &command,
                        &reporter,
                        &format!("transfer skipped: {reason}"),
                        require_remote,
                        allow_local_fallback,
                        None,
                        ExecRefusal::new(RefusalSource::TransferSkipped)
                            .with_history(&wrapper_id, &attempts),
                    );
                }

                if classify_remote_pipeline_failure(&e)
                    == RemotePipelineFailurePolicy::FailClosedNoLocalFallback
                    || (resource_refusal.is_none()
                        && (e.is::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
                            || e.is::<crate::transfer::RemoteBuildDiskBudgetExceeded>()))
                {
                    warn!(
                        "Remote execution failed on {}; refusing local fallback: {:#}",
                        worker.id, e
                    );
                    // Issue #62: an unverified post-timeout cleanup means the
                    // orphaned remote group may still hold the project's Cargo
                    // target lock — quarantine the worker before exiting.
                    quarantine_worker_on_unverified_timeout_cleanup(
                        &e,
                        &config.general.socket_path,
                        &worker.id,
                        &reporter,
                    )
                    .await;
                    // Fail-closed refusal: the line explaining the non-zero exit must
                    // reach the agent even at stock visibility (rch#31).
                    let mut summary = remote_failure_summary_with_limit(
                        &worker.id,
                        &e,
                        &config.compilation,
                        classification.kind,
                    );
                    if is_remote_execution_unconfirmed(&e) {
                        summary.push_str(". ");
                        summary.push_str(&unconfirmed_attempt_hint(
                            &worker.id,
                            remote_build_id,
                            &wrapper_id,
                            Some(&e),
                        ));
                    }
                    reporter.summary_critical(&summary);
                    let disk_failure = !is_remote_execution_unconfirmed(&e)
                        && e.is::<crate::transfer::RemoteBuildDiskBudgetExceeded>();
                    let cancelled_failure = !is_remote_execution_unconfirmed(&e)
                        && e.is::<crate::transfer::RemoteBuildCancelled>();
                    if release_acknowledged && let Err(error) = durable_lease.acknowledge_terminal()
                    {
                        warn!(
                            "Failed to persist acknowledged durable lease terminal state: {}",
                            error
                        );
                    }
                    let envelope = ExecResultEnvelope {
                        api_version: "1.0",
                        command: &remote_command,
                        outcome: if cancelled_failure {
                            "cancelled"
                        } else if disk_failure {
                            "disk_budget_exceeded"
                        } else {
                            "transport_error"
                        },
                        location: "remote",
                        fallback_reason: if cancelled_failure {
                            None
                        } else {
                            Some("fail_closed_no_local_fallback")
                        },
                        worker_id: Some(worker.id.as_str()),
                        measurements: measurements.finish(exec_start.elapsed()),
                        result_dirs: exec_dir_stats.as_deref(),
                        remote_exit_code: (disk_failure || cancelled_failure)
                            .then_some(release_exit_code),
                        error_code: disk_failure.then_some("RCH-E330"),
                        refusal: None,
                        admission: durable_lease.machine_admission_reference(
                            &wrapper_id,
                            remote_build_id,
                            &worker.id,
                        )?,
                    };
                    // A payload exit is evidence for the caller, never a
                    // terminal status or permission to publish result digests.
                    remote_result::emit_terminal_result(
                        &envelope,
                        pending_release_exit(&e, worker.id.as_str(), remote_build_id, &wrapper_id),
                        &durable_lease,
                        &[],
                    );
                    exit_process(remote_failure_exit_code(&e));
                }

                // Issue #59: a silence-detected source-sync stall is a typed
                // worker-path fault naming the phase and worker. The
                // reservation was already released above (release_worker runs
                // unconditionally); falling through to the capacity-aware
                // retry re-enters selection EXCLUDING this worker
                // (tried_workers), mirroring the E104 failover semantics
                // instead of dying inside the sync leg or falling straight to
                // local.
                if let Some(failure) = source_topology_preflight_failure(&e, &worker.id) {
                    let summary = format!("[RCH] {failure}");
                    reporter.summary_critical(&summary);
                    RetryableRemoteFault::new(
                        "source topology incompatible".to_string(),
                        worker.id.clone(),
                        RemoteFaultExhaustAction::RefuseSourceTopology { summary },
                    )
                } else if let Some(failure) =
                    e.downcast_ref::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
                {
                    // Exact prelaunch refusal was checked against completion
                    // and source ownership. The shared retry path below also
                    // requires acknowledged daemon release, excludes this
                    // worker, and consumes the ordinary bounded retry budget.
                    let reason = failure.memory.map_or(&failure.reason, |_| &failure.detail);
                    RetryableRemoteFault::cpu_refusal(
                        &e,
                        reason,
                        worker.id.clone(),
                        release_exit_code,
                        wait_for_worker,
                    )
                } else if let Some(failure) =
                    e.downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
                {
                    // Defense-in-depth: only a confirmed pre-start refusal with
                    // zero disk growth may relocate; started/mutating failures
                    // were already stopped fail-closed above.
                    debug_assert!(!failure.started && failure.growth_bytes == 0);
                    warn!(
                        worker_id = %worker.id,
                        reason = %failure.reason,
                        detail = %failure.detail,
                        started = failure.started,
                        growth_bytes = failure.growth_bytes,
                        free_bytes = failure.free_bytes,
                        budget_bytes = failure.max_growth_bytes,
                        min_free_bytes = failure.min_free_bytes,
                        admission_contention = failure.is_prelaunch_admission_refusal(),
                        tried_workers = tried_workers.len(),
                        "Prelaunch RCH-E330 disk refusal before build start; excluding worker and retrying another eligible candidate"
                    );
                    RetryableRemoteFault::disk_refusal(
                        &e,
                        failure,
                        worker.id.clone(),
                        release_exit_code,
                        wait_for_worker,
                    )
                } else if let Some(stall) = crate::transfer::find_source_sync_stall(&e) {
                    // The worker did not confirm what became of the upload, so a
                    // receipt command ends here.
                    let next = if source_content_receipt {
                        "not trying another worker for a receipt command"
                    } else {
                        "retrying on another worker"
                    };
                    warn!(
                        "Source sync stalled on {} (phase {}, no output for {}s); {next}",
                        worker.id,
                        stall.phase,
                        stall.silence.as_secs()
                    );
                    reporter.summary(&format!(
                        "[RCH] source sync stalled on {} (phase {}, no output for {}s); {next}",
                        worker.id,
                        stall.phase,
                        stall.silence.as_secs()
                    ));
                    RetryableRemoteFault::new(
                        format!(
                            "source sync stalled (phase {}, {}s silence)",
                            stall.phase,
                            stall.silence.as_secs()
                        ),
                        worker.id.clone(),
                        RemoteFaultExhaustAction::GatedLocalFallback {
                            reason: format!(
                                "source sync stalled on {} (phase {})",
                                worker.id, stall.phase
                            ),
                            error: None,
                        },
                    )
                } else {
                    // Generic pipeline failure — retry on a different worker first.
                    warn!(
                        "Remote execution failed on {}: {:#}; will retry on another worker if available",
                        worker.id, e
                    );
                    RetryableRemoteFault {
                        placement_refusal: PlacementRefusal::from_error(&e, wait_for_worker),
                        ..RetryableRemoteFault::new(
                            "remote execution failed".to_string(),
                            worker.id.clone(),
                            RemoteFaultExhaustAction::GatedLocalFallback {
                                reason: "remote execution failed".to_string(),
                                error: Some(format!("{}: {e:#}", worker.id)),
                            },
                        )
                    }
                }
            }
        };

        // A retry must not overwrite the only recovery identity for an older
        // source grant. This check precedes requesting another reservation.
        if !release_acknowledged {
            return Err(release_unconfirmed_error(
                &worker.id,
                remote_build_id,
                &wrapper_id,
                None,
            ));
        }
        durable_lease
            .ensure_released_for_retry()
            .context(crate::transfer::RemoteExecutionUnconfirmed)?;
        // Worker-fault failure: try a bigger/different worker before going terminal.
        admission_start = Instant::now();
        let spare_before = retry_budget.spare_placements;
        let retry_selection = try_retry_on_bigger_worker(
            &mut retry_budget,
            &fault,
            &config.general.socket_path,
            &selection_project,
            core_request,
            config.compilation.disk_headroom_gib,
            &remote_command,
            toolchain.as_ref(),
            required_runtime,
            command_priority,
            &tried_workers,
            &preferred_workers,
            classification.kind == Some(CompilationKind::Job),
            &required_tools,
            &source_topology,
            source_mode,
            &durable_lease,
            release_acknowledged.then_some(remote_build_id),
            &reporter,
        )
        .await?;
        match retry_selection {
            RetryWorkerSelection::Selected {
                response: next_response,
                worker_id: next_worker,
            } => {
                let spare = retry_budget.spare_placements;
                let attempt = if spare < spare_before {
                    format!("extra try, {spare} more left")
                } else {
                    format!(
                        "attempt {}/{}",
                        retry_budget.attempt, retry_budget.max_attempts
                    )
                };
                if let Some(disk_refusal) = fault.disk_refusal {
                    warn!(
                        failed_worker = %fault.failed_worker,
                        next_worker = %next_worker,
                        attempt = retry_budget.attempt,
                        max_attempts = retry_budget.max_attempts,
                        free_bytes = disk_refusal.free_bytes,
                        budget_bytes = disk_refusal.max_growth_bytes,
                        min_free_bytes = disk_refusal.min_free_bytes,
                        admission_contention = disk_refusal.is_admission_contention,
                        "Remote build {} on {}; retrying on eligible worker {} ({})",
                        fault.log_reason,
                        fault.failed_worker,
                        next_worker,
                        attempt
                    );
                    reporter.summary(&format!(
                        "[RCH] retry on eligible worker {} ({attempt}) after {} on {}",
                        next_worker, fault.log_reason, fault.failed_worker
                    ));
                } else {
                    warn!(
                        "Remote build {} on {}; retrying on worker {} ({})",
                        fault.log_reason, fault.failed_worker, next_worker, attempt
                    );
                    reporter.summary(&format!(
                        "[RCH] retry on worker {} ({attempt}) after {} on {}",
                        next_worker, fault.log_reason, fault.failed_worker
                    ));
                }
                current_query_preferred = vec![next_worker];
                response = *next_response;
                continue;
            }
            RetryWorkerSelection::TemporarilyUnavailable { worker_ids }
                if matches!(
                    &fault.on_exhaust,
                    RemoteFaultExhaustAction::RefuseSourceTopology { .. }
                ) =>
            {
                durable_lease.acknowledge_terminal()?;
                let workers = worker_ids
                    .iter()
                    .map(WorkerId::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                reporter.summary_critical(&format!(
                    "[RCH] incompatible worker {} remains excluded for this mapping; \
                     other workers are temporarily busy ({workers}); remote admission is retryable \
                     only if the owner confirms every attempt was released without starting, \
                     policy allows it and retry budget remains",
                    fault.failed_worker
                ));
                emit_exec_envelope(&ExecResultEnvelope {
                    api_version: "1.0",
                    command: &remote_command,
                    outcome: "refused",
                    location: "remote",
                    fallback_reason: Some("compatible_workers_busy"),
                    worker_id: None,
                    remote_exit_code: None,
                    measurements: measurements.finish(exec_start.elapsed()),
                    result_dirs: exec_dir_stats.as_deref(),
                    error_code: None,
                    admission: None,
                    refusal: Some(
                        ExecRefusal::new(RefusalSource::Capacity)
                            .with_history(&wrapper_id, &attempts),
                    ),
                });
                exit_process(EXIT_REMOTE_REQUIRED_REFUSED);
            }
            RetryWorkerSelection::TemporarilyUnavailable { .. }
            | RetryWorkerSelection::Exhausted => {}
        }

        // Retries exhausted (or no bigger worker available): terminal action.
        match fault.on_exhaust {
            RemoteFaultExhaustAction::RefuseSourceTopology { summary } => {
                reporter.summary_critical(&summary);
                durable_lease.acknowledge_terminal()?;
                let refusal = ExecRefusal::new(RefusalSource::SourceTopology)
                    .with_history(&wrapper_id, &attempts);
                emit_exec_envelope(&ExecResultEnvelope {
                    api_version: "1.0",
                    command: &remote_command,
                    outcome: "refused",
                    location: "remote",
                    fallback_reason: Some("source_topology_incompatible"),
                    worker_id: Some(fault.failed_worker.as_str()),
                    remote_exit_code: None,
                    measurements: measurements.finish(exec_start.elapsed()),
                    result_dirs: exec_dir_stats.as_deref(),
                    error_code: refusal.error_code().as_deref(),
                    refusal: Some(refusal),
                    admission: durable_lease.machine_admission_reference(
                        &wrapper_id,
                        remote_build_id,
                        &fault.failed_worker,
                    )?,
                });
                exit_process(EXIT_BUILD_ERROR);
            }
            RemoteFaultExhaustAction::ExitWithCode {
                code,
                summary,
                error_code,
            } => {
                warn!(
                    "No other worker was available after {} attempt(s); surfacing exit {}",
                    retry_budget.attempt, code
                );
                // Terminal non-zero exit: the line explaining it must reach the
                // agent even at stock visibility (rch#31).
                reporter.summary_critical(&summary);
                if let Some(refusal) = resource_refusal {
                    record_hook_incident(&build_exhausted_admission_refusal_incident(
                        &command,
                        refusal,
                        code,
                        &tried_workers,
                        &summary,
                        strict_remote_for_exhausted_admission(require_remote, job),
                        now_unix_ms(),
                    ));
                } else {
                    // Its last worker failed it. The code can still be 101.
                    crate::command_ledger::end(CommandResult::NoResult, Some(code));
                }
                if release_acknowledged && let Err(error) = durable_lease.acknowledge_terminal() {
                    warn!(
                        "Failed to persist acknowledged durable lease terminal state: {}",
                        error
                    );
                }
                emit_exec_envelope(&ExecResultEnvelope {
                    api_version: "1.0",
                    command: &remote_command,
                    outcome: if resource_refusal.is_some() {
                        "refused"
                    } else {
                        "completed"
                    },
                    location: "remote",
                    fallback_reason: resource_refusal.map(ResourceRefusal::phase),
                    worker_id: Some(fault.failed_worker.as_str()),
                    remote_exit_code: resource_refusal.is_none().then_some(code),
                    measurements: measurements.finish(exec_start.elapsed()),
                    result_dirs: exec_dir_stats.as_deref(),
                    error_code,
                    refusal: resource
                        .map(|(_, refusal)| refusal.with_history(&wrapper_id, &attempts)),
                    admission: durable_lease.machine_admission_reference(
                        &wrapper_id,
                        remote_build_id,
                        &fault.failed_worker,
                    )?,
                });
                exit_process(code);
            }
            RemoteFaultExhaustAction::ExitWithEnvRemediation {
                code,
                summary,
                remediation,
            } => {
                warn!(
                    "Remote build failed (worker environment) and no other worker was available after {} attempt(s); surfacing exit {}",
                    retry_budget.attempt, code
                );
                // Terminal non-zero exit: the line explaining it must reach the
                // agent even at stock visibility (rch#31).
                reporter.summary_critical(&summary);
                reporter.verbose(&remediation);
                if release_acknowledged && let Err(error) = durable_lease.acknowledge_terminal() {
                    warn!(
                        "Failed to persist acknowledged durable lease terminal state: {}",
                        error
                    );
                }
                emit_exec_envelope(&ExecResultEnvelope {
                    api_version: "1.0",
                    command: &remote_command,
                    outcome: "completed",
                    location: "remote",
                    fallback_reason: Some("worker_env_remediation"),
                    worker_id: Some(fault.failed_worker.as_str()),
                    remote_exit_code: Some(code),
                    measurements: measurements.finish(exec_start.elapsed()),
                    result_dirs: exec_dir_stats.as_deref(),
                    error_code: None,
                    refusal: None,
                    admission: durable_lease.machine_admission_reference(
                        &wrapper_id,
                        remote_build_id,
                        &fault.failed_worker,
                    )?,
                });
                exit_process(code);
            }
            RemoteFaultExhaustAction::GatedLocalFallback { reason, error } => {
                // Issue #63(c): --job admission counts as strict-remote here.
                let strict_remote = strict_remote_for_exhausted_admission(require_remote, job);
                warn!(
                    "Remote build failed on all {} tried worker(s); {}",
                    tried_workers.len(),
                    if allow_local_fallback && !strict_remote {
                        "falling back to local"
                    } else {
                        "refusing local fallback"
                    }
                );
                let mut reason = format!("{reason}; remote retries exhausted");
                if job && !require_remote {
                    reason = format!("job admission exhausted: {reason}");
                }
                let error = exhausted_retry_error(&tried_workers, error.as_deref());
                if release_acknowledged && let Err(error) = durable_lease.acknowledge_terminal() {
                    warn!(
                        "Failed to persist acknowledged durable lease terminal state: {}",
                        error
                    );
                }
                exit_with_gated_local_fallback(
                    &command,
                    &reporter,
                    &reason,
                    strict_remote,
                    allow_local_fallback,
                    error.as_deref(),
                    ExecRefusal::new(attempt_source).with_history(&wrapper_id, &attempts),
                );
            }
        }
    }
}

/// Whether the command asks Cargo for JSON records. They name files under the
/// worker's paths, so an ordinary job keeps them off the caller's stdout.
/// RCH_CARGO_JSON_STDOUT delivers them with the caller's paths.
fn requests_cargo_json(command: &str) -> bool {
    let words = shell_words::split(command).unwrap_or_default();
    let mut names_format = false;
    words.iter().take_while(|word| *word != "--").any(|word| {
        let format = match word.strip_prefix("--message-format") {
            Some("") => {
                names_format = true;
                return false;
            }
            Some(value) => value.strip_prefix('='),
            None if names_format => Some(word.as_str()),
            None => None,
        };
        names_format = false;
        format.is_some_and(|format| format.split(',').any(|part| part.starts_with("json")))
    })
}

#[derive(Clone, Copy)]
struct HookReporter {
    visibility: OutputVisibility,
    cargo_json_stdout: bool,
    program_stdout: bool,
}

impl HookReporter {
    fn new(visibility: OutputVisibility) -> Self {
        Self {
            visibility,
            cargo_json_stdout: false,
            program_stdout: false,
        }
    }

    fn with_cargo_json_stdout(mut self, enabled: bool) -> Self {
        self.cargo_json_stdout = enabled;
        self
    }

    /// Deliver the remote program's stdout on this process's stdout, as a
    /// local run would. Otherwise it goes to stderr.
    fn with_program_stdout(mut self, enabled: bool) -> Self {
        self.program_stdout = enabled;
        self
    }

    fn summary(&self, message: &str) {
        if self.visibility != OutputVisibility::None {
            let _ = writeln!(io::stderr().lock(), "{message}");
        }
    }

    /// Stream worker output verbatim, including partial lines. Failure to
    /// display it must never interrupt receipt capture or worker release.
    fn stream_stderr(chunk: &str) {
        let _ = io::stderr().lock().write_all(chunk.as_bytes());
    }

    /// Pass on the remote program's stdout. Returns false once the caller's
    /// stdout takes no more. Like a display failure, that must never interrupt
    /// receipt capture or worker release, so later output is dropped.
    fn stream_stdout(chunk: &str) -> bool {
        let mut stdout = io::stdout().lock();
        let written = stdout
            .write_all(chunk.as_bytes())
            .and_then(|()| stdout.flush());
        if let Err(error) = &written
            && error.kind() != io::ErrorKind::BrokenPipe
        {
            // `| head` closes the pipe on purpose. A full disk is news.
            let _ = writeln!(
                io::stderr().lock(),
                "[RCH] cannot write the program's output to stdout: {error}; the rest of it is lost"
            );
        }
        written.is_ok()
    }

    /// Critical diagnostics must bypass the progress visibility setting.
    fn summary_critical(&self, message: &str) {
        // Even a full diagnostic sink must leave the exit status and the
        // execution receipt on stdout intact.
        let _ = writeln!(io::stderr().lock(), "{message}");
    }

    fn verbose(&self, message: &str) {
        if self.visibility == OutputVisibility::Verbose {
            let _ = writeln!(io::stderr().lock(), "{message}");
        }
    }
}

// ============================================================================
// Daemon Auto-Start (Self-Healing)
// ============================================================================
//
// The bounded daemon-autostart cluster (lock/cooldown/spawn/health-probe/
// socket-wait) lives in the `auto_start` submodule. `try_auto_start_daemon`
// is its cross-module entry point (called from `run_exec` below);
// `alternate_default_sockets` lets `rch doctor` find a daemon that another
// environment started on its own default socket (#69).
mod auto_start;
pub(crate) use auto_start::alternate_default_sockets;

// The build-heartbeat / progress-reporting cluster (the periodic snapshot, the
// background loop, the progress-counter bump, and the socket send) lives in the
// `progress_reporting` submodule. Its `BuildHeartbeatLoop` /
// `mark_heartbeat_progress` are consumed by `execute_remote_compilation`, which
// now lives in the sibling `transfer_orchestration` submodule and imports them
// directly.
mod progress_reporting;

// The remote-build execution pipeline (`execute_remote_compilation` plus its leaf
// telemetry-forwarding helpers) lives in the `transfer_orchestration` submodule.
// `execute_remote_compilation` is imported so `run_hook` / `run_exec` call it
// unqualified.
mod go_workspace;
mod node_workspace;
mod overlay_copy;
use overlay_copy::exit_process;
mod transfer_orchestration;
use transfer_orchestration::execute_remote_compilation;
use transfer_orchestration::recovery::UploadedFile;
#[cfg(unix)]
pub(crate) use transfer_orchestration::recovery::inspect_result;
pub(crate) use transfer_orchestration::recovery::{
    abandoned_result_destination, command_without_outputs, daemon_absence_is_conclusive,
    recover_job, recover_job_cargo_json, recover_job_locally, recover_job_without_outputs,
    retained_job_result, unix_ms_now,
};

// Exact source-byte manifest construction and worker-side re-verification for
// `rch exec --source-content-receipt` proof runs.
mod repo_updater;

// The offload-pipeline SSH primitives (`run_offload_ssh_command`, the remote
// topology-enforcement preflight, and the mock-mode skip gate) live in the
// `ssh` submodule. They are consumed only by the sibling submodules
// (`dependency_closure`, `transfer_orchestration`, `repo_updater`) import what
// they need directly from `super::ssh`, and the doctor's mirror-ownership probe
// consumes the same items via `crate::hook::ssh`, so the module stays
// crate-internal (`pub(crate)`) rather than fully private.
pub(crate) mod ssh;
pub(crate) use ssh::SourceAuthorityNamespace;

/// Worker setup can change a shared ancestor of many source trees. Give each
/// explicit mutation the same durable exclusion and activity draining as a
/// build, including when SSH stops reporting before the command finishes.
pub(crate) async fn run_owned_worker_topology_command(
    worker: &WorkerConfig,
    canonical_root: &Path,
    alias_root: &Path,
    command: &str,
) -> anyhow::Result<Output> {
    let mut roots = [canonical_root, alias_root]
        .into_iter()
        .map(|root| {
            root.to_str()
                .map(str::to_owned)
                .context("worker topology root is not a UTF-8 path")
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    roots.sort();
    roots.dedup();
    let identity = uuid::Uuid::new_v4().simple().to_string();
    let activity_command = ssh::wrap_remote_source_activity(command, &identity)?;
    let guard = match ssh::acquire_remote_source_authority_lock(
        worker,
        &roots,
        None,
        &identity,
        Duration::from_secs(30),
    )
    .await
    {
        Ok(guard) => guard,
        Err(acquisition_error) => {
            // No command was dispatched, but a delayed holder may still gain
            // its kernel locks. Fence that exact intent before reporting that
            // setup failed; a missing acknowledgment is not absent ownership.
            let cancellation = async {
                if ssh::cancel_remote_source_authority_intent(
                    worker,
                    &roots,
                    &identity,
                    SourceAuthorityNamespace::Current,
                )
                .await?
                {
                    ssh::finish_cancel_remote_source_authority_intent(
                        worker,
                        &roots,
                        &identity,
                        SourceAuthorityNamespace::Current,
                    )
                    .await?;
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;
            return match cancellation {
                Ok(()) => Err(acquisition_error.context("worker topology setup was not started")),
                Err(cancellation_error) => Err(acquisition_error.context(format!(
                    "worker topology intent {identity} on {} remains unresolved; source ownership is retained: {cancellation_error:#}",
                    worker.id,
                ))),
            };
        }
    };
    let result =
        ssh::run_offload_ssh_command(worker, &activity_command, Duration::from_secs(30)).await;
    // Release waits for the activity supervisor even after a transport error.
    // A command arriving later must recheck the now-released token and refuse.
    // If draining cannot be proved, keep the durable claim and name it instead
    // of allowing a later build to share a changing topology.
    guard.release().await.with_context(|| {
        format!(
            "worker topology intent {identity} on {} could not acknowledge release; inspect the retained source claim before retrying setup",
            worker.id,
        )
    })?;
    result
}

// The dependency-closure sync planning + remote dependency-preflight cluster
// (sync-closure plan/manifest, sync-topology predicates, cargo manifest/workspace
// parsers, and the remote dependency-manifest verifier) lives in the
// `dependency_closure` submodule. The dependency-preflight types/consts below are
// consumed by `build_dependency_runtime_fail_open_report` and the `run_hook` /
// `run_exec` error downcasts; the sibling `transfer_orchestration` imports the
// sync-closure planners + verifier directly from `super::dependency_closure`.
mod dependency_closure;

use dependency_closure::{
    DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION, DEPENDENCY_PREFLIGHT_CODE_POLICY,
    DEPENDENCY_PREFLIGHT_CODE_TIMEOUT, DEPENDENCY_PREFLIGHT_CODE_UNKNOWN,
    DEPENDENCY_PREFLIGHT_REMEDIATION_MATERIALIZATION, DEPENDENCY_PREFLIGHT_REMEDIATION_POLICY,
    DEPENDENCY_PREFLIGHT_REMEDIATION_TIMEOUT, DEPENDENCY_PREFLIGHT_REMEDIATION_UNKNOWN,
    DEPENDENCY_PREFLIGHT_SCHEMA_VERSION, DependencyPreflightEvidence, DependencyPreflightFailure,
    DependencyPreflightReport, DependencyPreflightStatus,
};

// Exact source-byte manifest construction and worker-side re-verification for
// `rch exec --source-content-receipt` proof runs.
mod source_fidelity;
// The remote-execution result type (`RemoteExecutionResult`) and the outcome
// classifiers that interpret it live in the `remote_result` submodule. The four
// classifier fns below are consumed by `run_hook` / `run_exec`; the sibling
// `transfer_orchestration` constructs and returns `RemoteExecutionResult`
// directly from `super::remote_result`.
mod remote_result;
pub(crate) use remote_result::ExecResultEnvelope;
use remote_result::{
    ExecAdmissionReference, ExecMeasurements, ExecRefusal, ExecResultDirStat, RefusalAttempt,
    RefusalDisposition, RefusalSource, RuntimeSignal, SourceSyncReport, SourceSyncRoot,
    compiler_retry_allowed, detect_cargo_workspace_inheritance_failure,
    detect_worker_system_dependency_failure, emit_exec_envelope, emit_source_sync_envelope,
    is_runtime_fault_signal, is_toolchain_failure, killed_compiler_note, machine_output,
    remote_failure_is_disk_full, remote_failure_is_worker_fault, remote_run_result,
    retryable_runtime_signal, set_machine_output, signal_name, worker_failed_the_command,
};
use transfer_orchestration::recovery::result_inspection;
pub(crate) use transfer_orchestration::recovery::result_inspection::inspect_digests;

pub(crate) fn result_digest_schema() -> serde_json::Value {
    inspection_schema::<result_inspection::DigestReceipt>()
}

pub(crate) fn digest_lookup_schema() -> serde_json::Value {
    inspection_schema::<result_inspection::DigestLookup>()
}

fn inspection_schema<T: schemars::JsonSchema>() -> serde_json::Value {
    let generator = schemars::generate::SchemaSettings::draft07()
        .for_serialize()
        .with(|s| s.inline_subschemas = true)
        .into_generator();
    serde_json::json!(generator.into_root_schema_for::<T>())
}

// The remote cargo target-dir resolution / naming / command-rewrite cluster
// (CARGO_TARGET_DIR forwarding, the unique-per-job + stable-pooled remote dir
// names, and the helpers that strip a local target-dir from a delegated command)
// lives in the `cargo_target_dir` submodule. `run_hook` / `run_exec` call
// `resolve_forwarded_cargo_target_dir` + `rewrite_cargo_target_dir_command_for_remote`,
// and `add_cargo_isolation` shares `sanitize_cargo_home_token`, so those three are
// imported here; the sibling `transfer_orchestration` imports the dir-naming / env
// overrides directly from `super::cargo_target_dir`.
mod cargo_target_dir;
pub(crate) use cargo_target_dir::{
    cargo_disk_home_override, compiler_disk_home_override, job_disk_home_override,
    sanitize_cargo_home_token,
};
use cargo_target_dir::{
    resolve_forwarded_cargo_target_dir, rewrite_cargo_target_dir_command_for_remote,
};

// The remote artifact-pattern selection cluster (which files travel back from a
// worker, keyed on `CompilationKind` plus the command's cargo `--profile`
// selection, and the zero-build-output sync-back detector) lives in the
// `artifact_patterns` submodule. `get_artifact_patterns` /
// `get_custom_target_artifact_patterns` /
// `kind_produces_transferable_artifacts` have no non-test caller in `hook`
// itself — they are consumed by the sibling `transfer_orchestration`
// (`execute_remote_compilation`), which imports them directly, so nothing is
// re-exported into the non-test hook namespace here.
mod artifact_patterns;

// Cargo-emitted required files bind artifact delivery to the completed job.
pub(crate) mod cargo_output_contract;

// The retrieved-artifact executable-typing gate (GitHub #65) lives in the
// `artifact_triple` submodule: it types the files a successful sync-back placed
// in the local target tree against the triple the caller's build was for, so an
// unpinned offload to a foreign-platform worker can never leave an unrunnable
// binary behind a green existence check. Its entry points are consumed by the
// sibling `transfer_orchestration`, which imports them directly.
mod artifact_triple;

// The daemon selection-response wire-deserialization cluster (the `*Wire` DTOs,
// their `From` conversions into the `rch_common` domain types, and the
// protocol-version-checked parse entry point) lives in the `selection_response`
// submodule. `parse_selection_response` is the only cross-module item —
// `run_hook` / `run_exec` call it — so it is re-exported here; the wire types and
// validation helpers stay private to that submodule.
mod selection_response;
use selection_response::parse_selection_response;

// Build-timing history (persistence + offload-gating estimation) lives in the
// `timing_history` submodule. `record_build_timing` is the only item the hook
// hot path calls (two sites in the remote-classification path), so it is
// re-exported here; the on-disk model, the process-global cache, and the
// estimator surface stay `pub(super)` for the test suite and otherwise private.
mod timing_history;
use timing_history::record_build_timing;

// bd-2spi4: opt-in, bounded local execution when this machine's measured
// history says offloading is not faster (`compilation.local_slots`).
mod speed_gate;
pub(crate) use speed_gate::{SpeedGateDiagnosis, diagnose as diagnose_speed_gate};

// RABS B002: redacted invocation recorder — every completed offloaded
// build emits one B001 corpus record, off the SLO path, fail-open.
mod rabs_recorder;
pub(crate) use rabs_recorder::benchmark_request;
use rabs_recorder::record_invocation;

// The daemon IPC client (worker-selection / release / build-record requests
// over the `rchd` Unix socket, plus request-timeout + queue-when-busy policy
// helpers) lives in the `daemon_ipc` submodule. `query_daemon` / `release_worker`
// are re-exported `pub(crate)` because `commands::status` also calls them;
// `record_build` / `queue_when_busy_enabled` are re-exported for the hook hot
// path. The timeout helpers and `urlencoding_encode` stay `pub(super)` for tests.
mod daemon_ipc;
pub(crate) use daemon_ipc::{
    RestartAdmissionWait, query_admission_preview, query_daemon, query_daemon_dry_run_excluding,
    release_worker, restart_admission_is_closed, restart_admission_wait_bound,
    wait_for_restart_admission,
};

/// Extract the human-readable refusal detail from a `live_checkout_sync_guard`
/// stderr payload (`RCH_SYNC_LIVE_CHECKOUT_REFUSED: <path> (<detail>); ...`).
pub(crate) fn parse_live_checkout_refusal_stderr(stderr: &str) -> Option<String> {
    let line = stderr
        .lines()
        .find_map(|line| line.strip_prefix("RCH_SYNC_LIVE_CHECKOUT_REFUSED: "))?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_hint = trimmed
        .strip_suffix("; use an isolated source mirror")
        .unwrap_or(trimmed)
        .trim();
    Some(without_hint.to_owned())
}

/// Strictly read-only preflight probe for `rch diagnose` (`bd-1tash`): run
/// `live_checkout_sync_guard` on the candidate Unix worker over SSH with a
/// short bounded timeout to detect whether that worker holds a live Git
/// checkout at `remote_path` before a real build would be deterministically
/// refused with status 73.
///
/// Returns `Some(detail)` ONLY when the remote guard explicitly exits 73 with
/// the `RCH_SYNC_LIVE_CHECKOUT_REFUSED:` marker. Mock workers, Windows workers,
/// SSH errors, and timeouts return `None` (never falsely excluding a worker or
/// hanging `rch diagnose`).
pub(crate) async fn probe_worker_live_checkout(
    worker: &rch_common::SelectedWorker,
    remote_path: &str,
    transfer: &rch_common::TransferConfig,
) -> Option<String> {
    if worker.declared_os.as_deref() == Some("windows") || worker.project_lane > 0 {
        return None;
    }
    let worker_config = rch_common::WorkerConfig {
        id: worker.id.clone(),
        host: worker.host.clone(),
        user: worker.user.clone(),
        identity_file: worker.identity_file.clone(),
        total_slots: worker.slots_available.max(1),
        priority: 0,
        tags: worker
            .declared_os
            .as_ref()
            .map(|os| vec![format!("{}{os}", rch_common::OS_TAG_PREFIX)])
            .unwrap_or_default(),
        tools: Vec::new(),
        remote_base: worker.remote_base.clone(),
    };
    if ssh::should_skip_remote_preflight(&worker_config) {
        return None;
    }
    let target = crate::transfer::preflight_target_scan(Path::new(remote_path), transfer, false);
    let script = format!(
        "{}\n",
        crate::transfer::live_checkout_sync_guard(remote_path, target)
    );
    let timeout = rch_common::timing::scale_duration(Duration::from_secs(3));
    let output = match ssh::run_offload_ssh_command_with_stdin(
        &worker_config,
        "sh -s",
        script.as_bytes(),
        timeout,
    )
    .await
    {
        Ok(output) => output,
        Err(error) => {
            debug!(
                worker = %worker.id,
                remote_path = %remote_path,
                %error,
                "Read-only live-checkout diagnostic probe did not complete; keeping selection"
            );
            return None;
        }
    };
    if output.status.code() != Some(73) {
        return None;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_live_checkout_refusal_stderr(&stderr)
}
use daemon_ipc::{
    disable_worker_for_fault, queue_when_busy_enabled, record_build, release_worker_with_fault,
    reported_classification_us,
};

// Command-string parsing utilities (tokenization + cargo flag/env analyzers +
// offload core estimation) live in the `command_parsing` submodule.
// `cargo_job_count_for_command` / `estimate_cores_for_command` are re-exported
// `pub(crate)` because `commands::status` also calls them; the `--test-threads` /
// `-j` / `--ignored` / `--exact` / filtered-test detectors stay `pub(super)` for
// the test suite, and the numeric `parse_*` helpers stay module-private.
mod command_parsing;
pub(crate) use command_parsing::{
    ChainDirectory, PreviewCommand, cargo_job_count_for_command, cargo_scheduling_prefix,
    estimate_cores_for_command, exec_requires_remote, extract_project_name,
    extract_project_name_with_policy, job_estimate_is_default, join_exec_command,
    lease_command_fingerprint, local_fallback_forbidden, preferred_workers,
    project_topology_local_reason, role_requires_remote, shell_operator_refusal,
};
use command_parsing::{exec_argv, is_shell_assignment, normalize_exec_command_parts};

// Human-facing job-output rendering (compile-summary panel, job banner, and the
// duration/speed/profile/target formatting + detection helpers) lives in the
// `formatting` submodule. `format_duration_ms` / `estimate_local_time_ms` are
// re-exported for the hook hot path; `emit_job_banner` / `render_compile_summary`
// / `cache_hit` / `detect_target_label` are pub(super) and imported directly by
// the sibling transfer-orchestration (and cargo_target_dir) modules.
mod formatting;
use formatting::{estimate_local_time_ms, format_duration_ms};

// Capacity-aware worker selection for the remote-failure fallback loop (FIX 1):
// on a worker-fault build failure `run_exec` retries on a bigger / higher-RAM
// worker rather than flooding the local orchestrator. The pure ranking lives in
// this submodule so it is unit-testable without a live daemon.
mod fallback_selection;
#[cfg(test)]
use fallback_selection::pick_bigger_worker;
use fallback_selection::{RetrySelectionStrategy, build_capacity_snapshots, pick_retry_worker};

fn is_test_kind(kind: Option<CompilationKind>) -> bool {
    matches!(
        kind,
        Some(
            CompilationKind::CargoTest
                | CompilationKind::CargoNextest
                | CompilationKind::BunTest
                | CompilationKind::GoTest
        )
    )
}

#[allow(dead_code)]
fn emit_first_run_message(worker: &SelectedWorker, remote_ms: u64, local_ms: Option<u64>) {
    let divider = "----------------------------------------";
    let remote = format_duration_ms(Duration::from_millis(remote_ms));

    let estimate = if let Some(local_ms) = local_ms {
        let local = format_duration_ms(Duration::from_millis(local_ms));
        format!(" (local estimate ~{local})")
    } else {
        String::new()
    };
    HookReporter::stream_stderr(&format!(
        "\n{divider}\nFirst remote build complete!\n\n\
         Your build ran on '{}' in {remote}{estimate}.\n\
         RCH will run silently in the background from now on.\n\n\
         To see build activity: rch status --jobs\n\
         To disable this message: rch config set first_run_complete true\n{divider}\n\n",
        worker.id
    ));
}

/// Exercise the owned Bash API with the same config loader as the raw hook.
#[cfg(test)]
async fn process_hook(input: HookInput) -> HookOutput {
    rch_common::hook_decision::process_hook_with_jobs_hint(
        input,
        crate::config::may_have_configured_job_rules,
        load_config,
    )
}

fn selection_cancelled_before_start(response: &SelectionResponse) -> bool {
    response.worker.is_none()
        && response.build_id.is_none()
        && matches!(&response.reason, SelectionReason::SelectionError(reason) if reason == "job_cancelled_before_start")
}

#[allow(dead_code)]
#[allow(clippy::too_many_arguments)] // Pipeline wiring favors explicit params.
async fn handle_selection_response(
    response: SelectionResponse,
    command: &str,
    config: &rch_common::RchConfig,
    reporter: &HookReporter,
    toolchain: Option<&ToolchainInfo>,
    classification_kind: Option<CompilationKind>,
    project: &str,
    estimated_cores: u32,
) -> HookOutput {
    let corpus_start = rabs_recorder::Boundary::now();
    if selection_cancelled_before_start(&response) {
        reporter.summary("[RCH] cancelled before remote admission");
        return HookOutput::allow_with_modified_command("exit 130".to_owned());
    }
    if let Some(summary) = source_topology_selection_refusal(&response) {
        reporter.summary_critical(&summary);
        return HookOutput::allow_with_modified_command(format!("exit {EXIT_BUILD_ERROR}"));
    }
    // Check if a worker was assigned
    let Some(worker) = response.worker else {
        // No worker available - graceful fallback to local execution
        warn!(
            "⚠️ RCH: No remote workers available ({}), executing locally",
            response.reason
        );
        reporter.summary(&format!("[RCH] local ({})", response.reason));
        return HookOutput::allow();
    };

    info!(
        "Selected worker: {} at {}@{} ({} slots remaining after reservation, speed {:.1})",
        worker.id, worker.user, worker.host, worker.slots_available, worker.speed_score
    );
    reporter.verbose(&format!(
        "[RCH] selected {}@{} ({} slots remaining after reservation, speed {:.1})",
        worker.user, worker.host, worker.slots_available, worker.speed_score
    ));
    let invocation_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let command_tokens = parse_command_tokens(command, reporter);
    let forwarded_cargo_target_dir = resolve_forwarded_cargo_target_dir(
        classification_kind,
        &invocation_cwd,
        reporter,
        command_tokens.as_deref(),
    );
    let remote_command = rewrite_cargo_target_dir_command_for_remote(
        command,
        command_tokens.as_deref(),
        forwarded_cargo_target_dir.as_ref(),
        reporter,
    );

    // Execute remote compilation pipeline
    let topology_policy = config.path_topology.to_policy();
    let remote_start = Instant::now();
    let result = execute_remote_compilation(
        &worker,
        &remote_command,
        config.transfer.clone(),
        config.environment.allowlist.clone(),
        config.environment.forward_cargo_profile_settings,
        forwarded_cargo_target_dir,
        &config.compilation,
        toolchain,
        classification_kind,
        reporter,
        &config.general.socket_path,
        config.output.color_mode,
        response.build_id,
        None,
        None,
        &topology_policy,
        None,
        false,
        false,
        &[],
        None,
        false,
        &[],
        config.remediation.pooled_target.reaper_pooled_idle_hours,
        config.remediation.pooled_target.store_base.as_deref(),
        config.remediation.pooled_target.pooling_enabled,
    )
    .await;
    let remote_elapsed = remote_start.elapsed();
    let corpus_end = rabs_recorder::Boundary::now();

    // Neither ownership uncertainty nor pending local retirement authorizes
    // a terminal release or another execution of the same invocation.
    let retain_recovery_ownership = result
        .as_ref()
        .err()
        .is_some_and(requires_recovery_before_release);
    let release_exit_code = result
        .as_ref()
        .map(|ok| ok.exit_code)
        .unwrap_or_else(remote_failure_exit_code);
    // Add total elapsed time to the timing breakdown
    let release_timing = result.as_ref().ok().map(|ok| {
        let mut timing = ok.timing.clone();
        timing.total = Some(remote_elapsed);
        timing
    });
    let runtime_signal = result
        .as_ref()
        .ok()
        .and_then(|completed| retryable_runtime_signal(completed, classification_kind, command));
    let runtime_fault = runtime_signal.is_some_and(|s| is_runtime_fault_signal(s.number()));
    let mut release_faults = remote_release_faults(&result, &worker.id);
    release_faults.worker_fault |= runtime_fault;
    // Keep the active owner available to authenticate this health report even
    // when a verified pre-execution refusal permits the following release.
    if result
        .as_ref()
        .err()
        .is_some_and(is_remote_process_observation_failure)
        && !worker
            .declared_os
            .as_deref()
            .is_some_and(|os| os.eq_ignore_ascii_case("windows"))
        && let Some(build_id) = response.build_id
        && let Err(error) = daemon_ipc::report_process_observation_failure(
            &config.general.socket_path,
            &worker.id,
            build_id,
            None,
        )
        .await
    {
        warn!(worker = %worker.id, %error, "Could not persist process-observation bypass");
    }
    if runtime_fault {
        if let Some(build_id) = response.build_id {
            if let Err(error) = daemon_ipc::report_runtime_execution_failure(
                &config.general.socket_path,
                &worker.id,
                build_id,
                None,
            )
            .await
            {
                warn!(worker = %worker.id, %error, "Could not persist SIGILL runtime bypass");
            }
        } else {
            warn!(worker = %worker.id, "Cannot authenticate SIGILL runtime report without a build owner");
        }
    }
    if retain_recovery_ownership {
        warn!(
            "Invocation requires recovery before release; retaining worker {} ownership",
            worker.id
        );
    } else if let Err(e) = release_worker_with_fault(
        &config.general.socket_path,
        &worker.id,
        estimated_cores,
        response.build_id,
        Some(release_exit_code),
        None,
        remote_release_transfer(&result),
        release_timing.as_ref(),
        None,
        release_faults,
    )
    .await
    {
        warn!("Failed to release worker slots: {}", e);
    }

    match result {
        Ok(result) => {
            // RABS B002: every COMPLETED offloaded invocation (success,
            // test failure, build error alike) joins the corpus. Off the
            // SLO path via spawn_blocking; fail-open inside.
            {
                let command_for_corpus = command.to_string();
                let cwd_for_corpus = invocation_cwd.clone();
                let completion = rabs_recorder::Completion::from_result(&result);
                let duration_ms = result.duration_ms;
                tokio::task::spawn_blocking(move || {
                    record_invocation(
                        rabs_recorder::Arguments::Opaque(&command_for_corpus),
                        &cwd_for_corpus,
                        classification_kind,
                        completion,
                        duration_ms,
                        (corpus_start, corpus_end),
                        None,
                    );
                });
            }
            if result.exit_code == 0 {
                // Command succeeded remotely - replace with no-op for transparency
                // The agent already saw output via stderr, artifacts are local
                // Using allow+modified_command makes this completely transparent to the agent
                info!("Remote compilation succeeded, replacing with no-op for transparency");
                reporter.summary(&format!(
                    "[RCH] remote {} ({})",
                    worker.id,
                    format_duration_ms(remote_elapsed)
                ));

                // Record successful build for cache affinity
                let is_test = classification_kind
                    .map(|kind| kind.is_test_command())
                    .unwrap_or(false);
                if let Err(e) =
                    record_build(&config.general.socket_path, &worker.id, project, is_test).await
                {
                    warn!("Failed to record build: {}", e);
                }

                // Record timing for future gating decisions (bd-mnhp: spawn_blocking for file I/O)
                let project_for_timing = project.to_string();
                let duration = result.duration_ms;
                tokio::task::spawn_blocking(move || {
                    record_build_timing(&project_for_timing, classification_kind, duration, true);
                });

                if !config.output.first_run_complete {
                    let local_estimate =
                        estimate_local_time_ms(result.duration_ms, worker.speed_score);
                    emit_first_run_message(&worker, result.duration_ms, local_estimate);
                    if let Err(e) = crate::config::set_first_run_complete(true) {
                        warn!("Failed to persist first_run_complete: {}", e);
                    }
                }

                // Replace original command with a no-op - agent thinks command ran locally
                HookOutput::allow_with_modified_command("true")
            } else if let Some(failure) = &result.collection_failure {
                HookOutput::deny(format!(
                    "{} Remote command exited {} but output collection failed (exit {}). Do not replay the command locally.",
                    failure.code.code_string(),
                    failure.payload_exit_code,
                    result.exit_code
                ))
            } else if result.deadline_triggered {
                reporter.summary(&format!(
                    "[RCH] remote {} exceeded its configured deadline (exit {}); not retrying",
                    worker.id, result.exit_code
                ));
                HookOutput::deny(format!(
                    "Remote compilation exceeded its configured deadline (exit {}). Do not rerun locally. Inspect the original job and verify its outputs. {}.",
                    result.exit_code,
                    time_limit_advice(&config.compilation, classification_kind)
                ))
            } else if is_toolchain_failure(&result.stderr, result.exit_code)
                && compiler_retry_allowed(classification_kind, command)
            {
                // Toolchain failure - fall back to local execution
                warn!(
                    "Remote toolchain failure detected (exit {}), falling back to local",
                    result.exit_code
                );
                reporter.summary(&format!("[RCH] local (toolchain missing on {})", worker.id));
                HookOutput::allow()
            } else {
                // Command failed remotely - still deny to prevent re-execution
                // The agent saw the error output via stderr
                //
                // Exit code semantics:
                // - 101: Test failures (cargo test ran but tests failed)
                // - 1: Build/compilation error
                // - 128+N: May be a normal exit. Only a wait can prove a signal.
                let exit_code = result.exit_code;

                // Check for topology-specific Cargo workspace inheritance before
                // falling back to generic build/test failure text.
                if let Some(workspace_failure) =
                    detect_cargo_workspace_inheritance_failure(&result.stderr, exit_code)
                {
                    let error = ErrorCode::BuildCargoWorkspaceInheritance;
                    warn!(
                        "Remote Cargo workspace-inheritance failure on {} [{}]: {}",
                        worker.id,
                        error.code_string(),
                        workspace_failure.log_detail()
                    );
                    reporter.summary(&format!(
                        "[RCH] remote {} failed [{}] {}",
                        worker.id,
                        error.code_string(),
                        workspace_failure.summary()
                    ));
                    reporter.verbose(&format!(
                        "[RCH] remediation [{}]: {}",
                        error.code_string(),
                        workspace_failure.remediation()
                    ));
                } else if let Some(RuntimeSignal::Supervised(signal)) = runtime_signal {
                    if is_runtime_fault_signal(signal) {
                        // Health was reported before release. This hook has
                        // no retry loop; preserve the original exit code.
                        warn!(
                            "Remote command killed by SIGILL on {}; cause unverified, runtime bypass requested",
                            worker.id
                        );
                    } else {
                        warn!(
                            "Remote command killed by signal {} ({}) on {}, replacing with exit code for transparency",
                            signal,
                            signal_name(signal),
                            worker.id
                        );
                    }
                    reporter.summary(&format!(
                        "[RCH] remote {} killed ({})",
                        worker.id,
                        signal_name(signal)
                    ));
                } else if let Some(RuntimeSignal::CargoChild(signal)) = runtime_signal {
                    // Distinguish Cargo's child signal from an ordinary test
                    // failure without guessing the hardware cause.
                    warn!(
                        "Remote command's child killed by {} on {} (cargo exit {}); cause unverified{}",
                        signal_name(signal),
                        worker.id,
                        exit_code,
                        if is_runtime_fault_signal(signal) {
                            ", runtime bypass requested"
                        } else {
                            ""
                        }
                    );
                    reporter.summary(&format!(
                        "[RCH] remote {} build child killed ({}; cause unverified)",
                        worker.id,
                        signal_name(signal)
                    ));
                } else if exit_code == EXIT_TEST_FAILURES {
                    // Cargo test exit 101: tests ran but some failed
                    info!(
                        "Remote tests failed (exit 101) on {}, replacing with exit code for transparency",
                        worker.id
                    );
                    reporter.summary(&format!(
                        "[RCH] remote {} tests failed{}",
                        worker.id,
                        killed_compiler_note(exit_code, &result.stderr)
                    ));
                } else if exit_code == EXIT_BUILD_ERROR {
                    // Build/compilation error
                    info!(
                        "Remote build error (exit 1) on {}, replacing with exit code for transparency",
                        worker.id
                    );
                    reporter.summary(&format!("[RCH] remote {} build error", worker.id));
                } else {
                    // Other non-zero exit code
                    info!(
                        "Remote command failed (exit {}) on {}, replacing with exit code for transparency",
                        exit_code, worker.id
                    );
                    reporter.summary(&format!(
                        "[RCH] remote {} failed (exit {})",
                        worker.id, exit_code
                    ));
                }

                // Still record timing for failed builds (useful for predictions)
                // bd-mnhp: spawn_blocking for file I/O
                let project_for_timing = project.to_string();
                let duration = result.duration_ms;
                tokio::task::spawn_blocking(move || {
                    record_build_timing(&project_for_timing, classification_kind, duration, true);
                });

                // Replace with exit command to preserve the exit code transparently
                // Agent already saw the error output, now they see the correct exit code
                HookOutput::allow_with_modified_command(format!("exit {}", exit_code))
            }
        }
        Err(e) => {
            if !is_remote_execution_unconfirmed(&e)
                && (e.is::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
                    || e.is::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
                    || e.is::<crate::transfer::RemoteBuildCancelled>())
            {
                reporter.summary_critical(&remote_pipeline_failure_summary(&worker.id, &e));
                return HookOutput::allow_with_modified_command(format!(
                    "exit {}",
                    remote_failure_exit_code(&e)
                ));
            }
            if let Some(preflight_err) = e.downcast_ref::<DependencyPreflightFailure>() {
                let evidence_summary = preflight_err.evidence_summary();
                info!(
                    "Dependency preflight blocked remote execution [{}], falling back to local; evidence='{}'",
                    preflight_err.reason_code, evidence_summary
                );
                reporter.summary(&format!(
                    "[RCH] local (dependency preflight {}: {}; evidence: {})",
                    preflight_err.reason_code, preflight_err.remediation, evidence_summary
                ));
                reporter.verbose(&format!(
                    "[RCH] dependency preflight report: {}",
                    preflight_err.report_json()
                ));
                return HookOutput::allow();
            }

            // Check if this is a transfer skip (not a failure, just too large/slow)
            if let Some(skip_err) = e.downcast_ref::<TransferError>()
                && let TransferError::TransferSkipped { reason } = skip_err
            {
                info!(
                    "Transfer skipped ({}), falling back to local execution",
                    reason
                );
                reporter.summary(&format!("[RCH] local ({})", reason));
                return HookOutput::allow();
            }

            if classify_remote_pipeline_failure(&e)
                == RemotePipelineFailurePolicy::FailClosedNoLocalFallback
            {
                warn!(
                    "Remote execution pipeline failed on {}; refusing local fallback: {:#}",
                    worker.id, e
                );
                // Issue #62: quarantine the worker when the post-timeout
                // remote cleanup could not be verified (possible orphan
                // holding the project's Cargo target lock).
                quarantine_worker_on_unverified_timeout_cleanup(
                    &e,
                    &config.general.socket_path,
                    &worker.id,
                    reporter,
                )
                .await;
                reporter.summary_critical(&remote_failure_summary_with_limit(
                    &worker.id,
                    &e,
                    &config.compilation,
                    classification_kind,
                ));
                return HookOutput::allow_with_modified_command(format!(
                    "exit {}",
                    EXIT_BUILD_ERROR
                ));
            }

            if let Some(failure) = source_topology_preflight_failure(&e, &worker.id) {
                reporter.summary_critical(&format!("[RCH] {failure}"));
                return HookOutput::allow_with_modified_command(format!("exit {EXIT_BUILD_ERROR}"));
            }

            // Pipeline failed - fall back to local execution
            warn!(
                "Remote execution pipeline failed: {}, falling back to local",
                e
            );
            // Issue #59: name the stalled phase and worker instead of the
            // generic line, so a silent sync stall is attributable from the
            // one summary line hook mode emits.
            if let Some(stall) = crate::transfer::find_source_sync_stall(&e) {
                reporter.summary(&format!(
                    "[RCH] local (source sync stalled on {} — phase {}, no output for {}s)",
                    worker.id,
                    stall.phase,
                    stall.silence.as_secs()
                ));
            } else {
                reporter.summary("[RCH] local (remote pipeline failed)");
            }
            HookOutput::allow()
        }
    }
}

fn command_priority_from_env(reporter: &HookReporter) -> CommandPriority {
    let Ok(raw) = std::env::var("RCH_PRIORITY") else {
        return CommandPriority::Normal;
    };

    match raw.parse::<CommandPriority>() {
        Ok(value) => value,
        Err(()) => {
            reporter.verbose(&format!(
                "[RCH] ignoring invalid RCH_PRIORITY={:?} (expected: low|normal|high)",
                raw
            ));
            CommandPriority::Normal
        }
    }
}

/// Convert a SelectedWorker to a WorkerConfig.
fn selected_worker_to_config(worker: &SelectedWorker) -> WorkerConfig {
    // Rebuild the reserved `os:<os>` tag from the daemon-propagated declared OS
    // so `WorkerPlatform::from_worker` can pick the Windows transport. Historical
    // workers report no OS and keep the empty (Posix) tag set.
    let tags = worker
        .declared_os
        .as_deref()
        .map(|os| vec![rch_common::os_tag(os)])
        .unwrap_or_default();
    WorkerConfig {
        id: worker.id.clone(),
        host: worker.host.clone(),
        user: worker.user.clone(),
        identity_file: worker.identity_file.clone(),
        remote_base: worker.remote_base.clone(),
        total_slots: worker.slots_available,
        priority: 100,
        tags,
        tools: Vec::new(),
    }
}

#[derive(Debug, Clone)]
struct DependencyRuntimePlan {
    sync_roots: Vec<PathBuf>,
    fail_open_decision: Option<DependencyRuntimeFailOpenDecision>,
}

#[derive(Debug, Clone)]
struct DependencyRuntimeFailOpenDecision {
    reason_code: &'static str,
    remediation: &'static str,
    detail: String,
}

fn text_indicates_timeout(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("timeout") || lower.contains("timed out")
}

fn classify_dependency_runtime_fail_open(
    plan: &DependencyClosurePlan,
) -> DependencyRuntimeFailOpenDecision {
    let has_policy_violation = plan
        .issues
        .iter()
        .any(|issue| issue.code == "path-policy-violation");
    let has_materialization_failure = plan
        .issues
        .iter()
        .any(|issue| issue.code == "materialization-closure-unavailable");
    let has_timeout = plan
        .fail_open_reason
        .as_deref()
        .is_some_and(text_indicates_timeout)
        || plan.issues.iter().any(|issue| {
            text_indicates_timeout(&issue.message)
                || issue
                    .diagnostics
                    .iter()
                    .any(|diag| text_indicates_timeout(diag))
        });

    let (reason_code, remediation) = if has_policy_violation {
        (
            DEPENDENCY_PREFLIGHT_CODE_POLICY,
            DEPENDENCY_PREFLIGHT_REMEDIATION_POLICY,
        )
    } else if has_materialization_failure {
        (
            DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION,
            DEPENDENCY_PREFLIGHT_REMEDIATION_MATERIALIZATION,
        )
    } else if has_timeout {
        (
            DEPENDENCY_PREFLIGHT_CODE_TIMEOUT,
            DEPENDENCY_PREFLIGHT_REMEDIATION_TIMEOUT,
        )
    } else {
        (
            DEPENDENCY_PREFLIGHT_CODE_UNKNOWN,
            DEPENDENCY_PREFLIGHT_REMEDIATION_UNKNOWN,
        )
    };

    let issue_codes = if plan.issues.is_empty() {
        "none".to_string()
    } else {
        plan.issues
            .iter()
            .map(|issue| issue.code.clone())
            .collect::<Vec<_>>()
            .join(",")
    };
    let fail_open_reason = plan
        .fail_open_reason
        .as_deref()
        .unwrap_or("no planner fail-open reason supplied");
    let detail = format!("planner fail-open reason={fail_open_reason}; issue_codes={issue_codes}");

    DependencyRuntimeFailOpenDecision {
        reason_code,
        remediation,
        detail,
    }
}

fn build_dependency_runtime_fail_open_report(
    worker: &WorkerConfig,
    normalized_project_root: &Path,
    decision: &DependencyRuntimeFailOpenDecision,
) -> DependencyPreflightReport {
    let status = if decision.reason_code == DEPENDENCY_PREFLIGHT_CODE_POLICY {
        DependencyPreflightStatus::PolicyViolation
    } else if decision.reason_code == DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION {
        DependencyPreflightStatus::MaterializationUnavailable
    } else if decision.reason_code == DEPENDENCY_PREFLIGHT_CODE_TIMEOUT {
        DependencyPreflightStatus::Timeout
    } else {
        DependencyPreflightStatus::Unknown
    };

    DependencyPreflightReport {
        schema_version: DEPENDENCY_PREFLIGHT_SCHEMA_VERSION,
        worker: worker.id.as_str().to_string(),
        verified: false,
        reason_code: Some(decision.reason_code),
        remediation: Some(decision.remediation),
        evidence: vec![DependencyPreflightEvidence {
            root: normalized_project_root.to_string_lossy().to_string(),
            manifest: normalized_project_root
                .join("Cargo.toml")
                .to_string_lossy()
                .to_string(),
            required_path: normalized_project_root
                .join("Cargo.toml")
                .to_string_lossy()
                .to_string(),
            required_kind: "manifest",
            status,
            reason_code: decision.reason_code,
            detail: decision.detail.clone(),
            is_primary: true,
        }],
    }
}

fn should_force_local_fallback_for_runtime_fail_open(reason_code: &str) -> bool {
    reason_code == DEPENDENCY_PREFLIGHT_CODE_POLICY
        || reason_code == DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION
}

fn command_uses_cargo_dependency_graph(kind: Option<CompilationKind>) -> bool {
    matches!(
        kind,
        Some(
            CompilationKind::CargoBuild
                | CompilationKind::CargoCheck
                | CompilationKind::CargoClippy
                | CompilationKind::CargoDoc
                | CompilationKind::CargoTest
                | CompilationKind::CargoNextest
                | CompilationKind::CargoBench
                // A zig cross-build consumes the same cargo dependency graph as
                // a plain build; omitting it here skipped sibling path-dep root
                // sync entirely, so every zigbuild of a workspace with external
                // path deps died with "failed to read <sibling>/Cargo.toml"
                // (hfdt aarch64 release leg, 2026-08-06).
                | CompilationKind::CargoZigbuild
        )
    )
}

fn normalize_dependency_root_for_runtime(
    root: &Path,
    policy: &PathTopologyPolicy,
) -> Option<PathBuf> {
    normalize_project_path_with_policy(root, policy)
        .ok()
        .map(|normalized| normalized.canonical_path().to_path_buf())
}

fn build_dependency_runtime_plan(
    normalized_project_root: &Path,
    kind: Option<CompilationKind>,
    reporter: &HookReporter,
    topology_policy: &PathTopologyPolicy,
) -> DependencyRuntimePlan {
    if !command_uses_cargo_dependency_graph(kind) {
        return DependencyRuntimePlan {
            sync_roots: vec![normalized_project_root.to_path_buf()],
            fail_open_decision: None,
        };
    }

    let plan = build_dependency_closure_plan_with_policy(normalized_project_root, topology_policy);
    if !plan.is_ready() {
        if let Some(reason) = &plan.fail_open_reason {
            reporter.verbose(&format!(
                "[RCH] dependency closure planner fail-open: {}",
                reason
            ));
        }
        for issue in &plan.issues {
            reporter.verbose(&format!(
                "[RCH] dependency closure issue {} ({:?}): {}",
                issue.code, issue.risk, issue.message
            ));
        }
        let decision = classify_dependency_runtime_fail_open(&plan);
        reporter.verbose(&format!(
            "[RCH] dependency planner fail-open decision [{}]: {}",
            decision.reason_code, decision.remediation
        ));
        return DependencyRuntimePlan {
            sync_roots: vec![normalized_project_root.to_path_buf()],
            fail_open_decision: Some(decision),
        };
    }

    let mut seen = std::collections::BTreeSet::<PathBuf>::new();
    let mut ordered = Vec::<PathBuf>::new();
    for action in &plan.sync_order {
        if let Some(root) =
            normalize_dependency_root_for_runtime(&action.package_root, topology_policy)
            && seen.insert(root.clone())
        {
            reporter.verbose(&format!(
                "[RCH] dependency root {} ({:?})",
                root.display(),
                action.metadata.reason
            ));
            ordered.push(root);
        }
    }

    if ordered.is_empty() {
        ordered.push(normalized_project_root.to_path_buf());
    }
    if !ordered.iter().any(|root| root == normalized_project_root) {
        ordered.push(normalized_project_root.to_path_buf());
    }

    DependencyRuntimePlan {
        sync_roots: ordered,
        fail_open_decision: None,
    }
}

fn parse_command_tokens(command: &str, reporter: &HookReporter) -> Option<Vec<String>> {
    match shell_words::split(command) {
        Ok(tokens) => Some(tokens),
        Err(error) => {
            reporter.verbose(&format!(
                "[RCH] failed to parse delegated command for CARGO_TARGET_DIR forwarding: {}",
                error
            ));
            None
        }
    }
}

/// Directly classified jobs retain their runtime capability requirements.
/// Opaque jobs retain their explicit-tool requirements and original command.
pub(crate) fn required_runtime_for_job(command: &str) -> RequiredRuntime {
    let classification = classify_command(command);
    if classification.command_prefix.is_some() {
        return RequiredRuntime::None;
    }
    required_runtime_for_kind(classification.kind)
}

/// Map a classification kind to required runtime.
pub(crate) fn required_runtime_for_kind(kind: Option<CompilationKind>) -> RequiredRuntime {
    match kind {
        Some(k) => match k {
            CompilationKind::CargoBuild
            | CompilationKind::CargoTest
            | CompilationKind::CargoCheck
            | CompilationKind::CargoClippy
            | CompilationKind::CargoDoc
            | CompilationKind::CargoNextest
            | CompilationKind::CargoBench
            | CompilationKind::Rustc => RequiredRuntime::Rust,

            // A zig cross-build is a cargo build, but plain `RequiredRuntime::Rust`
            // is NOT a sufficient gate: `needs_zig` is only enforced by
            // `assess_admissibility`, which the daemon's selection path never
            // calls (only fleet smoke tests and bypass recovery do). A Rust-capable
            // worker without `cargo-zigbuild` would therefore be selected and fail
            // with `error: no such command: 'zigbuild'` — which is not a rustup
            // message, so `is_toolchain_failure` doesn't recognize it and the
            // nonzero exit is surfaced to the user verbatim instead of falling open
            // to local. Zig's runtime requires usable Rust/Cargo plus both helpers.
            CompilationKind::CargoZigbuild => RequiredRuntime::Zig,

            CompilationKind::BunTest | CompilationKind::BunTypecheck => RequiredRuntime::Bun,

            CompilationKind::NixBuild => RequiredRuntime::Nix,

            // Go builds/tests/vets must carry the Go runtime so worker selection
            // gates them to a go-capable worker via `has_go()`. Falling through to
            // the `_ => None` catch-all would disable capability gating entirely and
            // dispatch `go build` to a worker with no Go toolchain.
            CompilationKind::GoBuild | CompilationKind::GoTest | CompilationKind::GoVet => {
                RequiredRuntime::Go
            }

            // `tsc` / `npx tsc` run under Node.
            CompilationKind::Tsc => RequiredRuntime::Node,

            _ => RequiredRuntime::None,
        },
        None => RequiredRuntime::None,
    }
}

/// Add per-worker CARGO_HOME isolation selected by the original command plan.
///
/// Shell wrappers can mention Cargo independently of the workload. The caller
/// carries the captured decision through those wrappers instead of classifying
/// the transformed command again.
pub(crate) fn add_cargo_isolation(command: &str, worker_id: &WorkerId, enabled: bool) -> String {
    if !enabled {
        return command.to_string();
    }

    // Durable per-worker CARGO_HOME (issue #42). The old scheme created a
    // unique CARGO_HOME per job and deleted it afterwards, which forced every
    // job to re-download the registry and — far worse — re-clone and re-pack
    // every Cargo *Git* dependency from scratch. For a large Git dependency
    // that pack step alone can exceed the external build timeout, so the job
    // is killed, the work is discarded, and the next attempt starts over: an
    // unbounded loop that never reaches compilation.
    //
    // A single per-worker cache dir fixes that: registry downloads and git
    // db/checkout state persist across jobs (and across timeout kills — a
    // completed fetch stays completed). Concurrent jobs on the same worker
    // coordinate through Cargo's own package-cache lock, which lives inside
    // the (now shared) CARGO_HOME — sharing the lock is what makes concurrent
    // cache access safe; the old per-job split actually defeated it.
    //
    // The staging base is resolved on the worker at execution time (honoring
    // $TMPDIR / /data/tmp / /tmp) rather than hardcoding /tmp, so these caches
    // don't eat RAM on tmpfs-/tmp hosts. `cargo_home` is therefore a shell
    // expression (`${RCH_CH_BASE}/rch-cargo-cache-…`) and must be double-quoted,
    // not shell-escaped, so `$RCH_CH_BASE` expands; the worker_id is sanitized
    // so the basename needs no further escaping. The durable dir deliberately
    // uses the `rch-cargo-cache-` prefix, NOT the legacy per-job
    // `rch-cargo-home-` prefix that orphan-cleanup passes match on — this dir
    // is not an orphan and must survive between jobs. Each job `touch`es the
    // cache dir so its top-level mtime doubles as a liveness signal for the
    // transfer-side janitor sweep (bd-wfumv): only caches unused for
    // WORKER_DURABLE_CACHE_PRUNE_MAX_AGE_MINS get reaped.
    //
    // `CARGO_NET_GIT_FETCH_WITH_CLI` routes Cargo's git-dependency fetches
    // through the git CLI when available: for pathological repositories the
    // libgit2 pack path can spin at ~100% CPU for over an hour where git
    // itself finishes in minutes.
    //
    // Cargo trims the cache itself, once a day at most and only while no other
    // build holds it. But it keeps unpacked sources and checkouts for a month
    // and Git repositories for three. Seven workers held 49 GB of Git data that
    // no build had used for two weeks (bd-c7rgk), so the ages below are shorter.
    // Only a nightly Cargo reads them; a stable one keeps its own. Downloaded
    // `.crate` files are left out: they are small, and a registry dependency
    // can be unpacked from them offline.
    //
    // Cargo goes by the uses recorded in this cache. So a linked `registry` or
    // `git`, which other Cargo homes use as well, keeps Cargo's longer ages,
    // and so does a command that names a CARGO_HOME of its own.
    let safe_worker_id = sanitize_cargo_home_token(worker_id.as_str());
    let cargo_home = rch_common::remote_cargo_cache_expr(&safe_worker_id);
    let quoted_cargo_home = format!("\"{cargo_home}\"");
    let base_prelude = rch_common::remote_cargo_home_base_prelude();
    let base_var = rch_common::RCH_CARGO_HOME_BASE_VAR;
    // rch's own guards around the command only read `$CARGO_HOME`.
    let names_a_home = command
        .match_indices("CARGO_HOME")
        .any(|(at, _)| !command[..at].ends_with(['$', '{']));
    let trim_ages = if names_a_home {
        String::new()
    } else {
        let days = rch_common::remediation_config::DEFAULT_GC_CARGO_CACHE_IDLE_DAYS;
        format!(
            "if [ ! -L {quoted_cargo_home}/registry ] && [ ! -L {quoted_cargo_home}/git ]; then export CARGO_UNSTABLE_GC=true CARGO_CACHE_GLOBAL_CLEAN_MAX_SRC_AGE={days}days CARGO_CACHE_GLOBAL_CLEAN_MAX_GIT_CO_AGE={days}days CARGO_CACHE_GLOBAL_CLEAN_MAX_GIT_DB_AGE={days}days; fi; "
        )
    };

    // Select the opt-in worker preparer before this command becomes opaque
    // inside the Cargo-home shell. Configuration guards prepare their own
    // inner Cargo invocation; the matcher leaves those shells unchanged.
    let prepared_command = rch_common::wrap_command_with_toolchain(command, None);
    let escaped_command = shell_escape::escape(prepared_command.into());
    let script = format!(
        "{base_var}=\"${{1:-}}\"; if [ -z \"${{{base_var}}}\" ]; then {base_prelude}; fi; mkdir -p {cargo_home} || exit $?; touch {cargo_home} 2>/dev/null || true; for rch_cache_dir in registry git; do if [ -L {cargo_home}/$rch_cache_dir ] && [ ! -e {cargo_home}/$rch_cache_dir ]; then (cd {cargo_home} && mkdir -p -- \"$(readlink -- \"$rch_cache_dir\")\") || exit $?; fi; done; export CARGO_HOME={cargo_home}; if command -v git >/dev/null 2>&1; then export CARGO_NET_GIT_FETCH_WITH_CLI=true; fi; {trim_ages}sh -c {command}",
        base_prelude = base_prelude,
        cargo_home = quoted_cargo_home,
        command = escaped_command
    );

    // The transfer layer may prepend `timeout ...` directly before this string.
    // Running the env assignment inside an explicit shell prevents `timeout`
    // from trying to exec `CARGO_HOME=...` as argv[0]. The wrapped command is
    // the script's final statement, so its exit status propagates unchanged.
    format!(
        "sh -c {} rch-cargo-cache \"${{{base_var}:-}}\"",
        shell_escape::escape(script.into())
    )
}

#[cfg(test)]
mod source_cancellation_retirement_tests {
    use super::*;

    fn settled_recipe() -> serde_json::Value {
        serde_json::json!({
            "returned": 137, "retired": true,
            "source_roots": ["/source"], "sources_released": true,
            "source_cancellation_settled": true,
            "future_custody": {"keep": "original"},
        })
    }

    fn lease(recipe: serde_json::Value) -> DurableJobLease {
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            11,
            None,
            None,
            1,
            false,
            true,
            "test".into(),
        );
        lease.admit(7, "worker1".into(), 1);
        lease.exit_code = Some(137);
        lease.recovery = Some(recipe);
        lease
    }

    #[test]
    fn settled_cancellation_preserves_absent_resource_defaults() {
        for explicit_defaults in [false, true] {
            let mut recipe = settled_recipe();
            if explicit_defaults {
                recipe["pair"] = serde_json::Value::Null;
                recipe["retire_root"] = serde_json::Value::Null;
                recipe["pair_released"] = serde_json::json!(false);
                recipe["tree_retired"] = serde_json::json!(false);
            }
            let before = recipe.clone();
            assert!(DurableLeaseWriter::cancellation_allows_retirement(&recipe));
            let lease = lease(recipe);
            DurableLeaseWriter::ensure_terminal_evidence(&lease, 137, None).unwrap();
            assert_eq!(lease.recovery.as_ref(), Some(&before));

            let mut no_source = before;
            no_source["source_roots"] = serde_json::json!([]);
            no_source
                .as_object_mut()
                .unwrap()
                .remove("sources_released");
            assert!(DurableLeaseWriter::cancellation_allows_retirement(
                &no_source
            ));
        }
    }

    #[test]
    fn cancellation_retirement_refuses_live_or_malformed_resource_evidence() {
        for (key, value) in [
            ("sources_released", serde_json::json!(false)),
            ("sources_released", serde_json::Value::Null),
            ("source_roots", serde_json::Value::Null),
            ("source_roots", serde_json::json!("/source")),
            ("source_roots", serde_json::json!([null])),
            ("source_roots", serde_json::json!([""])),
            ("source_roots", serde_json::json!(["/source\nother"])),
            ("pair", serde_json::json!(["/source", "aa"])),
            ("pair", serde_json::json!(["/source"])),
            ("pair", serde_json::json!(["/source", 1])),
            ("pair_released", serde_json::Value::Null),
            ("pair_released", serde_json::json!("true")),
            ("retire_root", serde_json::json!("/source")),
            ("retire_root", serde_json::json!(false)),
            ("tree_retired", serde_json::Value::Null),
            ("returned", serde_json::json!(0)),
            ("source_cancellation_settled", serde_json::json!(false)),
            ("source_cancellation_settled", serde_json::json!("true")),
        ] {
            let mut recipe = settled_recipe();
            recipe[key] = value;
            let before = recipe.clone();
            assert!(
                !DurableLeaseWriter::cancellation_allows_retirement(&recipe),
                "{key}"
            );
            let lease = lease(recipe);
            assert!(
                DurableLeaseWriter::ensure_terminal_evidence(&lease, 137, None).is_err(),
                "{key}"
            );
            assert_eq!(lease.recovery.as_ref(), Some(&before));
        }
    }

    #[cfg(unix)]
    #[test]
    fn discovered_pending_cancellation_blocks_acknowledgement_and_readmission() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let mut recipe = settled_recipe();
        recipe["source_cancellation_settled"] = serde_json::json!(false);
        let writer = DurableLeaseWriter {
            path: directory.path().join("lease.json"),
            recovery_ownership: None,
            lease: Arc::new(Mutex::new(lease(recipe))),
        };
        writer.persist().unwrap();
        let before = writer.snapshot();
        let bytes = std::fs::read(&writer.path).unwrap();
        assert!(writer.acknowledge_terminal().is_err());
        assert!(writer.ensure_released_for_retry().is_err());
        assert!(writer.begin_retry_selection(Some(7)).is_err());
        assert!(writer.admit(8, &WorkerId::new("worker2")).is_err());
        assert_eq!(writer.snapshot(), before);
        assert_eq!(std::fs::read(&writer.path).unwrap(), bytes);

        let mut settled = before.recovery.unwrap();
        settled["source_cancellation_settled"] = serde_json::json!(true);
        writer.set_recovery(settled.clone()).unwrap();
        writer.acknowledge_terminal().unwrap();
        writer.ensure_released_for_retry().unwrap();
        assert!(writer.snapshot().terminal_acknowledged);
        assert_eq!(writer.snapshot().recovery.as_ref(), Some(&settled));
    }

    /// bd-f2wt5: the worker ends a cancelled build with 120, the code of a
    /// resource refusal. Only rchd's own exit, 130, tells the two apart.
    #[cfg(unix)]
    #[test]
    fn a_cancelled_build_is_reported_as_cancelled_and_keeps_its_exit_code() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        for (n, (exit, daemon, phase, status)) in [
            (120, Some(130), None, "cancelled"),
            (120, Some(120), None, "completed"),
            (120, None, None, "completed"),
            (130, Some(130), None, "completed"),
            (0, Some(0), None, "completed"),
            (120, Some(130), Some("disk_admission_refused"), "refused"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut recipe = settled_recipe();
            recipe["returned"] = exit.into();
            if let Some(daemon) = daemon {
                recipe["daemon_exit_code"] = daemon.into();
            }
            let mut lease = lease(recipe);
            lease.exit_code = Some(exit);
            lease.acknowledge_terminal(2);
            if let Some(phase) = phase {
                lease.phase = phase.into();
            }
            let writer = DurableLeaseWriter {
                path: directory.path().join(format!("lease-{n}.json")),
                recovery_ownership: None,
                lease: Arc::new(Mutex::new(lease)),
            };
            let report = writer
                .terminal_job_report(&writer.wrapper_id(), "completed", None)
                .unwrap();
            assert_eq!(report["status"], status, "case {n}");
            assert_eq!(report["exit_code"], exit, "case {n}");
            assert_eq!(report["daemon_exit_code"], serde_json::json!(daemon));
            assert_eq!(cancelled_build(&writer.snapshot()), status == "cancelled");
        }
    }
}

#[cfg(all(test, unix))]
pub(crate) async fn guarded_go_build_for_test(
    command: &str,
    invocation_root: &Path,
    source_root: &Path,
    runtime: Option<&std::collections::BTreeMap<String, String>>,
) -> anyhow::Result<String> {
    let environment = artifact_patterns::direct_compiler::validate_go_build_output(
        command,
        invocation_root,
        source_root,
    )
    .await?;
    artifact_patterns::direct_compiler::go_build_execution_command(command, &environment, runtime)
        .ok_or_else(|| anyhow::anyhow!("Go build lost its validated output contract"))
}

#[cfg(test)]
mod requested_worker_retry_tests {
    use super::BlockerContext::{Automatic, Requested, RequestedWithSummary};
    use super::*;
    use rch_common::{
        SelectionDiagnostics, WorkerSelectionDiagnostic, WorkerSelectionDiagnosticDecision,
    };

    fn diagnostic(
        id: &str,
        configured_total_slots: Option<u32>,
        total_slots: u32,
        available_slots: u32,
        code: &str,
    ) -> WorkerSelectionDiagnostic {
        WorkerSelectionDiagnostic {
            worker_id: WorkerId::new(id),
            status: "healthy".to_owned(),
            circuit_state: "closed".to_owned(),
            pressure_state: "normal".to_owned(),
            pressure_reason_code: "normal".to_owned(),
            success_rate: Some(1.0),
            min_success_rate: 0.5,
            fallback_min_success_rate: 0.3,
            required_runtime: rch_common::RequiredRuntime::Rust,
            runtime_available: true,
            available_slots,
            total_slots,
            configured_total_slots,
            estimated_cores: 2,
            active_project_excluded: false,
            final_decision: WorkerSelectionDiagnosticDecision::Deny,
            final_reason: format!("{id} rejected: {code}"),
            reason_codes: vec![code.to_owned()],
        }
    }

    fn response(
        reason: SelectionReason,
        workers: Vec<WorkerSelectionDiagnostic>,
    ) -> SelectionResponse {
        SelectionResponse {
            worker: None,
            reason,
            build_id: None,
            diagnostics: Some(SelectionDiagnostics {
                required_runtime: rch_common::RequiredRuntime::Rust,
                estimated_cores: 2,
                min_success_rate: 0.5,
                fallback_min_success_rate: 0.3,
                active_project_exclusion_count: 0,
                full_queue_limit: None,
                workers,
            }),
        }
    }

    #[test]
    fn a_queue_timeout_names_what_blocked_each_worker() {
        let timeout = || SelectionReason::SelectionError("queue_timeout".to_owned());
        let blocked = |id: &str, code: &str| diagnostic(id, Some(4), 4, 0, code);
        let mut disabled = blocked("off", "worker.status_not_assignable");
        disabled.status = "disabled".to_owned();
        let mut usable = blocked("idle", "slots.insufficient");
        usable.final_decision = WorkerSelectionDiagnosticDecision::Allow;

        let mut reply = response(
            timeout(),
            vec![
                blocked("ram", "pressure.critical"),
                blocked("disk-a", "disk_headroom_reserved"),
                blocked("other", "selection.not_requested"),
                blocked("disk-b", "disk_headroom_reserved"),
                disabled,
                usable,
            ],
        );
        for context in [RequestedWithSummary, Requested, Automatic] {
            assert_eq!(
                selection_blockers(&reply, context).as_deref(),
                Some(
                    "blocked when the queue wait ended: \
                     disk_headroom_reserved (disk-a, disk-b), pressure.critical (ram)"
                )
            );
        }

        // "All workers at capacity" can mean disk room on a worker with free slots.
        reply.reason = SelectionReason::AllWorkersBusy;
        assert_eq!(
            selection_blockers(&reply, Automatic).as_deref(),
            Some("blocked: disk_headroom_reserved (disk-a, disk-b), pressure.critical (ram)")
        );
        // A pinned refusal and any other reason carry their own explanation.
        assert_eq!(selection_blockers(&reply, RequestedWithSummary), None);
        reply.reason = SelectionReason::AllWorkersUnreachable;
        assert_eq!(selection_blockers(&reply, Automatic), None);
        // An older daemon sends the timeout alone.
        reply.reason = timeout();
        reply.diagnostics = None;
        assert_eq!(selection_blockers(&reply, Automatic), None);
        // Nothing to add when no worker the request could use was denied.
        let idle = response(timeout(), vec![blocked("x", "selection.not_requested")]);
        assert_eq!(selection_blockers(&idle, Automatic), None);

        let many = (0..10)
            .map(|n| blocked(&format!("w{n}"), "slots.insufficient"))
            .collect();
        assert_eq!(
            selection_blockers(&response(timeout(), many), Automatic).as_deref(),
            Some(
                "blocked when the queue wait ended: \
                 slots.insufficient (w0, w1, w2, w3, w4, w5, w6, w7 and 2 more)"
            )
        );
    }

    #[test]
    fn a_full_wait_queue_is_named() {
        let mut reply = response(SelectionReason::AllWorkersBusy, vec![]);
        reply.diagnostics.as_mut().unwrap().full_queue_limit = Some(100);
        for context in [RequestedWithSummary, Requested, Automatic] {
            assert_eq!(
                selection_blockers(&reply, context).as_deref(),
                Some(
                    "this build asked to wait, but the daemon's wait queue is full \
                     (`[queue] max_depth` is 100)"
                )
            );
        }
    }

    /// The row used to hold only the requested set, so 1,242 refusals in 28
    /// hours had no cause (bd-yyacx).
    #[test]
    fn the_incident_of_a_refused_pin_says_why() {
        let pins = [WorkerId::new("disk"), WorkerId::new("ram")];
        let row = |reply: &SelectionResponse| {
            let refusal = requested_worker_refusal(&pins, reply).unwrap();
            let incident = build_requested_worker_refusal_incident(
                refusal.reason_code,
                &pins,
                "project",
                "cargo test",
                true,
                false,
                1,
            );
            with_refusal_cause(incident, reply).details
        };

        let timeout = SelectionReason::SelectionError("queue_timeout".to_owned());
        let details = row(&response(
            timeout,
            vec![
                diagnostic("disk", Some(4), 4, 0, "disk_headroom_reserved"),
                diagnostic("ram", Some(4), 4, 0, "pressure.critical"),
            ],
        ));
        assert_eq!(details["requested_worker_set"], "disk,ram");
        assert_eq!(details["reason"], "selection error: queue_timeout");
        assert_eq!(
            details["blockers"],
            "blocked when the queue wait ended: \
             disk_headroom_reserved (disk), pressure.critical (ram)"
        );

        // The incident and the caller must agree when the request names
        // every worker. Only automatic selection can take fewer slots.
        let reply = response(
            SelectionReason::SelectionError("queue_timeout".to_owned()),
            vec![
                diagnostic("disk", Some(1), 1, 0, "slots.request_exceeds_capacity"),
                diagnostic("ram", Some(2), 2, 0, "slots.insufficient"),
            ],
        );
        let expected = "blocked when the queue wait ended: slots.insufficient (ram), \
                        slots.request_exceeds_capacity (disk)";
        assert_eq!(row(&reply)["blockers"], expected);
        assert_eq!(
            selection_blockers(&reply, RequestedWithSummary).as_deref(),
            Some(expected)
        );
        assert_eq!(
            selection_blockers(&reply, Automatic).as_deref(),
            Some("blocked when the queue wait ended: slots.insufficient (disk, ram)")
        );

        // Other reasons explain themselves.
        let details = row(&response(SelectionReason::AllWorkersUnreachable, vec![]));
        assert_eq!(
            details["reason"],
            SelectionReason::AllWorkersUnreachable.to_string()
        );
        assert!(!details.contains_key("blockers"));
    }

    /// On hetzner2, 9 of 10 pinned builds refused as busy had waited their full
    /// time and were told to queue (bd-3v3k1).
    #[test]
    fn a_pinned_build_that_waited_is_not_told_to_queue() {
        let summary = |reason| {
            let busy = vec![diagnostic("busy", Some(4), 4, 0, "slots.insufficient")];
            requested_worker_refusal(&[WorkerId::new("busy")], &response(reason, busy))
                .unwrap()
                .summary
        };
        let waited = summary(SelectionReason::SelectionError("queue_timeout".to_owned()));
        let at_once = summary(SelectionReason::AllWorkersBusy);
        for refusal in [&waited, &at_once] {
            assert!(refusal.contains("no_free_slots"), "{refusal}");
            assert!(refusal.contains("drop the worker request"), "{refusal}");
        }
        assert!(!waited.contains("RCH_QUEUE_WHEN_BUSY"), "{waited}");
        assert!(at_once.contains("RCH_QUEUE_WHEN_BUSY=1"), "{at_once}");

        let busy = diagnostic("busy", Some(4), 4, 0, "slots.insufficient");
        let mut reply = response(SelectionReason::AllWorkersBusy, vec![busy]);
        reply.diagnostics.as_mut().unwrap().full_queue_limit = Some(17);
        let refusal = requested_worker_refusal(&[WorkerId::new("busy")], &reply).unwrap();
        let reason = no_worker_reason(refusal.summary, &reply, RequestedWithSummary, false);
        assert_eq!(refusal.retryable, Some(true));
        assert!(reason.contains("no_free_slots"), "{reason}");
        assert!(reason.contains("`[queue] max_depth` is 17"), "{reason}");
        assert!(!reason.contains("RCH_QUEUE_WHEN_BUSY"), "{reason}");
    }

    #[test]
    fn a_wait_in_vain_names_the_workers_that_blocked_it() {
        let reply = response(
            SelectionReason::SelectionError("queue_timeout".to_owned()),
            vec![diagnostic("busy", Some(4), 4, 0, "slots.insufficient")],
        );
        for context in [RequestedWithSummary, Requested, Automatic] {
            assert_eq!(
                no_worker_reason("why".to_owned(), &reply, context, true),
                "why; blocked when the queue wait ended: slots.insufficient (busy)"
            );
        }
    }

    /// Fifteen workers lacked one Rust target, and the refusal only counted
    /// them as `hard_preflight=15` (bd-lxo65).
    #[test]
    fn a_refusal_names_the_rust_target_that_workers_lack() {
        let without_target = |id: &str| {
            let mut worker = diagnostic(id, Some(4), 4, 4, "toolchain.preflight_failed");
            worker.final_reason = "toolchain_preflight_command_failed:3:\
                                   missing_rustup_target:nightly-2026-08-31:wasm32-wasip1\n"
                .to_owned();
            worker
        };
        let reply = response(
            SelectionReason::NoAdmissibleWorkers("critical_pressure=1,hard_preflight=3".into()),
            vec![
                without_target("a"),
                diagnostic("full", Some(4), 4, 4, "pressure.critical"),
                without_target("b"),
                diagnostic("odd", Some(4), 4, 4, "toolchain.preflight_failed"),
            ],
        );
        assert_eq!(
            selection_blockers(&reply, Automatic).as_deref(),
            Some(
                "blocked: Rust target wasm32-wasip1 missing for nightly-2026-08-31 (a, b), \
                 pressure.critical (full), toolchain.preflight_failed (odd); to install the \
                 target, list it in rust-toolchain.toml and run `rch workers sync-toolchain --all`"
            )
        );
        // The refusal of a pinned worker names its cause already.
        assert_eq!(selection_blockers(&reply, RequestedWithSummary), None);
    }

    #[test]
    fn configured_capacity_refusal_keeps_permanent_exit_after_job_prefix() {
        for slots in [0, 1] {
            let response = response(
                SelectionReason::NoAdmissibleWorkers("capacity".to_owned()),
                vec![diagnostic(
                    "small",
                    Some(slots),
                    slots,
                    slots,
                    "slots.request_exceeds_capacity",
                )],
            );
            let refusal = requested_worker_refusal(&[WorkerId::new("small")], &response)
                .expect("the requested worker was refused");
            assert_eq!(refusal.retryable, Some(false));
            assert!(refusal.summary.contains("insufficient_capacity"));
            assert!(!refusal.summary.contains("no_free_slots"));
            assert!(!refusal.summary.contains("-j 0"));

            let reason = format!("job admission exhausted: {}", refusal.summary);
            let (summary, exit_code) = remote_required_refusal_exit(
                &reason,
                ExecRefusal::selection(&response, Some(&refusal)),
            );
            assert_eq!(exit_code, EXIT_BUILD_ERROR);
            assert!(!summary.contains("— retryable"));
            assert!(summary.contains("insufficient_capacity"));
        }
    }

    #[test]
    fn busy_pin_retains_structural_denial_and_permanent_exit() {
        for code in ["os.declared_mismatch", "tool.required_missing"] {
            let response = response(
                SelectionReason::AllWorkersFailedPreflight,
                vec![diagnostic("incompatible", Some(8), 8, 0, code)],
            );
            let refusal = requested_worker_refusal(&[WorkerId::new("incompatible")], &response)
                .expect("the requested worker was refused");
            assert_eq!(refusal.retryable, Some(false), "{code}");
            assert!(refusal.summary.contains(code), "{}", refusal.summary);
            assert!(!refusal.summary.contains("no_free_slots"));
            assert!(!refusal.summary.contains("RCH_QUEUE_WHEN_BUSY"));
            let (summary, exit_code) = remote_required_refusal_exit(
                &refusal.summary,
                ExecRefusal::selection(&response, Some(&refusal)),
            );
            assert_eq!(exit_code, EXIT_BUILD_ERROR);
            assert!(!summary.contains("— retryable"));
        }
    }

    #[test]
    fn requested_allow_set_retries_when_any_worker_can_recover() {
        let small = diagnostic("small", Some(1), 1, 1, "slots.request_exceeds_capacity");
        let busy = diagnostic("busy", Some(8), 8, 0, "slots.insufficient");
        for requested in [["small", "busy"], ["busy", "small"]] {
            let response = response(
                SelectionReason::AllWorkersBusy,
                vec![small.clone(), busy.clone()],
            );
            let requested = requested.map(WorkerId::new);
            let refusal = requested_worker_refusal(&requested, &response)
                .expect("the requested workers were refused");
            assert_eq!(refusal.retryable, Some(true));
            assert!(refusal.summary.contains("'busy'"));
            assert!(refusal.summary.contains("no_free_slots"));
            let (summary, exit_code) = remote_required_refusal_exit(
                &refusal.summary,
                ExecRefusal::selection(&response, Some(&refusal)),
            );
            assert_eq!(exit_code, EXIT_REMOTE_REQUIRED_REFUSED);
            assert!(summary.ends_with(
                "— retryable only if the owner confirms every attempt was released without starting, \
                 policy allows it and retry budget remains"
            ));
        }

        // The aggregate daemon reason may describe the permanent member, but
        // the summary must explain the member that makes this set retryable.
        let mut missing = diagnostic("missing-runtime", Some(8), 8, 8, "runtime.unavailable");
        missing.runtime_available = false;
        let mut unreachable =
            diagnostic("unreachable", Some(8), 8, 8, "worker.status_not_assignable");
        unreachable.status = "unreachable".to_owned();
        let response = response(
            SelectionReason::NoWorkersWithRuntime("rust".to_owned()),
            vec![missing, unreachable],
        );
        let refusal = requested_worker_refusal(
            &[
                WorkerId::new("missing-runtime"),
                WorkerId::new("unreachable"),
            ],
            &response,
        )
        .expect("the requested workers were refused");
        assert_eq!(refusal.retryable, Some(true));
        assert!(refusal.summary.contains("'unreachable'"));
        assert!(!refusal.summary.contains("(missing_runtime)"));
    }

    #[test]
    fn derated_and_legacy_capacity_refusals_remain_retryable() {
        for configured in [Some(8), None] {
            let response = response(
                SelectionReason::NoAdmissibleWorkers("capacity".to_owned()),
                vec![diagnostic(
                    "temporarily-small",
                    configured,
                    1,
                    1,
                    "slots.request_exceeds_capacity",
                )],
            );
            let refusal =
                requested_worker_refusal(&[WorkerId::new("temporarily-small")], &response)
                    .expect("the requested worker was refused");
            assert_eq!(refusal.retryable, Some(true), "{configured:?}");
            let (_, exit_code) = remote_required_refusal_exit(
                &refusal.summary,
                ExecRefusal::selection(&response, Some(&refusal)),
            );
            assert_eq!(exit_code, EXIT_REMOTE_REQUIRED_REFUSED);
        }
    }

    #[test]
    fn missing_diagnostics_do_not_prove_unknown_worker_is_permanent() {
        let mut response = SelectionResponse {
            worker: None,
            reason: SelectionReason::NoMatchingWorkers,
            build_id: None,
            diagnostics: None,
        };
        let requested = [WorkerId::new("unknown")];
        let refusal = requested_worker_refusal(&requested, &response).unwrap();
        assert_eq!(refusal.retryable, None);
        let (_, exit_code) = remote_required_refusal_exit(
            &refusal.summary,
            ExecRefusal::selection(&response, Some(&refusal)),
        );
        assert_eq!(exit_code, EXIT_REMOTE_REQUIRED_REFUSED);

        response.diagnostics = Some(SelectionDiagnostics {
            required_runtime: rch_common::RequiredRuntime::Rust,
            estimated_cores: 2,
            min_success_rate: 0.5,
            fallback_min_success_rate: 0.3,
            active_project_exclusion_count: 0,
            full_queue_limit: None,
            workers: Vec::new(),
        });
        let refusal = requested_worker_refusal(&requested, &response).unwrap();
        assert_eq!(refusal.retryable, Some(false));
        let (summary, exit_code) = remote_required_refusal_exit(
            &refusal.summary,
            ExecRefusal::selection(&response, Some(&refusal)),
        );
        assert_eq!(exit_code, EXIT_BUILD_ERROR);
        assert!(!summary.contains("— retryable"));
    }
}

#[cfg(test)]
mod tests;
