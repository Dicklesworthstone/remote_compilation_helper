//! Remote-execution result type and outcome classification for the hook.
//!
//! This submodule owns the data that describes the outcome of a remote build and
//! the predicates that interpret it, extracted from `hook.rs` per bead
//! `remote_compilation_helper-zcecy.14`:
//!
//! - [`RemoteExecutionResult`] — the exit code / stderr / duration / per-phase
//!   timing produced by `transfer_orchestration::execute_remote_compilation` and
//!   consumed by `run_hook` / `run_exec`.
//! - **Toolchain-failure detection** — [`is_toolchain_failure`] recognizes the
//!   stderr signatures of a missing/misconfigured rustup toolchain so the hook can
//!   fall back to local execution rather than deny.
//! - **Worker system-dependency detection** — [`detect_worker_system_dependency_failure`]
//!   parses pkg-config / system-library errors into a
//!   [`WorkerSystemDependencyFailure`] carrying an operator-facing summary,
//!   remediation, and log detail.
//! - **Signal classification** uses the supervisor's wait evidence separately
//!   from Cargo's reports about its own children.
//!
//! It reaches its inputs from the parent via `use super::*` (the `EXIT_*`
//! exit-code consts and `CommandTimingBreakdown`). Items consumed by the parent
//! (`run_hook` / `run_exec`) and by the sibling `transfer_orchestration`
//! (`RemoteExecutionResult`, which it constructs and returns) are `pub(super)`;
//! `extract_tick_quoted_value` (a detection-only helper) stays private. The
//! cluster's unit tests remain in `hook::tests` and reach the classifier fns via
//! the test module's `use super::*` (the parent re-exports them).

use super::*;

/// Result of remote compilation execution.
#[derive(Debug)]
pub(super) struct RemoteExecutionResult {
    /// Termination of the supervised command, which may be an outer shell.
    pub(super) supervisor_wait: Option<rch_common::process_identity::SupervisorWait>,
    /// Optional worker-local measurements from the same supervisor wait.
    pub(super) worker_timing: Option<crate::transfer::WorkerTiming>,
    /// This attempt's launcher reported deadline enforcement and exited 137.
    pub(super) deadline_triggered: bool,
    /// Effective status sent on release and returned to the caller.
    pub(super) exit_code: i32,
    /// Delivery failed. The command itself can exit 102, and pending
    /// diagnostics preserve an already failing command's status.
    pub(super) collection_failure: Option<CollectionFailure>,
    /// Standard error output (used for toolchain detection).
    pub(super) stderr: String,
    /// Remote command duration in milliseconds.
    pub(super) duration_ms: u64,
    /// Per-phase timing breakdown.
    pub(super) timing: CommandTimingBreakdown,
    /// Bytes and files this run uploaded and downloaded, for the release
    /// (bd-50j5k).
    pub(super) transfer: rch_common::ReleaseTransferCounts,
    /// Per declared-result-dir collection outcome (bd-p0yoo), for the
    /// machine-readable envelope (bd-uoh4x). Empty when no dirs declared.
    pub(super) result_dirs: Vec<ExecResultDirStat>,
    /// Actual source/output filesystems that must recover after a disk fault.
    pub(super) disk_roots: Vec<String>,
    /// Total allocated output high water from a confirmed worker receipt.
    pub(super) disk_peak_output_bytes: Option<u64>,
    /// What it grew by, if there is no observation to say so.
    pub(super) disk_raised_growth_bytes: Option<u64>,
    pub(super) disk_observation: Option<rch_common::BuildDiskObservation>,
    /// The most memory that one of its processes held.
    pub(super) largest_process_bytes: Option<u64>,
    /// The most that they held together.
    pub(super) build_memory_bytes: Option<u64>,
    /// Opt-in Cargo stdout, released only after daemon acknowledgment. A
    /// delivery failure supplies no caller-local success records.
    pub(super) cargo_stdout: Option<Vec<u8>>,
    /// Completed source preparation. No command ran when this is present.
    pub(super) source_sync: Option<SourceSyncReport>,
}

#[derive(Debug)]
pub(super) struct CollectionFailure {
    pub(super) code: ErrorCode,
    pub(super) payload_exit_code: i32,
}

impl RemoteExecutionResult {
    pub(super) fn payload_exit_code(&self) -> i32 {
        self.collection_failure
            .as_ref()
            .map_or(self.exit_code, |failure| failure.payload_exit_code)
    }
}

/// One admitted source root uploaded by a source-only invocation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SourceSyncRoot {
    pub(super) local_root: PathBuf,
    pub(super) remote_root: String,
    /// `full` or `workspace_metadata`, matching the admitted closure plan.
    pub(super) mode: String,
}

/// Complete upload checkpoint, also retained for interrupted release recovery.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SourceSyncReport {
    pub(super) roots: Vec<SourceSyncRoot>,
}

/// Collection outcome of one declared job result directory (bd-uoh4x).
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub(crate) struct ExecResultDirStat {
    pub path: String,
    /// Exact worker source and caller destination for this collection.
    pub remote_source: String,
    pub local_destination: String,
    pub files: u64,
    pub bytes: u64,
    /// "ok" or a short failure classification ("missing", "transfer_failed").
    pub status: String,
}

/// What a remote run moved, for its release (bd-50j5k): the source upload,
/// and the artifacts and declared result directories it downloaded. The bytes
/// are those each transfer reported (for rsync, what it sent or received on
/// the wire, compressed), so they give no uncompressed size or compression
/// ratio.
pub(super) fn transfer_counts(
    upload: &SyncResult,
    artifacts: Option<&SyncResult>,
    result_dirs: &[ExecResultDirStat],
) -> rch_common::ReleaseTransferCounts {
    let (mut download_bytes, mut download_files) = artifacts.map_or((0, 0), |artifacts| {
        (
            artifacts.bytes_transferred,
            u64::from(artifacts.files_transferred),
        )
    });
    for dir in result_dirs {
        download_bytes = download_bytes.saturating_add(dir.bytes);
        download_files = download_files.saturating_add(dir.files);
    }
    rch_common::ReleaseTransferCounts {
        upload_bytes: upload.bytes_transferred,
        upload_files: u64::from(upload.files_transferred),
        download_bytes,
        download_files,
    }
}

/// Observed admission/journal reference, not a source, SDK or slot attestation.
/// Decimal build IDs preserve the daemon's complete u64 identity in JS clients.
/// Journal acknowledgement is not an acknowledgement of this stdout delivery.
#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub(crate) struct ExecAdmissionReference {
    pub local_wrapper_id: String,
    pub remote_build_id: String,
    pub worker_id: String,
    pub journal_path: String,
    pub terminal_acknowledged: bool,
    pub strict_remote: bool,
    pub caller_command_fingerprint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum RefusalSource {
    Classification,
    Configuration,
    Policy,
    ProjectTopology,
    Daemon,
    Selection,
    Capacity,
    QueueTimeout,
    RequestedWorker,
    Reservation,
    SourceTopology,
    SourceBusy,
    SourceSyncStalled,
    DependencyPreflight,
    TransferSkipped,
    DiskAdmission,
    CpuAdmission,
    Pipeline,
}

impl RefusalSource {
    pub(super) fn pipeline(
        error: &anyhow::Error,
        worker: &WorkerId,
        resource: Option<ResourceRefusal>,
    ) -> Self {
        if let Some(refusal) = resource {
            return refusal.into();
        }
        if classify_remote_pipeline_failure(error)
            == RemotePipelineFailurePolicy::AllowLocalFallback
        {
            if source_topology_preflight_failure(error, worker).is_some() {
                return Self::SourceTopology;
            }
            if error.is::<DependencyPreflightFailure>() {
                return Self::DependencyPreflight;
            }
            if matches!(
                error.downcast_ref::<TransferError>(),
                Some(TransferError::TransferSkipped { .. })
            ) {
                return Self::TransferSkipped;
            }
            if crate::transfer::source_authority_busy(error)
                || error.is::<crate::transfer::SourceSetupTimedOut>()
            {
                return Self::SourceBusy;
            }
            if crate::transfer::find_source_sync_stall(error)
                .is_some_and(|stall| stall.worker_id == worker.as_str())
            {
                return Self::SourceSyncStalled;
            }
        }
        Self::Pipeline
    }
}

impl From<ResourceRefusal> for RefusalSource {
    fn from(value: ResourceRefusal) -> Self {
        match value {
            ResourceRefusal::Disk => Self::DiskAdmission,
            ResourceRefusal::Cpu => Self::CpuAdmission,
        }
    }
}

/// Cause of the refusal only. Even a transient cause cannot authorize replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum RefusalDisposition {
    Permanent,
    Transient,
    Unknown,
}

/// One actual reservation. Release, journal acknowledgement and receipt
/// delivery are independent. Never infer a start from a supervisor exit.
#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub(super) struct RefusalAttempt {
    remote_build_id: String,
    worker_id: String,
    source: RefusalSource,
    command_started: Option<bool>,
    release_acknowledged: Option<bool>,
    growth_bytes: Option<u64>,
}

impl RefusalAttempt {
    pub(super) fn new(
        build: u64,
        worker: &WorkerId,
        source: RefusalSource,
        released: bool,
    ) -> Self {
        Self {
            remote_build_id: build.to_string(),
            worker_id: worker.as_str().to_owned(),
            source,
            command_started: matches!(
                source,
                RefusalSource::Reservation
                    | RefusalSource::SourceTopology
                    | RefusalSource::SourceBusy
                    | RefusalSource::SourceSyncStalled
                    | RefusalSource::DependencyPreflight
                    | RefusalSource::TransferSkipped
                    | RefusalSource::DiskAdmission
                    | RefusalSource::CpuAdmission
            )
            .then_some(false),
            release_acknowledged: released.then_some(true),
            growth_bytes: (source == RefusalSource::DiskAdmission).then_some(0),
        }
    }
}

/// Optional extension to the 1.0 exec receipt. Missing or null evidence is
/// unknown. The attempt list covers this invocation, in admission order.
#[derive(Debug, Clone, Copy, serde::Serialize, schemars::JsonSchema)]
pub(super) struct ExecRefusal<'a> {
    #[schemars(range(min = 1, max = 1))]
    schema_version: u8,
    pub(super) source: RefusalSource,
    pub(super) disposition: RefusalDisposition,
    // This code is reported in the existing top-level error_code field.
    #[serde(skip)]
    dependency_code: Option<&'static str>,
    incident_code: Option<&'static str>,
    local_wrapper_id: Option<&'a str>,
    command_started: Option<bool>,
    evidence_conflict: bool,
    attempts: &'a [RefusalAttempt],
}

impl<'a> ExecRefusal<'a> {
    pub(super) fn new(source: RefusalSource) -> Self {
        use RefusalSource::*;
        let disposition = match source {
            Classification | Configuration | Policy | ProjectTopology | SourceTopology => {
                RefusalDisposition::Permanent
            }
            Daemon | Capacity | QueueTimeout | SourceBusy | SourceSyncStalled => {
                RefusalDisposition::Transient
            }
            _ => RefusalDisposition::Unknown,
        };
        Self {
            schema_version: 1,
            source,
            disposition,
            dependency_code: None,
            incident_code: match source {
                Daemon => Some(IncidentReasonCode::DaemonSocketRefused.code()),
                DiskAdmission | CpuAdmission => {
                    Some(IncidentReasonCode::NoAdmissibleWorkers.code())
                }
                _ => None,
            },
            local_wrapper_id: None,
            command_started: matches!(
                source,
                Classification
                    | Configuration
                    | Policy
                    | ProjectTopology
                    | Daemon
                    | Capacity
                    | QueueTimeout
            )
            .then_some(false),
            evidence_conflict: false,
            attempts: &[],
        }
    }

    /// A verified non-start can also mean the monitor failed or a warm
    /// grant needs replacement. Only an observed capacity conflict is
    /// evidence of contention. Never grant a retry from the exit status.
    pub(super) fn resource(cause: ResourceRefusal, error: &anyhow::Error) -> Self {
        let contention = match cause {
            ResourceRefusal::Disk => error
                .downcast_ref::<crate::transfer::RemoteBuildDiskBudgetExceeded>()
                .is_some_and(|disk| disk.is_prelaunch_admission_refusal()),
            ResourceRefusal::Cpu => error
                .downcast_ref::<crate::transfer::RemoteBuildCpuBudgetExceeded>()
                .is_some_and(|cpu| {
                    cpu.reason == "capacity_busy" && cpu.requested_slots <= cpu.capacity_slots
                }),
        };
        let mut evidence = Self::new(cause.into());
        if contention {
            evidence.disposition = RefusalDisposition::Transient;
        }
        evidence
    }

    pub(super) fn dependency(failure: &DependencyPreflightFailure) -> Self {
        Self {
            dependency_code: Some(failure.reason_code),
            ..Self::new(RefusalSource::DependencyPreflight)
        }
    }

    pub(super) fn selection(
        response: &SelectionResponse,
        requested: Option<&RequestedWorkerRefusal>,
    ) -> Self {
        use SelectionReason::*;
        let mut evidence = match &response.reason {
            SourceTopologyIncompatible => Self::new(RefusalSource::SourceTopology),
            SelectionError(tag) if tag == "queue_timeout" => Self::new(RefusalSource::QueueTimeout),
            _ if requested.is_some() => Self::new(RefusalSource::RequestedWorker),
            AllWorkersBusy => Self::new(RefusalSource::Capacity),
            _ => Self::new(RefusalSource::Selection),
        };
        if let Some(refusal) = requested {
            evidence.incident_code = Some(refusal.reason_code.code());
            if let Some(retryable) = refusal.retryable {
                evidence.disposition = if retryable {
                    RefusalDisposition::Transient
                } else {
                    RefusalDisposition::Permanent
                };
            }
        } else if matches!(
            response.reason,
            AllWorkersUnreachable | AllCircuitsOpen | NoWorkersPassedHealth
        ) {
            evidence.disposition = RefusalDisposition::Transient;
        } else if matches!(&response.reason, SelectionError(reason)
            if crate::toolchain::is_unread_toolchain_reason(reason))
        {
            // A script repeated such a command 146 times (bd-tmo7w).
            evidence.disposition = RefusalDisposition::Permanent;
        }
        evidence.evidence_conflict = response.worker.is_some()
            || response.build_id.is_some()
            || matches!(response.reason, Success | AffinityPinned | AffinityFallback);
        // A new/unknown selection error is not proof of a negative answer. The
        // client's own refusal is: it asked no daemon.
        let known_negative = match &response.reason {
            SelectionError(tag) => {
                evidence.source == RefusalSource::QueueTimeout
                    || crate::toolchain::is_unresolved_toolchain_reason(tag)
            }
            _ => true,
        };
        evidence.command_started = (!evidence.evidence_conflict && known_negative).then_some(false);
        evidence
    }

    pub(super) fn with_history(mut self, wrapper: &'a str, attempts: &'a [RefusalAttempt]) -> Self {
        self.local_wrapper_id = (!wrapper.is_empty()).then_some(wrapper);
        self.attempts = attempts;
        let mut ids = std::collections::HashSet::new();
        self.evidence_conflict |= attempts.iter().any(|a| !ids.insert(&a.remote_build_id));
        if let Some(last) = attempts.last()
            && last.source == self.source
            && self.source != RefusalSource::Pipeline
        {
            self.command_started = last.command_started;
        }
        if self.local_wrapper_id.is_none()
            || self.evidence_conflict
            || attempts.iter().any(|attempt| {
                attempt.worker_id.is_empty()
                    || attempt.command_started != Some(false)
                    || attempt.release_acknowledged != Some(true)
            })
        {
            self.command_started = None;
        }
        self
    }

    pub(super) fn code_label(self) -> String {
        self.error_code()
            .map(|code| format!(" [{code}]"))
            .unwrap_or_default()
    }

    pub(super) fn error_code(self) -> Option<String> {
        match self.source {
            RefusalSource::Classification => Some(ErrorCode::BuildUnknownCommand.code_string()),
            RefusalSource::DiskAdmission => ResourceRefusal::Disk.error_code().map(str::to_owned),
            RefusalSource::SourceTopology => Some("RCH_SOURCE_TOPOLOGY_INCOMPATIBLE".to_owned()),
            RefusalSource::DependencyPreflight => self.dependency_code.map(str::to_owned),
            _ => None,
        }
    }
}

/// Caller measurements for one invocation. Only the last admitted pipeline
/// contributes phases and transfer counters. Earlier attempts still cost time
/// in the wrapper total. A missing remote result cannot establish zero bytes.
#[derive(Debug, Default, serde::Serialize, schemars::JsonSchema)]
pub(super) struct ExecMeasurements {
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<std::collections::BTreeMap<String, Option<u64>>>")]
    timing: Option<CommandTimingBreakdown>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<std::collections::BTreeMap<String, u64>>")]
    transfer: Option<rch_common::ReleaseTransferCounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_attempts: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admission_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pipeline_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    classification_us: Option<u64>,
    /// Only the final admitted worker can supply this observation.
    #[serde(skip_serializing_if = "Option::is_none")]
    selection_us: Option<u64>,
}

impl ExecMeasurements {
    pub(super) fn duration_only(duration_ms: Option<u64>) -> Self {
        Self {
            duration_ms,
            ..Self::default()
        }
    }

    pub(super) fn remote(
        timing: Option<CommandTimingBreakdown>,
        transfer: Option<rch_common::ReleaseTransferCounts>,
        remote_attempts: usize,
        classification: Option<Duration>,
        selection_us: Option<u64>,
        admission: Duration,
        pipeline: Duration,
    ) -> Self {
        Self {
            duration_ms: None,
            timing: timing.map(|mut phases| {
                phases.classify = classification;
                phases.select = selection_us.map(Duration::from_micros);
                phases.total = Some(pipeline);
                phases.cleanup = None;
                phases
            }),
            transfer,
            remote_attempts: Some(remote_attempts),
            admission_ms: Some(u64::try_from(admission.as_millis()).unwrap_or(u64::MAX)),
            pipeline_ms: Some(u64::try_from(pipeline.as_millis()).unwrap_or(u64::MAX)),
            classification_us: classification.map(reported_classification_us),
            selection_us,
        }
    }

    /// History records the pipeline total and the preceding classification
    /// and selector measurements. Release itself is still in progress.
    pub(super) fn release_timing(&self) -> Option<&CommandTimingBreakdown> {
        self.timing.as_ref()
    }

    pub(super) fn with_cleanup(mut self, elapsed: Duration) -> Self {
        if let Some(timing) = &mut self.timing {
            timing.cleanup = Some(elapsed);
        }
        self
    }

    /// Sample once at the terminal branch, after bookkeeping and any retries.
    pub(super) fn finish(mut self, elapsed: Duration) -> Self {
        self.duration_ms = Some(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
        if let Some(timing) = &mut self.timing {
            timing.total = Some(elapsed);
        }
        self
    }
}

/// Machine-readable result of `exec` (`--json` / `--format`).
/// `completed` means the remote command ran and its outputs were handled
/// (whatever the exit code). `refused` has no payload exit, even if a worker
/// supervisor returned 120. `deadline_exceeded` means the launcher enforced
/// its deadline (exit 137). `source_receipt_error` reports the confirmed
/// payload exit without claiming source verification or delivery.
#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub(crate) struct ExecResultEnvelope<'a> {
    pub api_version: &'static str,
    pub command: &'a str,
    pub outcome: &'a str,
    pub location: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_exit_code: Option<i32>,
    #[serde(flatten)]
    pub(super) measurements: ExecMeasurements,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_dirs: Option<&'a [ExecResultDirStat]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admission: Option<ExecAdmissionReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) refusal: Option<ExecRefusal<'a>>,
}

/// Source-only success extends the usual envelope without inventing a command
/// exit code or artifact collection results for work that was never executed.
#[derive(Debug, serde::Serialize)]
struct SourceSyncResultEnvelope<'a> {
    #[serde(flatten)]
    execution: &'a ExecResultEnvelope<'a>,
    source_sync: &'a SourceSyncReport,
}

/// One exec per CLI process. Keep its actual encoder and checked stdout
/// writer for terminal paths deep in the pipeline. Hooks never install one.
static MACHINE_OUTPUT: std::sync::OnceLock<std::sync::Arc<crate::ui::context::OutputContext>> =
    std::sync::OnceLock::new();

pub(super) fn set_machine_output(ctx: &std::sync::Arc<crate::ui::context::OutputContext>) {
    if ctx.is_json() {
        MACHINE_OUTPUT.get_or_init(|| std::sync::Arc::clone(ctx));
    }
}

pub(super) fn machine_output() -> bool {
    MACHINE_OUTPUT.get().is_some()
}

/// Print the execution envelope to stdout when machine output is active.
/// Never prints otherwise; delivery failures use stderr and a nonzero exit.
pub(super) fn emit_exec_envelope(env: &ExecResultEnvelope<'_>) {
    emit_serialized_envelope(env, env.remote_exit_code, env.admission.as_ref());
    crate::command_ledger::end(command_result(env), env.remote_exit_code);
}

/// Did this command get the answer it was run for? "completed" alone does not
/// say so: a cancelled command, a killed program and a worker that lacks a tool
/// complete as well.
fn command_result(env: &ExecResultEnvelope<'_>) -> CommandResult {
    match (env.outcome, env.location) {
        ("refused", _) => CommandResult::Refused,
        ("cancelled", _) => CommandResult::Cancelled,
        ("completed", "local") => CommandResult::RanHere,
        ("completed", _) => match env.remote_exit_code {
            Some(130) => CommandResult::Cancelled,
            Some(code)
                if code < EXIT_SIGNAL_BASE
                    && env.fallback_reason.is_none()
                    && env.error_code.is_none() =>
            {
                CommandResult::Answered
            }
            _ => CommandResult::NoResult,
        },
        _ => CommandResult::NoResult,
    }
}

/// A collection or source release failure can outlive a known command exit.
/// Selected publication evidence belongs to this same terminal document.
#[derive(serde::Serialize)]
pub(super) struct TerminalResult<'a> {
    #[serde(flatten)]
    execution: &'a ExecResultEnvelope<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_digests: Option<result_inspection::DigestReceipt>,
}

pub(super) fn terminal_result<'a>(
    env: &'a ExecResultEnvelope<'a>,
    payload_exit_code: Option<i32>,
    writer: &DurableLeaseWriter,
    paths: &[PathBuf],
) -> TerminalResult<'a> {
    TerminalResult {
        execution: env,
        payload_exit_code,
        result_digests: result_inspection::receipt(writer, env, payload_exit_code, paths),
    }
}

pub(super) fn emit_terminal_result(
    env: &ExecResultEnvelope<'_>,
    payload_exit_code: Option<i32>,
    writer: &DurableLeaseWriter,
    paths: &[PathBuf],
) {
    if paths.is_empty() && payload_exit_code.is_none() {
        return emit_exec_envelope(env);
    }
    emit_serialized_envelope(
        &terminal_result(env, payload_exit_code, writer, paths),
        env.remote_exit_code,
        env.admission.as_ref(),
    );
    crate::command_ledger::end(
        command_result(env),
        payload_exit_code.or(env.remote_exit_code),
    );
}

pub(super) fn emit_source_sync_envelope(
    env: &ExecResultEnvelope<'_>,
    source_sync: &SourceSyncReport,
) {
    emit_serialized_envelope(
        &SourceSyncResultEnvelope {
            execution: env,
            source_sync,
        },
        None,
        env.admission.as_ref(),
    );
}

fn emit_serialized_envelope(
    env: &impl serde::Serialize,
    payload_exit: Option<i32>,
    job: Option<&ExecAdmissionReference>,
) {
    let Some(ctx) = MACHINE_OUTPUT.get() else {
        return;
    };
    use std::io::Write;
    if let Err(error) = ctx.json_compact(env) {
        // A lost result is failure even if compilation succeeded. Avoid a
        // panic or a second stdout document when either stream is closed.
        // The receipt also held the job's name, and without it a caller can
        // only guess or build again.
        let lookup = job.map_or_else(String::new, |job| {
            format!(
                "; before you run the command again, read its result with `rch jobs show {}`",
                job.local_wrapper_id
            )
        });
        let _ = writeln!(
            std::io::stderr().lock(),
            "[RCH] execution result output failed: {error}{lookup}"
        );
        crate::command_ledger::end(CommandResult::NoResult, payload_exit);
        super::exit_process(
            payload_exit
                .filter(|code| *code != 0)
                .unwrap_or(super::EXIT_BUILD_ERROR),
        );
    }
}

/// Check if the failure is a toolchain-related infrastructure failure.
///
/// Returns true if the error indicates a toolchain issue that should
/// trigger a local fallback rather than denying execution.
pub(super) fn is_toolchain_failure(stderr: &str, exit_code: i32) -> bool {
    if exit_code == 0 || exit_code == EXIT_TEST_FAILURES || exit_code >= EXIT_SIGNAL_BASE {
        return false;
    }

    stderr
        .lines()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .any(|line| {
            line.starts_with("rustup: command not found")
                || line.starts_with("rustup: not found")
                || line.contains("error: no default toolchain configured")
                || line.contains("error: no active toolchain")
                || (line.contains("error: toolchain ")
                    && (line.contains(" is not installed")
                        || line.contains(" is unavailable")
                        || line.contains(" does not have the binary ")))
                || (line.contains("error: override toolchain ")
                    && line.contains(" is not installed"))
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WorkerSystemDependencyFailure {
    pub(super) system_library: Option<String>,
    pub(super) crate_name: Option<String>,
    pub(super) pkg_config_file: Option<String>,
}

impl WorkerSystemDependencyFailure {
    pub(super) fn summary(&self) -> String {
        if let Some(pkg_config_file) = &self.pkg_config_file {
            return format!("missing worker system package {}", pkg_config_file);
        }
        if let Some(system_library) = &self.system_library {
            return format!("missing worker system library {}", system_library);
        }
        "worker build environment is missing a required system package".to_string()
    }

    pub(super) fn remediation(&self) -> String {
        match (&self.pkg_config_file, &self.system_library) {
            (Some(pkg_config_file), Some(system_library)) => format!(
                "Install the worker-side development package that provides {} (system library {}) and ensure pkg-config can resolve it on the worker.",
                pkg_config_file, system_library
            ),
            (Some(pkg_config_file), None) => format!(
                "Install the worker-side development package that provides {} and ensure PKG_CONFIG_PATH includes its parent directory on the worker.",
                pkg_config_file
            ),
            (None, Some(system_library)) => format!(
                "Install the worker-side development package for system library {} and ensure pkg-config is configured on the worker.",
                system_library
            ),
            (None, None) => "Install the missing worker-side development package and ensure pkg-config can find it on the worker.".to_string(),
        }
    }

    pub(super) fn log_detail(&self) -> String {
        let mut parts = Vec::new();
        if let Some(crate_name) = &self.crate_name {
            parts.push(format!("crate={}", crate_name));
        }
        if let Some(system_library) = &self.system_library {
            parts.push(format!("system_library={}", system_library));
        }
        if let Some(pkg_config_file) = &self.pkg_config_file {
            parts.push(format!("pkg_config_file={}", pkg_config_file));
        }
        if parts.is_empty() {
            "pkg-config/system dependency detection matched".to_string()
        } else {
            parts.join(" ")
        }
    }
}

pub(super) fn detect_worker_system_dependency_failure(
    stderr: &str,
    exit_code: i32,
) -> Option<WorkerSystemDependencyFailure> {
    if exit_code == 0 || exit_code >= EXIT_SIGNAL_BASE {
        return None;
    }

    let mut system_library = None;
    let mut crate_name = None;
    let mut pkg_config_file = None;
    let mut pkg_config_signal = false;

    for raw_line in stderr.lines() {
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();

        if lower.contains("pkg-config exited with status code")
            || lower.contains("pkg_config_path")
            || lower.contains("the system library `")
            || lower.contains(".pc` needs to be installed")
        {
            pkg_config_signal = true;
        }

        if let Some(value) = extract_tick_quoted_value(line, "The system library `") {
            system_library = Some(value);
        }
        if let Some(value) = extract_tick_quoted_value(line, "required by crate `") {
            crate_name = Some(value);
        }
        if let Some(value) = extract_tick_quoted_value(line, "The file `")
            && value.ends_with(".pc")
        {
            pkg_config_file = Some(value);
        }
    }

    if !pkg_config_signal || (system_library.is_none() && pkg_config_file.is_none()) {
        return None;
    }

    Some(WorkerSystemDependencyFailure {
        system_library,
        crate_name,
        pkg_config_file,
    })
}

fn extract_tick_quoted_value(line: &str, prefix: &str) -> Option<String> {
    let remainder = line.split_once(prefix)?.1;
    let value = remainder.split('`').next()?.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Evidence eligible for the existing bounded compiler retry. Cargo's report
/// about its child must never stand in for the supervisor's own wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RuntimeSignal {
    Supervised(i32),
    CargoChild(i32),
}

impl RuntimeSignal {
    pub(super) fn number(self) -> i32 {
        match self {
            Self::Supervised(signal) | Self::CargoChild(signal) => signal,
        }
    }
}

/// CargoRun shares CargoBuild's classifier. Resolve the real subcommand
/// after wrappers and toolchain selection, never a word in a program's argv.
/// Unknown commands and runners have no signal-based replay permission.
fn cargo_compiles_only(kind: CompilationKind, command: &str) -> bool {
    match kind {
        CompilationKind::CargoCheck
        | CompilationKind::CargoClippy
        | CompilationKind::CargoDoc
        | CompilationKind::CargoZigbuild => true,
        CompilationKind::CargoTest | CompilationKind::CargoBench => {
            command_parsing::cargo_build_only_test(Some(kind), command)
        }
        CompilationKind::CargoBuild => {
            let Ok(tokens) = shell_words::split(command) else {
                return false;
            };
            let Some((index, _)) = command_parsing::cargo_scheduling_prefix(&tokens) else {
                return false;
            };
            let mut args = tokens[index + 1..].iter().map(String::as_str).peekable();
            if args.peek().is_some_and(|s| s.starts_with('+')) {
                args.next();
            }
            matches!(args.next(), Some("build" | "b" | "rustc"))
        }
        _ => false,
    }
}

/// A runner can print a compiler diagnostic after performing side effects.
/// Apply this to completed commands only. Typed pre-launch refusals have
/// their own admission and recovery checks.
pub(super) fn compiler_retry_allowed(kind: Option<CompilationKind>, command: &str) -> bool {
    kind.is_some_and(|kind| {
        matches!(
            kind,
            CompilationKind::Rustc
                | CompilationKind::Gcc
                | CompilationKind::Gpp
                | CompilationKind::Clang
                | CompilationKind::Clangpp
        ) || cargo_compiles_only(kind, command)
    })
}

pub(super) fn retryable_runtime_signal(
    result: &RemoteExecutionResult,
    kind: Option<CompilationKind>,
    command: &str,
) -> Option<RuntimeSignal> {
    use rch_common::process_identity::SupervisorWait;
    if result.deadline_triggered
        || result.collection_failure.is_some()
        || result.source_sync.is_some()
    {
        return None;
    }
    let kind = kind?;
    if let Some(wait) = result.supervisor_wait {
        if wait.shell_status() != Some(result.exit_code) {
            return None;
        }
        if let SupervisorWait::Signaled(signal) = wait {
            return compiler_retry_allowed(Some(kind), command)
                .then_some(RuntimeSignal::Supervised(i32::from(signal)));
        }
    }
    // Older supervisors can still carry Cargo's specific build-script
    // diagnostic. A bare shell status, including 132, never takes this arm.
    let signal = cargo_child_signal(result.exit_code, &result.stderr)?;
    cargo_compiles_only(kind, command).then_some(RuntimeSignal::CargoChild(signal))
}

/// What to add to the summary of a failure that is not repeated. Cargo exits
/// 101 both for a mistake in the code and for a compiler that the worker's
/// kernel killed, and the caller must not look for the first (bd-fopx5).
pub(super) fn killed_compiler_note(exit_code: i32, stderr: &str) -> &'static str {
    match cargo_child_signal(exit_code, stderr) {
        Some(9) => {
            ": a compiler was killed (SIGKILL), usually because the worker ran out of memory; \
             Cargo reported no compile error"
        }
        _ => "",
    }
}

/// Whether a failure tells about the worker and not about the code: its disk
/// is full, it lacks a tool, the toolchain or a system library, or a compiler
/// was killed there. For the count of commands only. Nothing is repeated
/// because of it, so it does not matter that a test can print such a line too.
pub(super) fn worker_failed_the_command(stderr: &str, exit_code: i32) -> bool {
    remote_failure_is_worker_fault(stderr, exit_code)
        || cargo_child_signal(exit_code, stderr).is_some()
        // The shell found no such program, for example no `make`.
        || exit_code == 127
        // GCC's words for a `cc1` or a linker that the kernel stopped, also
        // when `rustc` links with it, and Clang's.
        || (exit_code != 0
            && [
                "fatal error: Killed signal terminated program",
                "ld terminated with signal 9",
                "unable to execute command: Killed",
            ]
            .iter()
            .any(|killed| stderr.contains(killed)))
}

/// What a command counts as whose program ended with this code on a worker.
pub(super) fn remote_run_result(stderr: &str, exit_code: i32) -> CommandResult {
    if exit_code == 130 {
        CommandResult::Cancelled
    } else if exit_code >= EXIT_SIGNAL_BASE || worker_failed_the_command(stderr, exit_code) {
        CommandResult::NoResult
    } else {
        CommandResult::Answered
    }
}

/// Format a signal number as a human-readable name.
#[allow(dead_code)]
pub(super) fn signal_name(signal: i32) -> &'static str {
    match signal {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        // Name these signals without inferring their cause from the exit code.
        4 => "SIGILL",
        6 => "SIGABRT",
        7 => "SIGBUS",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        _ => "UNKNOWN",
    }
}

/// Whether an observed signal requires runtime health recovery. SIGILL can be
/// caused by the application, toolchain, execution environment or CPU features;
/// it cannot diagnose missing AVX2 or justify permanent administrative disable.
pub(super) const fn is_runtime_fault_signal(signal: i32) -> bool {
    signal == 4
}

/// The signal that killed a compiler or build script under Cargo: SIGILL,
/// without asserting a CPU-capability diagnosis, or SIGKILL.
///
/// Live verification against ovh-b (2026-08-09) showed the incident-class
/// fault never reaches the exit-code arm: when a build script or proc-macro
/// dies by SIGILL, cargo does NOT propagate 128+N — it prints
/// `process didn't exit successfully: `…` (signal: 4, SIGILL: illegal
/// instruction)` and exits 101, hiding the signal behind a build failure.
///
/// Match a complete Cargo build-script or compiler diagnostic. The caller
/// also checks the command class before granting any retry or bypass.
///
/// Only SIGILL asks for runtime recovery, exactly as for the supervised wait
/// ([`is_runtime_fault_signal`]). A SIGKILL is nearly always the kernel, out
/// of memory: another worker may finish the build, and this one is healthy.
/// SIGBUS is left out. It means a bad memory access: almost
/// always a truncated mmap, a full tmpfs or an I/O error, sometimes a bug in
/// the project under test. Counting it here quarantined ts1 (which has AVX2)
/// on 2026-11-08, when a frankensqlite `fsqlite-vfs` lib test died with
/// SIGBUS and the hook recorded a fixed "build-script SIGILL" reason.
pub(super) fn cargo_child_signal(exit_code: i32, output: &str) -> Option<i32> {
    if exit_code != EXIT_TEST_FAILURES {
        return None;
    }
    // The smaller number wins, so a SIGILL is never hidden by a SIGKILL.
    let signals = output.lines().filter_map(|line| {
        let line = line
            .trim()
            .strip_prefix("process didn't exit successfully: `")?;
        let (child, signal) = [
            ("` (signal: 4, SIGILL: illegal instruction)", 4),
            ("` (signal: 9, SIGKILL: kill)", 9),
        ]
        .into_iter()
        .find_map(|(end, signal)| Some((line.strip_suffix(end)?, signal)))?;
        let binary = child.split_ascii_whitespace().next().unwrap_or_default();
        matches!(
            binary.rsplit('/').next(),
            Some(
                "build-script-build" | "build_script_build" | "rustc" | "clippy-driver" | "rustdoc"
            )
        )
        .then_some(signal)
    });
    // Beside a real compile error a SIGKILL changes nothing: the code has to
    // be fixed first, and another worker would only find the error again.
    signals
        .min()
        .filter(|&signal| signal != 9 || !cargo_reports_compile_error(output))
}

/// Cargo's closing line for a crate that the compiler rejected. For a killed
/// compiler it ends before "due to". Color codes may surround the first word.
fn cargo_reports_compile_error(output: &str) -> bool {
    output.lines().any(|line| {
        line.split_once("could not compile `")
            .is_some_and(|(_, rest)| rest.contains(" due to "))
    })
}

/// Whether a completed non-zero remote result blames the WORKER rather than
/// the project, for the daemon's cache-warmth bookkeeping only.
///
/// Since GH #81 the daemon records cache warmth for a failed build whose
/// command started remotely, so the next edit-fix-build returns to the warm
/// pool. That is right for a compile error or test failure in the project.
/// It is wrong when the worker itself broke the build: a missing toolchain or
/// system library, a CPU that cannot run the codegen, or a full disk. Warming
/// that worker makes the balanced cache term, or the `cache-affinity`
/// strategy's hard preference, route the project's next build back to the
/// broken worker, and each repeat failure warms it again.
///
/// Unlike the retry arms in `run_exec`, this is applied to `--job` runs too. A
/// false positive only withholds warmth, which is the pre-#81 behaviour; it
/// never reruns a command.
pub(super) fn remote_failure_is_worker_fault(stderr: &str, exit_code: i32) -> bool {
    if exit_code == 0 {
        return false;
    }
    is_toolchain_failure(stderr, exit_code)
        || detect_worker_system_dependency_failure(stderr, exit_code).is_some()
        || remote_failure_is_disk_full(stderr, exit_code)
}

/// Only failed remote executions can establish disk exhaustion. A successful
/// test that prints an ENOSPC fixture must not quarantine its worker. Compiler
/// diagnostics alongside a disk error do not make that exhausted disk usable.
pub(super) fn remote_failure_is_disk_full(stderr: &str, exit_code: i32) -> bool {
    exit_code != 0 && rch_common::disk_pressure_report::mentions_disk_full(stderr)
}

/// Topology-specific Cargo workspace inheritance failure under remote roots.
#[derive(Debug, Clone)]
pub(super) struct CargoWorkspaceInheritanceFailure {
    inherited_field: Option<String>,
}

impl CargoWorkspaceInheritanceFailure {
    pub(super) fn summary(&self) -> String {
        match &self.inherited_field {
            Some(field) => format!("cargo workspace inheritance blocked for {field}"),
            None => "cargo workspace inheritance blocked by remote topology".to_string(),
        }
    }

    pub(super) fn remediation(&self) -> &'static str {
        "Sync dependency workspace metadata roots or isolate remote sync roots from unrelated outer Cargo workspaces before retrying."
    }

    pub(super) fn log_detail(&self) -> String {
        match &self.inherited_field {
            Some(field) => format!("workspace_package_field={field}"),
            None => "workspace package inheritance failure matched".to_string(),
        }
    }
}

/// Detect Cargo workspace-inheritance failures caused by remote topology isolation.
pub(super) fn detect_cargo_workspace_inheritance_failure(
    stderr: &str,
    exit_code: i32,
) -> Option<CargoWorkspaceInheritanceFailure> {
    if exit_code == 0 {
        return None;
    }

    let lower = stderr.to_ascii_lowercase();
    let inherits_from_workspace =
        lower.contains("error inheriting") && lower.contains("from workspace root manifest");
    let missing_workspace_package =
        lower.contains("workspace.package.") && lower.contains("was not defined");
    if !inherits_from_workspace || !missing_workspace_package {
        return None;
    }

    let inherited_field = stderr.lines().find_map(extract_workspace_package_field);
    Some(CargoWorkspaceInheritanceFailure { inherited_field })
}

fn extract_workspace_package_field(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let prefix = "workspace.package.";
    let start = lower.find(prefix)? + prefix.len();
    let original_tail = line.get(start..)?.trim_start();
    let field = original_tail
        .split_whitespace()
        .next()?
        .trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-' && ch != '_');
    (!field.is_empty()).then(|| field.to_string())
}

#[cfg(test)]
mod refusal_output_tests {
    use super::*;

    #[test]
    fn selection_requires_an_unambiguous_negative_answer() {
        for (wire, disposition, started, conflict) in [
            (
                r#"{"worker":null,"reason":{"selection_error":"queue_timeout"}}"#,
                "transient",
                Some(false),
                false,
            ),
            (
                r#"{"worker":null,"reason":"all_workers_busy","selection_protocol_version":1}"#,
                "transient",
                Some(false),
                false,
            ),
            (
                r#"{"worker":null,"reason":"newer_reason"}"#,
                "unknown",
                None,
                false,
            ),
            (
                r#"{"worker":null,"reason":{"selection_error":"queue_timeout after deadline"}}"#,
                "unknown",
                None,
                false,
            ),
            (
                // The client's own refusal has a longer text (see the CLI test).
                r#"{"worker":null,"reason":{"selection_error":"client_toolchain_unresolved: by a daemon"}}"#,
                "unknown",
                None,
                false,
            ),
            (
                r#"{"worker":null,"reason":"success"}"#,
                "unknown",
                None,
                true,
            ),
            (
                r#"{"worker":null,"build_id":12,"reason":"all_workers_busy"}"#,
                "transient",
                None,
                true,
            ),
        ] {
            let response = parse_selection_response(wire).unwrap();
            let evidence = ExecRefusal::selection(&response, None).with_history("wrapper", &[]);
            assert_eq!(evidence.command_started, started, "{wire}");
            assert_eq!(evidence.evidence_conflict, conflict, "{wire}");
            assert!(evidence.attempts.is_empty());
            assert_eq!(
                serde_json::to_value(evidence).unwrap()["disposition"],
                disposition,
                "{wire}"
            );
        }
        assert!(
            parse_selection_response(
                r#"{"reason":"all_workers_busy","selection_protocol_version":99}"#
            )
            .is_err()
        );
    }

    #[test]
    fn cold_retry_preserves_distinct_admissions_and_exact_ids_in_both_formats() {
        let worker = WorkerId::new("same-worker");
        let attempts = [
            RefusalAttempt::new(u64::MAX - 1, &worker, RefusalSource::DiskAdmission, true),
            RefusalAttempt::new(u64::MAX, &worker, RefusalSource::CpuAdmission, true),
        ];
        let evidence =
            ExecRefusal::new(RefusalSource::CpuAdmission).with_history("one-wrapper", &attempts);
        assert_eq!(evidence.command_started, Some(false));
        assert_eq!(evidence.error_code(), None);
        assert!(!evidence.evidence_conflict);
        let json = serde_json::to_value(evidence).unwrap();
        let toon = toon_rust::encode(json.clone(), None);
        let decoded: serde_json::Value =
            serde_json::from_str(&toon_rust::toon_to_json(&toon).unwrap()).unwrap();
        for doc in [json, decoded] {
            let history = doc["attempts"].as_array().unwrap();
            assert_eq!(history.len(), 2);
            assert_eq!(history[0]["remote_build_id"], (u64::MAX - 1).to_string());
            assert_eq!(history[1]["remote_build_id"], u64::MAX.to_string());
            assert_eq!(history[0]["source"], "disk_admission");
            assert_eq!(history[0]["growth_bytes"].as_f64(), Some(0.0));
            assert_eq!(history[1]["source"], "cpu_admission");
            assert!(history[1]["growth_bytes"].is_null());
            for attempt in history {
                assert_eq!(attempt["worker_id"], "same-worker");
                assert_eq!(attempt["release_acknowledged"], true);
                assert_eq!(attempt["command_started"], false);
            }
        }
    }

    #[test]
    fn later_refusal_cannot_erase_uncertain_or_conflicting_history() {
        let worker = WorkerId::new("a");
        let disk = RefusalSource::DiskAdmission;
        let evidence = ExecRefusal::new(disk);
        assert_eq!(evidence.error_code().as_deref(), Some("RCH-E330"));
        assert_eq!(evidence.command_started, None);
        for (first, conflict) in [
            (
                RefusalAttempt::new(1, &worker, RefusalSource::Pipeline, true),
                false,
            ),
            (RefusalAttempt::new(1, &worker, disk, false), false),
            (
                RefusalAttempt::new(1, &WorkerId::new(""), disk, true),
                false,
            ),
            (
                RefusalAttempt::new(2, &WorkerId::new("b"), disk, true),
                true,
            ),
        ] {
            let attempts = [first, RefusalAttempt::new(2, &worker, disk, true)];
            let receipt = evidence.with_history("wrapper", &attempts);
            assert_eq!(receipt.command_started, None, "{receipt:?}");
            assert_eq!(receipt.evidence_conflict, conflict);
            assert_eq!(receipt.attempts[1].command_started, Some(false));
        }
        let attempt = [RefusalAttempt::new(1, &worker, disk, true)];
        assert_eq!(evidence.with_history("", &attempt).command_started, None);
    }
}

#[cfg(test)]
mod source_sync_output_tests {
    use super::*;

    #[test]
    fn missing_remote_result_preserves_attempts_without_inventing_phase_or_byte_counts() {
        let measurements = ExecMeasurements::remote(
            None,
            None,
            2,
            None,
            None,
            Duration::from_millis(8),
            Duration::from_millis(31),
        )
        .with_cleanup(Duration::ZERO)
        .finish(Duration::from_millis(93));
        assert_eq!(
            serde_json::to_value(measurements).unwrap(),
            serde_json::json!({
                "duration_ms": 93,
                "remote_attempts": 2,
                "admission_ms": 8,
                "pipeline_ms": 31,
            })
        );
        assert_eq!(
            serde_json::to_value(ExecMeasurements::default()).unwrap(),
            serde_json::json!({})
        );
        assert_eq!(
            serde_json::to_value(ExecMeasurements::duration_only(Some(0))).unwrap(),
            serde_json::json!({"duration_ms": 0})
        );
    }

    #[test]
    fn winning_selector_round_is_independent_of_queue_and_pipeline_time() {
        for (micros, millis) in [(None, None), (Some(0), Some(0)), (Some(2_543), Some(2))] {
            let measurements = ExecMeasurements::remote(
                Some(CommandTimingBreakdown::default()),
                None,
                2,
                None,
                micros,
                Duration::from_secs(8),
                Duration::from_millis(12),
            );
            let release = measurements.release_timing().unwrap();
            assert_eq!(release.select, micros.map(Duration::from_micros));
            assert_eq!(release.total, Some(Duration::from_millis(12)));
            assert_eq!(release.cleanup, None);
            let measurements = measurements
                .with_cleanup(Duration::ZERO)
                .finish(Duration::from_secs(10));
            let output = serde_json::to_value(measurements).unwrap();
            assert_eq!(output.get("selection_us").is_some(), micros.is_some());
            assert_eq!(output["selection_us"].as_u64(), micros);
            assert_eq!(output["timing"]["select"].as_u64(), millis);
            assert_eq!(output["admission_ms"], 8_000);
            assert_eq!(output["pipeline_ms"], 12);
            assert_eq!(output["remote_attempts"], 2);
        }
    }

    #[test]
    fn wrapper_total_includes_earlier_attempts_and_keeps_submillisecond_classification() {
        let measurements = ExecMeasurements::remote(
            Some(CommandTimingBreakdown {
                sync_up: Some(Duration::ZERO),
                exec: Some(Duration::from_millis(16)),
                ..Default::default()
            }),
            Some(rch_common::ReleaseTransferCounts::default()),
            3,
            Some(Duration::from_nanos(1_001)),
            None,
            Duration::from_millis(7),
            Duration::from_millis(23),
        )
        .with_cleanup(Duration::from_millis(5))
        .finish(Duration::from_millis(118));
        let output = serde_json::to_value(measurements).unwrap();
        assert_eq!(output["classification_us"], 2);
        assert_eq!(output["remote_attempts"], 3);
        assert_eq!(output["pipeline_ms"], 23);
        assert_eq!(output["duration_ms"], 118);
        assert_eq!(output["transfer"]["upload_bytes"], 0);
        assert_eq!(
            output["timing"],
            serde_json::json!({
                "classify": 0, "select": null, "sync_up": 0, "exec": 16,
                "sync_down": null, "cleanup": 5, "total": 118
            })
        );
    }

    #[test]
    fn source_sync_output_reports_each_root_without_claiming_command_execution() {
        let report = SourceSyncReport {
            roots: vec![
                SourceSyncRoot {
                    local_root: PathBuf::from("/work/app"),
                    remote_root: "/data/projects/app".into(),
                    mode: "full".into(),
                },
                SourceSyncRoot {
                    local_root: PathBuf::from("/work/workspace"),
                    remote_root: "/data/projects/workspace".into(),
                    mode: "workspace_metadata".into(),
                },
            ],
        };
        let envelope = ExecResultEnvelope {
            api_version: "1.0",
            command: "cargo build --release",
            outcome: "synced",
            location: "remote",
            fallback_reason: None,
            worker_id: Some("worker-a"),
            remote_exit_code: None,
            measurements: ExecMeasurements::remote(
                Some(CommandTimingBreakdown {
                    sync_up: Some(Duration::from_millis(43)),
                    ..Default::default()
                }),
                Some(rch_common::ReleaseTransferCounts {
                    upload_files: 7,
                    upload_bytes: 411,
                    ..Default::default()
                }),
                1,
                None,
                None,
                Duration::from_millis(12),
                Duration::from_millis(74),
            )
            .with_cleanup(Duration::from_millis(3))
            .finish(Duration::from_millis(125)),
            result_dirs: None,
            error_code: None,
            admission: None,
            refusal: None,
        };
        let output = serde_json::to_value(SourceSyncResultEnvelope {
            execution: &envelope,
            source_sync: &report,
        })
        .unwrap();
        assert_eq!(output["outcome"], "synced");
        assert_eq!(output["command"], "cargo build --release");
        assert_eq!(output["worker_id"], "worker-a");
        assert_eq!(output["timing"]["total"], 125);
        assert_eq!(output["timing"]["sync_up"], 43);
        assert!(output["timing"]["exec"].is_null());
        assert!(output["timing"].get("confirm").is_none());
        assert_eq!(output["transfer"]["upload_bytes"], 411);
        assert_eq!(output["transfer"]["download_bytes"], 0);
        assert!(output.get("remote_exit_code").is_none());
        assert!(output.get("result_dirs").is_none());
        assert_eq!(
            serde_json::from_value::<SourceSyncReport>(output["source_sync"].clone()).unwrap(),
            report
        );
        assert!(
            serde_json::to_value(&envelope)
                .unwrap()
                .get("source_sync")
                .is_none(),
            "ordinary envelopes retain their existing shape"
        );
    }

    #[test]
    fn only_a_worker_result_counts_as_an_answer() {
        let envelope = |outcome, location, remote_exit_code, reason, error_code| {
            command_result(&ExecResultEnvelope {
                api_version: "1.0",
                command: "cargo build",
                outcome,
                location,
                fallback_reason: reason,
                worker_id: None,
                remote_exit_code,
                measurements: ExecMeasurements::default(),
                result_dirs: None,
                error_code,
                admission: None,
                refusal: None,
            })
        };
        use CommandResult::*;
        for (outcome, location, code, reason, error, expected) in [
            ("completed", "remote", Some(0), None, None, Answered),
            ("completed", "remote", Some(101), None, None, Answered),
            ("completed", "remote", Some(130), None, None, Cancelled),
            ("completed", "remote", Some(137), None, None, NoResult),
            // The worker lacks a tool: that says nothing about the program.
            (
                "completed",
                "remote",
                Some(1),
                Some("worker_env_remediation"),
                None,
                NoResult,
            ),
            (
                "completed",
                "remote",
                Some(1),
                None,
                Some("RCH-E330"),
                NoResult,
            ),
            (
                "completed",
                "local",
                Some(0),
                Some("daemon unavailable"),
                None,
                RanHere,
            ),
            (
                "refused",
                "remote",
                None,
                Some("compatible_workers_busy"),
                None,
                Refused,
            ),
            (
                "refused",
                "local",
                None,
                Some("queue_timeout"),
                None,
                Refused,
            ),
            ("cancelled", "remote", Some(130), None, None, Cancelled),
            (
                "collection_error",
                "remote",
                Some(102),
                None,
                None,
                NoResult,
            ),
            (
                "deadline_exceeded",
                "remote",
                Some(137),
                None,
                None,
                NoResult,
            ),
            ("transport_error", "remote", None, None, None, NoResult),
        ] {
            assert_eq!(
                envelope(outcome, location, code, reason, error),
                expected,
                "{outcome} {location} {code:?} {reason:?} {error:?}"
            );
        }
    }
}

#[cfg(test)]
mod wrapped_signal_tests {
    use super::{CommandResult, cargo_child_signal, killed_compiler_note, remote_run_result};

    const CARGO_SIGILL_LINE: &str = "  process didn't exit successfully: `/data/projects/avx2probe/.rch-target-ovh-b-pool-75509f/debug/build/avx2probe/b03d/out/build_script_build` (signal: 4, SIGILL: illegal instruction)";

    #[test]
    fn detects_cargo_wrapped_build_script_sigill_at_exit_101() {
        assert_eq!(cargo_child_signal(101, CARGO_SIGILL_LINE), Some(4));
    }

    /// The 2026-11-08 ts1 incident: a lib test died with SIGBUS on a worker
    /// with AVX2. That is not a CPU-capability fault and must not quarantine.
    #[test]
    fn cargo_wrapped_sigbus_is_not_a_cpu_capability_fault() {
        let test_binary = "process didn't exit successfully: `/data/projects/frankensqlite/.rch-target-ts1-pool-1f2e/debug/deps/fsqlite_vfs-0c1d2e3f4a5b6c7d` (signal: 7, SIGBUS: access to undefined memory)";
        assert_eq!(cargo_child_signal(101, test_binary), None);
        let build_script = "  process didn't exit successfully: `/data/projects/p/target/debug/build/p-1a2b/build-script-build` (signal: 7, SIGBUS: access to undefined memory)";
        assert_eq!(cargo_child_signal(101, build_script), None);
        assert!(
            !super::remote_failure_is_worker_fault(test_binary, 101),
            "SIGBUS alone is not a CPU-capability worker fault"
        );
    }

    #[test]
    fn sigill_still_classifies_when_a_sigbus_line_precedes_it() {
        let output = format!(
            "process didn't exit successfully: `t` (signal: 7, SIGBUS: access to undefined memory)\n{CARGO_SIGILL_LINE}"
        );
        assert_eq!(cargo_child_signal(101, &output), Some(4));
        assert!(!super::remote_failure_is_worker_fault(&output, 101));
        for text in [
            format!("assertion failed: {CARGO_SIGILL_LINE}"),
            CARGO_SIGILL_LINE.replace("build_script_build", "test-binary"),
            format!("{CARGO_SIGILL_LINE} (example)"),
        ] {
            assert_eq!(cargo_child_signal(101, &text), None);
        }
    }

    #[test]
    fn zero_exit_never_classifies_even_with_marker() {
        assert_eq!(cargo_child_signal(0, CARGO_SIGILL_LINE), None);
        assert_eq!(cargo_child_signal(137, CARGO_SIGILL_LINE), None);
        assert_eq!(cargo_child_signal(1, CARGO_SIGILL_LINE), None);
    }

    #[test]
    fn markers_on_separate_lines_do_not_classify() {
        // e.g. test output that PRINTS a sample cargo error across lines, or
        // mentions the signal marker without cargo's process-death prefix.
        let output =
            "left: `didn't exit successfully`\nright: `(signal: 4, SIGILL: illegal instruction)`";
        assert_eq!(cargo_child_signal(101, output), None);
    }

    #[test]
    fn a_killed_compiler_is_told_apart_from_a_compile_error() {
        let killed = |program: &str| {
            format!(
                "error: could not compile `serde` (lib)\n\nCaused by:\n  process didn't exit \
                 successfully: `{program} --crate-name serde` (signal: 9, SIGKILL: kill)"
            )
        };
        for program in [
            "/home/u/.rustup/toolchains/nightly/bin/rustc",
            "/t/bin/clippy-driver /t/bin/rustc",
            "rustdoc",
            "/t/debug/build/x-1/build-script-build",
        ] {
            let output = killed(program);
            assert_eq!(cargo_child_signal(101, &output), Some(9), "{program}");
            assert!(killed_compiler_note(101, &output).contains("no compile error"));
            // Cargo and the kernel report a kill of the whole build differently.
            assert_eq!(cargo_child_signal(137, &output), None);
            // Another crate has a real error: say nothing that hides it.
            for real in [
                "error: could not compile `app` (lib) due to 1 previous error",
                "\u{1b}[1m\u{1b}[91merror\u{1b}[0m\u{1b}[1m:\u{1b}[0m could not compile `app` \
                 (bin \"app\") due to 2 previous errors; 1 warning emitted",
            ] {
                for both in [format!("{real}\n{output}"), format!("{output}\n{real}")] {
                    assert_eq!(cargo_child_signal(101, &both), None, "{both}");
                    assert_eq!(killed_compiler_note(101, &both), "");
                    let sigill = format!("{both}\n{CARGO_SIGILL_LINE}");
                    assert_eq!(cargo_child_signal(101, &sigill), Some(4));
                }
            }
        }
        // A test program that was killed is the project's own business.
        let test = killed("/t/debug/deps/serde-0123456789abcdef");
        assert_eq!(cargo_child_signal(101, &test), None);
        assert_eq!(killed_compiler_note(101, &test), "");
        assert_eq!(killed_compiler_note(101, CARGO_SIGILL_LINE), "");
        // The worker still needs its health check after a SIGILL.
        for both in [
            format!("{CARGO_SIGILL_LINE}\n{}", killed("rustc")),
            format!("{}\n{CARGO_SIGILL_LINE}", killed("rustc")),
        ] {
            assert_eq!(cargo_child_signal(101, &both), Some(4));
        }
    }

    #[test]
    fn a_failure_of_the_worker_is_no_answer_about_the_code() {
        let killed = "  process didn't exit successfully: `rustc --crate-name serde` (signal: 9, SIGKILL: kill)";
        let library = "The system library `z` required by crate `sample` was not found.";
        for (exit_code, stderr, expected) in [
            (101, killed, CommandResult::NoResult),
            (101, CARGO_SIGILL_LINE, CommandResult::NoResult),
            (101, library, CommandResult::NoResult),
            (127, "rustup: command not found", CommandResult::NoResult),
            (127, "sh: 1: make: not found", CommandResult::NoResult),
            (
                101,
                "error: failed to write lib.rmeta: No space left on device (os error 28)",
                CommandResult::NoResult,
            ),
            (
                1,
                "gcc: fatal error: Killed signal terminated program cc1",
                CommandResult::NoResult,
            ),
            (
                101,
                "collect2: fatal error: ld terminated with signal 9 [Killed]",
                CommandResult::NoResult,
            ),
            (
                1,
                "clang: error: unable to execute command: Killed",
                CommandResult::NoResult,
            ),
            (137, "", CommandResult::NoResult),
            (130, "", CommandResult::Cancelled),
            (0, killed, CommandResult::Answered),
            (0, "No space left on device", CommandResult::Answered),
            (
                101,
                "test result: FAILED. 3 passed; 1 failed",
                CommandResult::Answered,
            ),
            (
                101,
                "error: could not compile `app` (lib) due to 1 previous error",
                CommandResult::Answered,
            ),
            (
                1,
                "gcc: fatal error: no input files",
                CommandResult::Answered,
            ),
            (
                1,
                "error: no such command: `biuld`",
                CommandResult::Answered,
            ),
        ] {
            assert_eq!(
                remote_run_result(stderr, exit_code),
                expected,
                "{exit_code}: {stderr}"
            );
        }
    }

    #[test]
    fn other_signals_in_marker_do_not_classify() {
        let line = "process didn't exit successfully: `rustc …` (signal: 11, SIGSEGV: invalid memory reference)";
        assert_eq!(cargo_child_signal(101, line), None);
    }

    #[test]
    fn ordinary_build_error_output_does_not_classify() {
        let output = "error[E0308]: mismatched types\n --> src/main.rs:1:1";
        assert_eq!(cargo_child_signal(101, output), None);
    }
}
