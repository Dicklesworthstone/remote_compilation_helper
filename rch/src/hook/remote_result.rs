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
//! - **Signal classification** — [`is_signal_killed`] / [`signal_name`] decode the
//!   `128 + N` signal-exit convention.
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
    /// This attempt's launcher reported deadline enforcement and exited 137.
    pub(super) deadline_triggered: bool,
    /// Effective status sent on release and returned to the caller.
    pub(super) exit_code: i32,
    /// Present only when output delivery overrode the command's status.
    /// The command itself can exit 102, even when delivery also fails.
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
    pub(super) disk_observation: Option<rch_common::BuildDiskObservation>,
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
#[derive(Debug, Clone, serde::Serialize)]
pub(super) struct ExecResultDirStat {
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
#[derive(Debug, serde::Serialize)]
pub(crate) struct ExecAdmissionReference {
    pub local_wrapper_id: String,
    pub remote_build_id: String,
    pub worker_id: String,
    pub journal_path: String,
    pub terminal_acknowledged: bool,
    pub strict_remote: bool,
    pub caller_command_fingerprint: String,
}

/// Caller measurements for one invocation. Only the last admitted pipeline
/// contributes phases and transfer counters. Earlier attempts still cost time
/// in the wrapper total. A missing remote result cannot establish zero bytes.
#[derive(Debug, Default, serde::Serialize)]
pub(super) struct ExecMeasurements {
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timing: Option<CommandTimingBreakdown>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer: Option<rch_common::ReleaseTransferCounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_attempts: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admission_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pipeline_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    classification_us: Option<u64>,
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
        admission: Duration,
        pipeline: Duration,
        cleanup: Duration,
    ) -> Self {
        Self {
            duration_ms: None,
            timing: timing.map(|mut phases| {
                phases.classify = classification;
                phases.cleanup = Some(cleanup);
                // Admission includes queuing and sometimes daemon recovery.
                // It cannot supply the selector-only measurement.
                phases
            }),
            transfer,
            remote_attempts: Some(remote_attempts),
            admission_ms: Some(u64::try_from(admission.as_millis()).unwrap_or(u64::MAX)),
            pipeline_ms: Some(u64::try_from(pipeline.as_millis()).unwrap_or(u64::MAX)),
            classification_us: classification.map(reported_classification_us),
        }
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
/// its deadline (exit 137). Transport and collection errors denote failure
/// to deliver the result.
#[derive(Debug, serde::Serialize)]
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
    emit_serialized_envelope(env, env.remote_exit_code);
}

/// Preserve remote_exit_code as the status recorded in the job journal.
/// Only failed collection needs a second field for the command's own exit.
pub(super) fn emit_collection_error(env: &ExecResultEnvelope<'_>, payload_exit_code: i32) {
    #[derive(serde::Serialize)]
    struct CollectionErrorEnvelope<'a> {
        #[serde(flatten)]
        execution: &'a ExecResultEnvelope<'a>,
        payload_exit_code: i32,
    }

    emit_serialized_envelope(
        &CollectionErrorEnvelope {
            execution: env,
            payload_exit_code,
        },
        env.remote_exit_code,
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
    );
}

fn emit_serialized_envelope(env: &impl serde::Serialize, payload_exit: Option<i32>) {
    let Some(ctx) = MACHINE_OUTPUT.get() else {
        return;
    };
    use std::io::Write;
    if let Err(error) = ctx.json_compact(env) {
        // A lost result is failure even if compilation succeeded. Avoid a
        // panic or a second stdout document when either stream is closed.
        let _ = writeln!(
            std::io::stderr().lock(),
            "[RCH] execution result output failed: {error}"
        );
        std::process::exit(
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
    if exit_code == 0 || exit_code == EXIT_TEST_FAILURES || is_signal_killed(exit_code).is_some() {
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
    if exit_code == 0 {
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

/// Check if the process was killed by a signal.
///
/// Exit codes > 128 indicate the process was terminated by a signal.
/// The signal number is exit_code - 128.
///
/// Common signals:
/// - 137 (SIGKILL = 9): Cause unknown without independent worker evidence
/// - 143 (SIGTERM = 15): Graceful termination request
/// - 139 (SIGSEGV = 11): Segmentation fault
#[allow(dead_code)]
pub(super) fn is_signal_killed(exit_code: i32) -> Option<i32> {
    if exit_code > EXIT_SIGNAL_BASE {
        Some(exit_code - EXIT_SIGNAL_BASE)
    } else {
        None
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

/// Detect a Cargo-wrapped SIGILL without asserting a CPU-capability diagnosis.
///
/// Live verification against ovh-b (2026-08-09) showed the incident-class
/// fault never reaches the exit-code arm: when a build script or proc-macro
/// dies by SIGILL, cargo does NOT propagate 128+N — it prints
/// `process didn't exit successfully: `…` (signal: 4, SIGILL: illegal
/// instruction)` and exits 101, hiding the signal behind a build failure.
///
/// Sniff cargo's diagnostic line instead. Both markers must appear on the
/// SAME line so incidental strings in test output cannot spoof a quarantine,
/// and only Cargo's failure exit 101 classifies.
///
/// Only SIGILL enters this recovery class, exactly as for the exit-code arm
/// ([`is_runtime_fault_signal`]). SIGBUS means a bad memory access: almost
/// always a truncated mmap, a full tmpfs or an I/O error, sometimes a bug in
/// the project under test. Counting it here quarantined ts1 (which has AVX2)
/// on 2026-11-08, when a frankensqlite `fsqlite-vfs` lib test died with
/// SIGBUS and the hook recorded a fixed "build-script SIGILL" reason.
pub(super) fn wrapped_runtime_fault_signal(exit_code: i32, output: &str) -> Option<i32> {
    if exit_code != EXIT_TEST_FAILURES {
        return None;
    }
    output
        .lines()
        .any(|line| {
            line.contains("didn't exit successfully") && line.contains("(signal: 4, SIGILL")
        })
        .then_some(4)
}

/// Decide health reporting before release, while admission ownership is live.
/// A deadline-enforced result cannot turn an earlier diagnostic into a new
/// runtime incident. Successful fixtures and ordinary failed tests never do so.
pub(super) fn remote_result_requires_runtime_recovery(result: &RemoteExecutionResult) -> bool {
    !result.deadline_triggered
        && (is_signal_killed(result.exit_code).is_some_and(is_runtime_fault_signal)
            || wrapped_runtime_fault_signal(result.exit_code, &result.stderr).is_some())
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
        || is_signal_killed(exit_code).is_some_and(is_runtime_fault_signal)
        || wrapped_runtime_fault_signal(exit_code, stderr).is_some()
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
mod source_sync_output_tests {
    use super::*;

    #[test]
    fn missing_remote_result_preserves_attempts_without_inventing_phase_or_byte_counts() {
        let measurements = ExecMeasurements::remote(
            None,
            None,
            2,
            None,
            Duration::from_millis(8),
            Duration::from_millis(31),
            Duration::ZERO,
        )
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
            Duration::from_millis(7),
            Duration::from_millis(23),
            Duration::from_millis(5),
        )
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
                Duration::from_millis(12),
                Duration::from_millis(74),
                Duration::from_millis(3),
            )
            .finish(Duration::from_millis(125)),
            result_dirs: None,
            error_code: None,
            admission: None,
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
}

#[cfg(test)]
mod wrapped_signal_tests {
    use super::wrapped_runtime_fault_signal;

    const CARGO_SIGILL_LINE: &str = "  process didn't exit successfully: `/data/projects/avx2probe/.rch-target-ovh-b-pool-75509f/debug/build/avx2probe/b03d/out/build_script_build` (signal: 4, SIGILL: illegal instruction)";

    #[test]
    fn detects_cargo_wrapped_build_script_sigill_at_exit_101() {
        assert_eq!(
            wrapped_runtime_fault_signal(101, CARGO_SIGILL_LINE),
            Some(4)
        );
    }

    /// The 2026-11-08 ts1 incident: a lib test died with SIGBUS on a worker
    /// with AVX2. That is not a CPU-capability fault and must not quarantine.
    #[test]
    fn cargo_wrapped_sigbus_is_not_a_cpu_capability_fault() {
        let test_binary = "process didn't exit successfully: `/data/projects/frankensqlite/.rch-target-ts1-pool-1f2e/debug/deps/fsqlite_vfs-0c1d2e3f4a5b6c7d` (signal: 7, SIGBUS: access to undefined memory)";
        assert_eq!(wrapped_runtime_fault_signal(101, test_binary), None);
        let build_script = "  process didn't exit successfully: `/data/projects/p/target/debug/build/p-1a2b/build-script-build` (signal: 7, SIGBUS: access to undefined memory)";
        assert_eq!(wrapped_runtime_fault_signal(101, build_script), None);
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
        assert_eq!(wrapped_runtime_fault_signal(101, &output), Some(4));
        assert!(super::remote_failure_is_worker_fault(&output, 101));
    }

    #[test]
    fn zero_exit_never_classifies_even_with_marker() {
        assert_eq!(wrapped_runtime_fault_signal(0, CARGO_SIGILL_LINE), None);
        assert_eq!(wrapped_runtime_fault_signal(137, CARGO_SIGILL_LINE), None);
        assert_eq!(wrapped_runtime_fault_signal(1, CARGO_SIGILL_LINE), None);
    }

    #[test]
    fn markers_on_separate_lines_do_not_classify() {
        // e.g. test output that PRINTS a sample cargo error across lines, or
        // mentions the signal marker without cargo's process-death prefix.
        let output =
            "left: `didn't exit successfully`\nright: `(signal: 4, SIGILL: illegal instruction)`";
        assert_eq!(wrapped_runtime_fault_signal(101, output), None);
    }

    #[test]
    fn other_signals_in_marker_do_not_classify() {
        // SIGKILL (OOM) stays with the resource-exhaustion handling.
        let line = "process didn't exit successfully: `rustc …` (signal: 9, SIGKILL: kill)";
        assert_eq!(wrapped_runtime_fault_signal(101, line), None);
    }

    #[test]
    fn ordinary_build_error_output_does_not_classify() {
        let output = "error[E0308]: mismatched types\n --> src/main.rs:1:1";
        assert_eq!(wrapped_runtime_fault_signal(101, output), None);
    }
}
