//! Unix socket API for hook-daemon communication.
//!
//! Implements a simple HTTP-like protocol over Unix socket:
//! - Request: `GET /select-worker?project=X&cores=N\n`
//! - Response: JSON `SelectionResponse` or error

use crate::DaemonContext;
use crate::alerts::AlertInfo;
use crate::events::EventBus;
use crate::history::{
    ActiveBuildAdmission, BuildHistory, QueueSelectionContract, QueuedWaiterClaim,
};
use crate::metrics;
use crate::metrics::budget::{self, BudgetStatusResponse};
use crate::reload;
use crate::restart_admission::{MaintenanceFence, MaintenancePeer, RestartAdmissionState};
use crate::telemetry::{collect_telemetry_from_worker, publish_collected_telemetry};
use crate::workers::{
    WorkerCapabilitiesResponse, get_workers_capabilities, handle_worker_disable,
    handle_worker_drain, handle_worker_enable,
};
use anyhow::{Context, Result, anyhow};
use chrono::{Duration as ChronoDuration, Utc};
use rch_common::RestartAdmissionResponse;
use rch_common::job_identity::journal::{
    JobJournalGate, JobLeaseDirectory, lease_bytes_fully_modeled, lease_reap_candidate,
};
use rch_common::job_identity::{DurableJobLease, LOCAL_WRAPPER_ID_PREFIX};
use rch_common::process_identity::{OwnerPresence, ProcessIdentity, owner_presence};
use rch_common::readiness::PoolReadiness;
use rch_common::{
    ApiError, BuildHeartbeatRequest, BuildLocation, BuildRecord, BuildStats, BypassRecord,
    BypassRecordStore, CircuitState, CommandPriority, ErrorCode, ReleaseRequest,
    RepoConvergenceObservationRequest, RepoConvergenceObservationResponse, RequiredRuntime,
    SELECTION_RESPONSE_PROTOCOL_VERSION, SavedTimeStats, SelectedWorker, SelectionConvergenceScope,
    SelectionReason, SelectionRequest, SelectionResponse, WorkerId, WorkerStatus,
    default_bypass_record_path,
};
use rch_telemetry::protocol::{TelemetrySource, TestRunRecord, TestRunStats, WorkerTelemetry};
use rch_telemetry::speedscore::SpeedScore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tracing::{debug, info, warn};
use uuid::Uuid;

#[path = "ssh_transport_lease.rs"]
mod ssh_transport_lease;

// ============================================================================
// Helper Functions
// ============================================================================

const MAX_LINE_SIZE: usize = 65536; // 64KB

async fn read_line_with_limit<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut String,
    limit: usize,
) -> Result<usize> {
    let mut bytes = Vec::new();
    let mut count = 0;
    while count < limit {
        let byte = reader.read_u8().await;
        match byte {
            Ok(b) => {
                count += 1;
                bytes.push(b);
                if b == b'\n' {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }

    if count >= limit && bytes.last() != Some(&b'\n') {
        return Err(anyhow!("Request line exceeded limit of {} bytes", limit));
    }

    let s = String::from_utf8(bytes).map_err(|e| anyhow!("Invalid UTF-8 in request: {}", e))?;
    buf.push_str(&s);
    Ok(count)
}

/// Format wait time in seconds to a human-readable string.
fn format_wait_time(secs: u64) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        let mins = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{}m", mins)
        } else {
            format!("{}m {}s", mins, s)
        }
    } else {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        if mins == 0 {
            format!("{}h", hours)
        } else {
            format!("{}h {}m", hours, mins)
        }
    }
}

/// Parsed API request variants.
#[derive(Debug)]
enum ApiRequest {
    /// Read-only placement observation for `rch admit`; reserves nothing.
    AdmissionPreview(rch_common::admission_preview::PreviewRequest),
    /// Inspect or explicitly forget estimation evidence, never live reservations.
    Footprints {
        project: String,
        command: Option<String>,
        forget: bool,
    },
    SelectWorker {
        request: SelectionRequest,
        /// Client-minted identity supplied before daemon contact.
        local_wrapper_id: Option<String>,
        /// If true and all workers are busy, enqueue and wait for a worker.
        wait_for_worker: bool,
        /// Requested queue duration and whether a compile explicitly opted in
        /// to a longer batch wait.
        queue_wait: QueueWait,
        /// Report which worker would be chosen without reserving slots or
        /// opening a durable build (`rch diagnose`).
        dry_run: bool,
        /// Resume only an identity-matched durable queue row from a prior daemon.
        resume_queued: bool,
        /// A job's `cores` is only the client's configured default
        /// (`job_mode=1&cores_default=1`); see `fitted_default_job_cores`.
        default_job_cores: bool,
        /// Optional closure-scoped convergence lookup key (`bd-vvmd.3.3`).
        convergence_scope: Option<SelectionConvergenceScope>,
        /// Preview-only workers to exclude (e.g. live-checkout refusal probe
        /// during `rch diagnose`, `bd-1tash`). Rejected unless `dry_run == true`.
        preview_excluded_workers: Vec<WorkerId>,
    },
    ReleaseWorker(Box<ReleaseRequest>),
    ReleaseBeforeLaunch(Box<ReleaseRequest>),
    RecordBuild {
        worker_id: WorkerId,
        project: String,
        is_test: bool,
    },
    BuildHeartbeat,
    IngestTelemetry(TelemetrySource),
    TestRun,
    TelemetryPoll {
        worker_id: WorkerId,
    },
    SpeedScore {
        worker_id: WorkerId,
    },
    SpeedScoreHistory {
        worker_id: WorkerId,
        days: u32,
        limit: usize,
        offset: usize,
    },
    SpeedScores,
    WorkersCapabilities {
        refresh: bool,
        worker_id: Option<WorkerId>,
    },
    BenchmarkTrigger {
        worker_id: WorkerId,
    },
    Events,
    Status,
    Metrics,
    Health,
    Ready,
    Budget,
    SelfTestStatus,
    SelfTestHistory {
        limit: usize,
    },
    SelfTestRun(SelfTestRunRequest),
    /// Scheduler-admitted live load canary (`POST /self-test/load-canary`, `bd-tx1bf`).
    SelfTestLoadCanary(LoadCanaryRequest),
    Shutdown {
        fence: MaintenanceFence,
        force: bool,
    },
    /// Atomically mutate fenced daemon maintenance admission.
    RestartAdmission {
        fence: MaintenanceFence,
        action: MaintenanceAction,
    },
    /// Read the restart barrier without changing daemon state.
    RestartAdmissionStatus,
    /// Reload configuration (workers.toml) without restart.
    Reload,
    CancelBuild {
        build_id: u64,
        force: bool,
        local_wrapper_id: Option<String>,
    },
    CancelJob {
        local_wrapper_id: String,
    },
    CancelAllBuilds {
        force: bool,
    },
    /// Retire an orphaned build no cancellation can confirm (`rch jobs forget`).
    ForgetBuild {
        build_id: u64,
        local_wrapper_id: Option<String>,
    },
    BuildRecovery {
        build_id: u64,
        local_wrapper_id: String,
    },
    /// Drain a worker (stop sending new jobs, let existing jobs complete).
    WorkerDrain {
        worker_id: WorkerId,
    },
    /// Enable a previously disabled/draining worker.
    WorkerEnable {
        worker_id: WorkerId,
    },
    /// Disable a worker with optional reason and drain behavior.
    WorkerDisable {
        worker_id: WorkerId,
        reason: Option<String>,
        /// If true, drain existing jobs before fully disabling.
        drain_first: bool,
        /// Explicit administrative duration, in positive whole seconds.
        for_secs: Option<u64>,
    },
    /// Report loss of process observability without completing/releasing a job.
    WorkerProcessObservationFailure {
        worker_id: WorkerId,
        build_id: u64,
        local_wrapper_id: Option<String>,
    },
    /// Report an observed SIGILL without completing/releasing the admitted job
    /// or changing administrative intent. The underlying cause is unverified.
    WorkerRuntimeExecutionFailure {
        worker_id: WorkerId,
        build_id: u64,
        local_wrapper_id: Option<String>,
    },
    /// Get repo convergence status for all or a specific worker.
    RepoConvergenceStatus {
        worker_id: Option<WorkerId>,
    },
    /// Simulate convergence dry-run for a worker.
    RepoConvergenceDryRun {
        worker_id: WorkerId,
    },
    /// Trigger targeted convergence repair for a worker.
    RepoConvergenceRepair {
        worker_id: WorkerId,
    },
    /// Ingest an authenticated per-build repo convergence observation (`bd-vvmd.3.2`).
    RepoConvergenceObserve,
}

// ============================================================================
// Status Response Types (per bead remote_compilation_helper-3sy)
// ============================================================================

/// Full status response for GET /status endpoint.
///
/// Named `DaemonFullStatus` to distinguish from CLI's `SystemOverview` type.
#[derive(Debug, Serialize)]
pub struct DaemonFullStatus {
    /// Daemon metadata.
    pub daemon: DaemonStatusInfo,
    /// Effective admission state and the separately fenced maintenance owner.
    pub admission: RestartAdmissionResponse,
    /// Assignable capacity under this exact admission snapshot.
    pub readiness: PoolReadiness,
    /// Worker states.
    pub workers: Vec<WorkerStatusInfo>,
    /// Currently active builds.
    pub active_builds: Vec<ActiveBuild>,
    /// Queued builds waiting for workers.
    pub queued_builds: Vec<QueuedBuild>,
    /// Recent completed builds.
    pub recent_builds: Vec<BuildRecord>,
    /// Issues and warnings.
    pub issues: Vec<Issue>,
    /// Active alerts from worker health monitoring.
    pub alerts: Vec<AlertInfo>,
    /// Aggregate statistics.
    pub stats: BuildStats,
    /// Aggregate test run statistics.
    pub test_stats: TestRunStats,
    /// Saved time statistics from remote builds.
    pub saved_time: SavedTimeStats,
    /// Operator-facing remediation view: a compact, redacted snapshot of the
    /// remediation posture (desired/live fleet, admissibility, proof queue,
    /// jobs, disk pressure, telemetry freshness, recent incidents) rendered by
    /// the TUI/web dashboards (bd-session-history-remediation-ocv9i.14.4).
    /// Assembled once here so the three surfaces cannot disagree.
    pub remediation: rch_common::remediation_view::RemediationView,
}

/// Daemon metadata.
#[derive(Debug, Serialize)]
pub struct DaemonStatusInfo {
    /// Process ID.
    pub pid: u32,
    /// Uptime in seconds.
    pub uptime_secs: u64,
    /// Daemon version.
    pub version: String,
    /// Unix socket path.
    pub socket_path: String,
    /// When daemon started (ISO 8601).
    pub started_at: String,
    /// Total workers configured.
    pub workers_total: usize,
    /// Healthy workers.
    pub workers_healthy: usize,
    /// Total slots.
    pub slots_total: u32,
    /// Available slots.
    pub slots_available: u32,
}

/// Worker status information.
#[derive(Debug, Serialize)]
pub struct WorkerStatusInfo {
    /// Worker ID.
    pub id: String,
    /// Host address.
    pub host: String,
    /// SSH user.
    pub user: String,
    /// Current status.
    pub status: String,
    /// Circuit breaker state.
    pub circuit_state: String,
    /// Used slots.
    pub used_slots: u32,
    /// Total slots.
    pub total_slots: u32,
    /// Speed score (0-100).
    pub speed_score: f64,
    /// Last measured health-check latency in milliseconds, if observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub probe_times: rch_common::readiness::WorkerProbeTimes,
    /// Last error message, if any.
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_topology_mismatches: Vec<rch_common::SourceTopologyMismatch>,
    /// Consecutive failure count.
    pub consecutive_failures: u32,
    /// Seconds until circuit auto-recovers (None if not open or cooldown elapsed).
    pub recovery_in_secs: Option<u64>,
    /// Recent health check results (true=success, false=failure).
    /// Most recent result is at the end. Used for history visualization.
    pub failure_history: Vec<bool>,
    /// Normalized storage pressure state.
    pub pressure_state: String,
    /// Confidence level for the pressure decision.
    pub pressure_confidence: String,
    /// Stable pressure reason code.
    pub pressure_reason_code: String,
    /// Policy rule provenance for pressure classification.
    pub pressure_policy_rule: String,
    /// Measured free disk (GB), if available.
    pub pressure_disk_free_gb: Option<f64>,
    /// Measured total disk (GB), if available.
    pub pressure_disk_total_gb: Option<f64>,
    /// Measured free-disk ratio, if available.
    pub pressure_disk_free_ratio: Option<f64>,
    /// Free space (GB) on the filesystem holding build trees, which sizes
    /// slots and the free-space floor (GH #78). Absent when the worker reports
    /// no separate build-disk sample.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pressure_build_disk_free_gb: Option<f64>,
    /// Total size (GB) of the build-disk filesystem, if reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pressure_build_disk_total_gb: Option<f64>,
    /// Last disk I/O utilization sample, if available.
    pub pressure_disk_io_util_pct: Option<f64>,
    /// Last memory pressure sample, if available.
    pub pressure_memory_pressure: Option<f64>,
    /// Age of latest telemetry sample in seconds, if available.
    pub pressure_telemetry_age_secs: Option<u64>,
    /// Whether the latest telemetry sample is fresh enough for high-confidence policy decisions.
    pub pressure_telemetry_fresh: bool,
    /// Active temporary-bypass record for this worker, if it is currently
    /// quarantined on the transient-eligibility axis. `None` for healthy or
    /// admin-disabled workers. Surfaces the bypass reason, next probe, backoff,
    /// and auto-rejoin criteria (bd-session-history-remediation-ocv9i.1.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass: Option<BypassRecord>,
    /// Effective administrative intent from the daemon's live durable store.
    /// A successful health probe does not clear this record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_disable: Option<rch_common::bypass_record::AdminDisableRecord>,
}

/// Active build information (placeholder).
#[derive(Debug, Serialize)]
pub struct ActiveBuild {
    /// Build ID.
    pub id: u64,
    /// Exact decimal ID for clients whose JSON numbers cannot represent u64.
    pub id_text: String,
    /// Project identifier.
    pub project_id: String,
    /// Worker executing the build.
    pub worker_id: String,
    /// Command being executed.
    pub command: String,
    /// When build started (ISO 8601).
    pub started_at: String,
    /// Last heartbeat timestamp (ISO 8601).
    pub last_heartbeat_at: String,
    /// Age of the latest heartbeat sample in seconds.
    pub heartbeat_age_secs: u64,
    /// Last progress-evidence timestamp (ISO 8601).
    pub last_progress_at: String,
    /// Age of latest progress evidence in seconds.
    pub progress_age_secs: u64,
    /// Current heartbeat phase.
    pub heartbeat_phase: String,
    /// Progress detail captured from heartbeat samples.
    pub heartbeat_detail: Option<String>,
    /// Monotonic progress counter from the hook.
    pub heartbeat_counter: u64,
    /// Progress estimate in [0,100], when available.
    pub heartbeat_percent: Option<f64>,
    /// Slots currently owned by this build.
    pub slots: u32,
    /// Latest detector check: hook process alive.
    pub detector_hook_alive: bool,
    /// Latest detector check: heartbeat currently stale.
    pub detector_heartbeat_stale: bool,
    /// Latest detector check: progress evidence currently stale.
    pub detector_progress_stale: bool,
    /// Latest detector confidence in [0,1].
    pub detector_confidence: f64,
    /// Build age at last detector evaluation.
    pub detector_build_age_secs: u64,
    /// Slot count considered by detector at last evaluation.
    pub detector_slots_owned: u32,
    /// Last detector evaluation timestamp (ISO 8601), if available.
    pub detector_last_evaluated_at: Option<String>,
}

/// Queued build information.
///
/// Represents a build waiting for an available worker.
#[derive(Debug, Serialize)]
pub struct QueuedBuild {
    /// Queue position ID.
    pub id: u64,
    /// Exact decimal ID for clients whose JSON numbers cannot represent u64.
    pub id_text: String,
    /// Project identifier.
    pub project_id: String,
    /// Command to execute.
    pub command: String,
    /// When build was queued (ISO 8601).
    pub queued_at: String,
    /// Queue position (1-indexed).
    pub position: usize,
    /// Slots needed.
    pub slots_needed: u32,
    /// Estimated start time (ISO 8601), if available.
    pub estimated_start: Option<String>,
    /// Time waiting in queue (formatted string, e.g., "2m 15s").
    pub wait_time: String,
}

/// Issue or warning.
#[derive(Debug, Serialize)]
pub struct Issue {
    /// Severity: info, warning, error.
    pub severity: String,
    /// Short summary.
    pub summary: String,
    /// Suggested remediation command.
    pub remediation: Option<String>,
    /// The worker this issue is about, when it concerns one worker rather than
    /// the daemon. `rch check` rates such an issue as a degraded fleet, not a
    /// daemon that is not ready. Omitted for daemon-level issues.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
}

// ============================================================================
// Health & Ready Response Types (per bead remote_compilation_helper-lia)
// ============================================================================

/// Health check response.
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    /// Health status: "healthy" or "unhealthy".
    pub status: String,
    /// Daemon version.
    pub version: String,
    /// Uptime in seconds.
    pub uptime_seconds: u64,
}

// ============================================================================
// Self-Test Response Types (per bead remote_compilation_helper-cs7)
// ============================================================================

/// Request to run a scheduler-admitted live load canary (`POST /self-test/load-canary`, `bd-tx1bf`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadCanaryRequest {
    pub submission_id: String,
    pub worker_id: Option<String>,
    pub slots: u32,
    pub timeout_secs: u64,
}

/// Request to run a self-test.
#[derive(Debug)]
pub struct SelfTestRunRequest {
    pub worker_ids: Vec<String>,
    pub project: Option<String>,
    pub timeout_secs: Option<u64>,
    pub release_mode: bool,
    pub scheduled: bool,
    /// Optional per-run retry-count override (`retries` query param). A bounded
    /// smoke canary passes `Some(0)` for one fail-fast attempt.
    pub retries: Option<u32>,
}

/// Status response for self-test scheduler.
#[derive(Debug, Serialize)]
pub struct SelfTestStatusResponse {
    pub enabled: bool,
    pub schedule: Option<String>,
    pub interval: Option<String>,
    pub last_run: Option<crate::self_test::SelfTestRunRecord>,
    pub next_run: Option<String>,
}

/// History response for self-tests.
#[derive(Debug, Serialize)]
pub struct SelfTestHistoryResponse {
    pub runs: Vec<crate::self_test::SelfTestRunRecord>,
    pub results: Vec<crate::self_test::SelfTestResultRecord>,
}

/// Run response for self-tests.
#[derive(Debug, Serialize)]
pub struct SelfTestRunResponse {
    pub run: crate::self_test::SelfTestRunRecord,
    pub results: Vec<crate::self_test::SelfTestResultRecord>,
}

/// Build heartbeat ingestion response.
#[derive(Debug, Serialize)]
pub struct BuildHeartbeatResponse {
    pub status: String,
    pub build_id: u64,
    pub worker_id: String,
    pub phase: String,
}

#[derive(Debug)]
enum MaintenanceAction {
    Acquire {
        purpose: String,
        owner_identity: ProcessIdentity,
    },
    Renew,
    Release,
    Recover,
}

// ============================================================================
// Build Cancellation Response Types (per bead remote_compilation_helper-scs)
// ============================================================================

/// Response for a single build cancellation.
#[derive(Debug, Serialize)]
pub struct CancelBuildResponse {
    pub status: String,
    pub build_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub slots_released: u32,
}

/// Response for cancelling multiple builds.
#[derive(Debug, Serialize)]
pub struct CancelAllBuildsResponse {
    pub status: String,
    pub cancelled_count: usize,
    pub cancelled: Vec<CancelledBuildInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Info about a cancelled build.
#[derive(Debug, Serialize)]
pub struct CancelledBuildInfo {
    pub build_id: u64,
    pub worker_id: String,
    pub project_id: String,
    pub slots_released: u32,
}

// ============================================================================
// SpeedScore Response Types (per bead remote_compilation_helper-y8n)
// ============================================================================

/// API view of a SpeedScore.
#[derive(Debug, Serialize)]
pub struct SpeedScoreView {
    pub total: f64,
    pub cpu_score: f64,
    pub memory_score: f64,
    pub disk_score: f64,
    pub network_score: f64,
    pub compilation_score: f64,
    pub measured_at: String,
    pub version: u32,
}

/// Latest SpeedScore response.
#[derive(Debug, Serialize)]
pub struct SpeedScoreResponse {
    pub worker_id: String,
    pub speedscore: Option<SpeedScoreView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// History pagination metadata.
#[derive(Debug, Serialize)]
pub struct PaginationInfo {
    pub total: u64,
    pub offset: usize,
    pub limit: usize,
    pub has_more: bool,
}

/// SpeedScore history response.
#[derive(Debug, Serialize)]
pub struct SpeedScoreHistoryResponse {
    pub worker_id: String,
    pub history: Vec<SpeedScoreView>,
    pub pagination: PaginationInfo,
}

/// SpeedScore list response.
#[derive(Debug, Serialize)]
pub struct SpeedScoreListResponse {
    pub workers: Vec<SpeedScoreWorker>,
}

#[derive(Debug, Serialize)]
pub struct SpeedScoreWorker {
    pub worker_id: String,
    pub speedscore: Option<SpeedScoreView>,
    pub status: WorkerStatus,
}

/// Benchmark trigger response.
#[derive(Debug, Serialize)]
pub struct BenchmarkTriggerResponse {
    pub status: String,
    pub worker_id: String,
    pub request_id: String,
}

// ============================================================================
// Repo Convergence Response Types (per bead bd-vvmd.3.5)
// ============================================================================

/// Worker convergence state view for JSON output.
#[derive(Debug, Serialize)]
pub struct ConvergenceWorkerView {
    pub worker_id: String,
    pub drift_state: String,
    pub drift_confidence: f64,
    pub required_repos: Vec<String>,
    pub synced_repos: Vec<String>,
    pub missing_repos: Vec<String>,
    pub attempt_budget_remaining: u32,
    pub time_budget_remaining_ms: u64,
    pub last_status_check_unix_ms: i64,
    pub remediation: Vec<String>,
}

/// Full convergence status response.
#[derive(Debug, Serialize)]
pub struct RepoConvergenceStatusResponse {
    pub status: String,
    pub workers: Vec<ConvergenceWorkerView>,
    pub recent_outcomes: Vec<crate::repo_convergence::ConvergenceOutcome>,
    pub summary: ConvergenceSummary,
    /// Assignable pool workers with no convergence observations yet (missing coverage).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untracked_workers: Vec<String>,
}

/// Summary statistics for convergence status.
#[derive(Debug, Serialize)]
pub struct ConvergenceSummary {
    pub total_workers: usize,
    pub ready: usize,
    pub drifting: usize,
    pub converging: usize,
    pub failed: usize,
    pub stale: usize,
}

/// Dry-run response: what convergence would do without actually doing it.
#[derive(Debug, Serialize)]
pub struct RepoConvergenceDryRunResponse {
    pub status: String,
    pub worker_id: String,
    pub current_state: String,
    pub missing_repos: Vec<String>,
    pub has_budget: bool,
    pub attempt_budget_remaining: u32,
    pub time_budget_remaining_ms: u64,
    pub would_attempt: bool,
    pub reason: String,
    pub remediation: Vec<String>,
    /// Exact allowlist-validated candidate repo set scoped to this worker.
    #[serde(default)]
    pub scoped_candidate_repos: Vec<String>,
    /// Repo paths rejected locally for violating allowlist or path-safety rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_repos: Vec<String>,
    /// Canonical bound closures associated with this worker.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_closures: Vec<String>,
    /// Whether the daemon has a live read-only observation prober available.
    #[serde(default)]
    pub adapter_available: bool,
    /// Whether the worker is registered and admissible for convergence operations.
    #[serde(default)]
    pub worker_admissible: bool,
    /// Number of active builds currently holding ownership on this worker.
    #[serde(default)]
    pub active_build_count: usize,
    /// Always true for dry-run previews (guarantees zero writes/mutations).
    #[serde(default)]
    pub preview_only: bool,
}

/// Repair response: result of triggering convergence repair.
#[derive(Debug, Serialize)]
pub struct RepoConvergenceRepairResponse {
    pub status: String,
    pub worker_id: String,
    pub action: String,
    pub previous_state: String,
    pub new_state: String,
    pub message: String,
    /// Exact allowlisted repos covered by this repair operation.
    #[serde(default)]
    pub scoped_repos: Vec<String>,
    /// True if an independent read-only observation refresh ran and succeeded.
    #[serde(default)]
    pub refreshed_from_observation: bool,
    /// Error from independent observation refresh or missing adapter, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_error: Option<String>,
    /// Correlation/audit identifier emitted on `repo_convergence.repair_audit`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub audit_id: String,
}

/// Local API response enum for daemon endpoints.
///
/// Uses untagged serialization so success cases serialize directly as data,
/// while errors serialize using the unified ApiError format from rch-common.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum ApiResponse<T: Serialize> {
    Ok(T),
    Error(ApiError),
}

fn selection_response_json(response: &SelectionResponse) -> Result<String> {
    let mut value = serde_json::to_value(response)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| anyhow!("selection response did not serialize as an object"))?;
    object.insert(
        "selection_protocol_version".to_string(),
        serde_json::json!(SELECTION_RESPONSE_PROTOCOL_VERSION),
    );
    Ok(serde_json::to_string(&value)?)
}

/// Log an operator worker action with its caller, so a drain, enable or disable
/// can be attributed later. On 2026-09-28 hz4 and vmi1152480 were drained twice
/// with no admin record and no log line, and nobody could say which agent did
/// it. `ps` is bounded to one second per lookup and its output is truncated.
async fn log_worker_admin_action(
    action: &str,
    worker_id: &WorkerId,
    outcome: &str,
    peer_pid: Option<i32>,
) {
    let caller = match peer_pid {
        Some(pid) => describe_caller(pid).await,
        None => "unknown caller".to_string(),
    };
    info!(
        action,
        worker = %worker_id,
        outcome,
        caller = %caller,
        "Worker admin action"
    );
}

async fn describe_caller(pid: i32) -> String {
    async fn ps(fields: &str, pid: &str) -> Option<String> {
        let output = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::process::Command::new("ps")
                .args(["-o", fields, "-p", pid])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .ok()?
        .ok()?;
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        (!text.is_empty()).then(|| text.chars().take(160).collect())
    }
    let pid_text = pid.to_string();
    let Some(line) = ps("ppid=,command=", &pid_text).await else {
        return format!("pid={pid}");
    };
    let (ppid, command) = line
        .trim_start()
        .split_once(char::is_whitespace)
        .unwrap_or((line.as_str(), ""));
    let parent = ps("command=", ppid.trim()).await.unwrap_or_default();
    format!(
        "pid={pid} cmd={:?} ppid={} parent={parent:?}",
        command.trim(),
        ppid.trim()
    )
}

/// Handle an incoming connection on the Unix socket.
pub async fn handle_connection(
    stream: UnixStream,
    ctx: DaemonContext,
    shutdown_tx: tokio::sync::mpsc::Sender<()>,
) -> Result<()> {
    handle_connection_with_metrics(
        stream,
        ctx,
        shutdown_tx,
        metrics::tracing::request_metrics(),
    )
    .await
}

async fn handle_connection_with_metrics(
    stream: UnixStream,
    ctx: DaemonContext,
    shutdown_tx: tokio::sync::mpsc::Sender<()>,
    request_metrics: Option<rch_telemetry::metrics::Metrics>,
) -> Result<()> {
    // Counted until this handler returns, on every path: long-lived event
    // subscriptions and SSH transport leases included.
    let _connection = metrics::ActiveConnection::open();
    // Bind maintenance, and a pre-2.1 client's release (GH #119), to the
    // connection owner's observed birth before any await. A delayed request
    // may not acquire rights under a recycled PID. Keep the PID separately
    // for operator-action log attribution.
    let peer_pid = stream.peer_cred().ok().and_then(|cred| cred.pid());
    let maintenance_peer = MaintenancePeer::capture(peer_pid);
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();

    // Read the request line
    let n = read_line_with_limit(&mut reader, &mut line, MAX_LINE_SIZE).await?;
    if n == 0 {
        return Ok(()); // Connection closed
    }

    // This route lends transport until its socket closes; its lifetime is not
    // finite API request latency. Capture peer birth above, before any await.
    if ssh_transport_lease::is_request(&line) {
        metrics::inc_requests("ssh-transport-v1");
        return ssh_transport_lease::handle(
            &line,
            &ctx,
            maintenance_peer.as_ref(),
            &mut reader,
            &mut writer,
        )
        .await;
    }

    let line = line.trim();
    debug!("Received request: {}", line);

    // Observe finite request handling, including error returns and cancellation.
    // Event subscriptions live until disconnect, so their lifetime is not a
    // request latency sample. Reading the initial request line is excluded.
    let request = parse_request(line);
    let _request_duration = (!matches!(&request, Ok(ApiRequest::Events)))
        .then(|| metrics::tracing::RequestDuration::start(request_metrics));

    // Parse and handle the request
    let (response_json, content_type) = match request {
        Ok(ApiRequest::Footprints {
            project,
            command,
            forget,
        }) => {
            metrics::inc_requests(if forget {
                "footprints-forget"
            } else {
                "footprints-show"
            });
            (
                handle_footprints(&ctx, project, command, forget).await?,
                "application/json",
            )
        }
        Ok(ApiRequest::SelectWorker {
            request,
            local_wrapper_id,
            wait_for_worker,
            queue_wait,
            dry_run,
            resume_queued,
            default_job_cores,
            convergence_scope,
            preview_excluded_workers,
        }) => {
            metrics::inc_requests("select-worker");
            let response = if dry_run {
                let request = fit_default_job_cores(&ctx.pool, &request, default_job_cores).await;
                handle_select_worker_dry_run_with_options(
                    &ctx,
                    &request,
                    convergence_scope.as_ref(),
                    &preview_excluded_workers,
                )
                .await
            } else {
                handle_select_worker_request_with_convergence(
                    &ctx,
                    request,
                    default_job_cores,
                    wait_for_worker,
                    queue_wait,
                    local_wrapper_id,
                    resume_queued,
                    convergence_scope.as_ref(),
                )
                .await?
            };
            (selection_response_json(&response)?, "application/json")
        }
        Ok(ApiRequest::ReleaseBeforeLaunch(request)) => {
            metrics::inc_requests("release-worker");
            handle_release_worker_from(&ctx, *request, maintenance_peer.as_ref(), true).await?;
            ("{}".to_string(), "application/json")
        }
        Ok(ApiRequest::ReleaseWorker(request)) => {
            let mut request = *request;
            metrics::inc_requests("release-worker");
            // Read optional JSON body line for timing breakdown
            // Use a short timeout to avoid blocking when no body is sent
            let mut body_line = String::new();
            if let Ok(Ok(_)) = tokio::time::timeout(
                Duration::from_millis(50),
                read_line_with_limit(&mut reader, &mut body_line, MAX_LINE_SIZE),
            )
            .await
            {
                let body = body_line.trim();
                if !body.is_empty()
                    && let Ok(timing) =
                        serde_json::from_str::<rch_common::CommandTimingBreakdown>(body)
                {
                    request.timing = Some(timing);
                }
            }
            handle_release_worker_from(&ctx, request, maintenance_peer.as_ref(), false).await?;
            ("{}".to_string(), "application/json")
        }
        Ok(ApiRequest::RecordBuild {
            worker_id,
            project,
            is_test,
        }) => {
            metrics::inc_requests("record-build");
            handle_record_build(&ctx, &worker_id, &project, is_test).await?;
            ("{}".to_string(), "application/json")
        }
        Ok(ApiRequest::BuildHeartbeat) => {
            metrics::inc_requests("build-heartbeat");
            let mut body = String::new();
            match tokio::time::timeout(
                Duration::from_secs(5),
                read_line_with_limit(&mut reader, &mut body, MAX_LINE_SIZE),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    warn!("Build heartbeat body read timed out");
                    return Ok(());
                }
            }
            let payload = body.trim();
            if payload.is_empty() {
                (
                    "{\"status\":\"error\",\"error\":\"empty build heartbeat payload\"}"
                        .to_string(),
                    "application/json",
                )
            } else {
                match serde_json::from_str::<BuildHeartbeatRequest>(payload) {
                    Ok(request) => {
                        let response = handle_build_heartbeat(&ctx, request).await;
                        (serde_json::to_string(&response)?, "application/json")
                    }
                    Err(e) => {
                        warn!("Failed to parse build heartbeat JSON: {}", e);
                        (
                            "{\"status\":\"error\",\"error\":\"invalid build heartbeat payload\"}"
                                .to_string(),
                            "application/json",
                        )
                    }
                }
            }
        }
        Ok(ApiRequest::IngestTelemetry(source)) => {
            metrics::inc_requests("telemetry");
            let mut body = String::new();
            match tokio::time::timeout(
                Duration::from_secs(5),
                read_line_with_limit(&mut reader, &mut body, MAX_LINE_SIZE),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    warn!("Telemetry body read timed out");
                    return Ok(());
                }
            }
            let payload = body.trim();

            if payload.is_empty() {
                warn!("Telemetry ingestion received empty body");
                (
                    "{\"status\":\"error\",\"error\":\"empty telemetry payload\"}".to_string(),
                    "application/json",
                )
            } else {
                match WorkerTelemetry::from_json(payload) {
                    Ok(telemetry) => {
                        if !telemetry.is_compatible() {
                            warn!(
                                "Telemetry protocol version mismatch for worker {}",
                                telemetry.worker_id
                            );
                        }
                        ctx.telemetry.ingest(telemetry, source);
                        ("{\"status\":\"ok\"}".to_string(), "application/json")
                    }
                    Err(e) => {
                        warn!("Failed to parse telemetry JSON: {}", e);
                        (
                            "{\"status\":\"error\",\"error\":\"invalid telemetry payload\"}"
                                .to_string(),
                            "application/json",
                        )
                    }
                }
            }
        }
        Ok(ApiRequest::TestRun) => {
            metrics::inc_requests("test-run");
            let mut body = String::new();
            match tokio::time::timeout(
                Duration::from_secs(5),
                read_line_with_limit(&mut reader, &mut body, MAX_LINE_SIZE),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    warn!("Test run body read timed out");
                    return Ok(());
                }
            }
            let payload = body.trim();

            if payload.is_empty() {
                warn!("Test run ingestion received empty body");
                (
                    "{\"status\":\"error\",\"error\":\"empty test run payload\"}".to_string(),
                    "application/json",
                )
            } else {
                match TestRunRecord::from_json(payload) {
                    Ok(record) => {
                        ctx.telemetry.record_test_run(record);
                        ("{\"status\":\"ok\"}".to_string(), "application/json")
                    }
                    Err(e) => {
                        warn!("Failed to parse test run JSON: {}", e);
                        (
                            "{\"status\":\"error\",\"error\":\"invalid test run payload\"}"
                                .to_string(),
                            "application/json",
                        )
                    }
                }
            }
        }
        Ok(ApiRequest::TelemetryPoll { worker_id }) => {
            metrics::inc_requests("telemetry-poll");
            let response = handle_telemetry_poll(&ctx, &worker_id).await;
            let response_json = serde_json::to_string(&response)?;
            (response_json, "application/json")
        }
        Ok(ApiRequest::SpeedScore { worker_id }) => {
            metrics::inc_requests("speedscore");
            let response = handle_speedscore(&ctx, &worker_id).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::SpeedScoreHistory {
            worker_id,
            days,
            limit,
            offset,
        }) => {
            metrics::inc_requests("speedscore-history");
            let response = handle_speedscore_history(&ctx, &worker_id, days, limit, offset).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::SpeedScores) => {
            metrics::inc_requests("speedscore-list");
            let response = handle_speedscore_list(&ctx).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::WorkersCapabilities { refresh, worker_id }) => {
            metrics::inc_requests("workers-capabilities");
            let response = handle_workers_capabilities(&ctx, refresh, worker_id.as_ref()).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::BenchmarkTrigger { worker_id }) => {
            metrics::inc_requests("benchmark-trigger");
            let response = handle_benchmark_trigger(&ctx, &worker_id).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::Events) => {
            metrics::inc_requests("events");
            handle_event_stream(&mut writer, ctx.events.clone()).await?;
            return Ok(());
        }
        Ok(ApiRequest::AdmissionPreview(request)) => {
            metrics::inc_requests("admission_preview");
            let preview =
                crate::http_api::admission_preview::observe_on_socket(&ctx, request).await;
            (serde_json::to_string(&preview)?, "application/json")
        }
        Ok(ApiRequest::Status) => {
            metrics::inc_requests("status");
            let status = handle_status(&ctx).await?;
            (serde_json::to_string(&status)?, "application/json")
        }
        Ok(ApiRequest::Metrics) => {
            metrics::inc_requests("metrics");
            let metrics_text = metrics::encode_scrape(&ctx.pool, ctx.started_at).await?;
            (metrics_text, "text/plain; version=0.0.4")
        }
        Ok(ApiRequest::Health) => {
            metrics::inc_requests("health");
            let health = handle_health(&ctx);
            (serde_json::to_string(&health)?, "application/json")
        }
        Ok(ApiRequest::Ready) => {
            metrics::inc_requests("ready");
            let ready = handle_ready(&ctx).await;
            (serde_json::to_string(&ready)?, "application/json")
        }
        Ok(ApiRequest::Budget) => {
            metrics::inc_requests("budget");
            let budget_status = handle_budget();
            (serde_json::to_string(&budget_status)?, "application/json")
        }
        Ok(ApiRequest::SelfTestStatus) => {
            metrics::inc_requests("self-test-status");
            let status = ctx.self_test.status();
            let response = SelfTestStatusResponse {
                enabled: status.enabled,
                schedule: status.schedule,
                interval: status.interval,
                last_run: status.last_run,
                next_run: status.next_run,
            };
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::SelfTestHistory { limit }) => {
            metrics::inc_requests("self-test-history");
            let runs = ctx.self_test.history().recent_runs(limit);
            let run_ids: Vec<u64> = runs.iter().map(|run| run.id).collect();
            let results = ctx.self_test.history().results_for_runs(&run_ids);
            let response = SelfTestHistoryResponse { runs, results };
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::SelfTestRun(request)) => {
            metrics::inc_requests("self-test-run");
            let mut options = crate::self_test::SelfTestRunOptions {
                run_type: if request.scheduled {
                    crate::self_test::SelfTestRunType::Scheduled
                } else {
                    crate::self_test::SelfTestRunType::Manual
                },
                ..Default::default()
            };
            if !request.worker_ids.is_empty() {
                options.worker_ids =
                    Some(request.worker_ids.into_iter().map(WorkerId::new).collect());
            }
            if let Some(project) = request.project {
                options.project_path = Some(PathBuf::from(project));
            }
            if let Some(timeout) = request.timeout_secs {
                options.timeout = Duration::from_secs(timeout);
            }
            options.release_mode = request.release_mode;
            options.retry_count_override = request.retries;

            let report = if request.scheduled {
                ctx.self_test.run_scheduled_now().await?
            } else {
                ctx.self_test.run_manual(options).await?
            };
            let response = SelfTestRunResponse {
                run: report.run,
                results: report.results,
            };
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::SelfTestLoadCanary(request)) => {
            metrics::inc_requests("self-test-load-canary");
            let receipt = handle_self_test_load_canary(&ctx, request).await?;
            (serde_json::to_string(&receipt)?, "application/json")
        }
        Ok(ApiRequest::Shutdown { fence, force }) => {
            metrics::inc_requests("shutdown");
            let response =
                handle_shutdown(&ctx, &fence, force, maintenance_peer.as_ref(), &shutdown_tx).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::RestartAdmission { fence, action }) => {
            metrics::inc_requests("restart-admission");
            let response =
                handle_restart_admission(&ctx, &fence, action, maintenance_peer.as_ref()).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::RestartAdmissionStatus) => {
            metrics::inc_requests("restart-admission-status");
            let response = restart_admission_status(&ctx).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::Reload) => {
            metrics::inc_requests("reload");
            // Reload from the file the daemon was launched with, never from a
            // freshly resolved default (bd-xqg58).
            let result =
                reload::reload_workers(&ctx.pool, ctx.workers_config_path.as_deref(), true).await;
            match result {
                Ok(reload_result) => {
                    let response = serde_json::json!({
                        "success": true,
                        "added": reload_result.added,
                        "updated": reload_result.updated,
                        "removed": reload_result.removed,
                        "disk_policy_changed": reload_result.disk_policy_changed,
                        "warnings": reload_result.warnings
                    });
                    (response.to_string(), "application/json")
                }
                Err(e) => {
                    warn!("Configuration reload failed: {}", e);
                    let response = serde_json::json!({
                        "success": false,
                        "error": e.to_string()
                    });
                    (response.to_string(), "application/json")
                }
            }
        }
        Ok(ApiRequest::BuildRecovery {
            build_id,
            local_wrapper_id,
        }) => {
            let response = if let Some(active) = ctx.history.active_build(build_id) {
                if active.local_wrapper_id.as_deref() == Some(local_wrapper_id.as_str()) {
                    serde_json::json!({"status":"active","active":active})
                } else {
                    serde_json::json!({"status":"identity_mismatch"})
                }
            } else if let Some((record, preparation_only)) =
                ctx.history.terminal_operation(build_id, &local_wrapper_id)
            {
                // "completed" acknowledges ownership release. Preserve the
                // legacy status for recovery clients, and only assert no
                // launch when the durable receipt actually establishes it.
                let mut reply = serde_json::json!({
                    "status":"completed","record":record,"local_wrapper_id":local_wrapper_id
                });
                if preparation_only {
                    reply["command_started"] = false.into();
                }
                reply
            } else if ctx.history.has_terminal_build(build_id) {
                serde_json::json!({"status":"identity_mismatch"})
            } else {
                serde_json::json!({"status":"not_found"})
            };
            (response.to_string(), "application/json")
        }
        Ok(ApiRequest::CancelJob { local_wrapper_id }) => {
            let response = handle_cancel_job(&ctx, &local_wrapper_id, false).await?;
            (response.to_string(), "application/json")
        }
        Ok(ApiRequest::CancelBuild {
            build_id,
            force,
            local_wrapper_id,
        }) => {
            metrics::inc_requests("cancel-build");
            if let Some(queued) = ctx.history.queued_build(build_id).filter(|_| {
                ctx.history.active_build(build_id).is_none()
                    && !ctx.history.has_terminal_build(build_id)
            }) {
                let response = match queued.local_wrapper_id.as_deref() {
                    Some(wrapper)
                        if local_wrapper_id
                            .as_deref()
                            .is_none_or(|requested| requested == wrapper) =>
                    {
                        let mut response = handle_cancel_job(&ctx, wrapper, force).await?;
                        response["queue_id"] = serde_json::json!(build_id);
                        if response["status"] == "cancelled_before_start" {
                            response["status"] = serde_json::json!("cancelled");
                            response["build_id"] = serde_json::json!(build_id);
                            response["message"] =
                                serde_json::json!("Queued job cancelled before start");
                        }
                        response
                    }
                    _ => {
                        serde_json::json!({"status":"error", "build_id":build_id, "slots_released":0, "message":"Queued job has no matching durable wrapper identity; cancellation refused"})
                    }
                };
                (response.to_string(), "application/json")
            } else if let Some(record) = local_wrapper_id
                .as_deref()
                .and_then(|wrapper| ctx.history.terminal_build(build_id, wrapper))
            {
                (serde_json::json!({"status":"completed","record":record,"local_wrapper_id":local_wrapper_id}).to_string(), "application/json")
            } else {
                let owner = ctx
                    .history
                    .active_build(build_id)
                    .filter(|state| state.local_wrapper_id != local_wrapper_id);
                let response = if owner.is_some() || ctx.history.has_terminal_build(build_id) {
                    CancelBuildResponse {
                        status: "error".to_string(),
                        build_id,
                        worker_id: None,
                        project_id: None,
                        message: Some(ownership_mismatch_message(
                            build_id,
                            owner
                                .as_ref()
                                .map(|state| state.local_wrapper_id.as_deref()),
                        )),
                        slots_released: 0,
                    }
                } else {
                    handle_cancel_build(&ctx, build_id, force).await
                };
                (serde_json::to_string(&response)?, "application/json")
            }
        }
        Ok(ApiRequest::CancelAllBuilds { force }) => {
            metrics::inc_requests("cancel-all-builds");
            let response = handle_cancel_all_builds(&ctx, force).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::ForgetBuild {
            build_id,
            local_wrapper_id,
        }) => {
            metrics::inc_requests("forget-build");
            let active = ctx.history.active_build(build_id);
            let response = if local_wrapper_id.as_deref().is_some_and(|wrapper| {
                active
                    .as_ref()
                    .and_then(|build| build.local_wrapper_id.as_deref())
                    != Some(wrapper)
            }) {
                CancelBuildResponse {
                    status: "error".into(),
                    build_id,
                    worker_id: None,
                    project_id: None,
                    message: Some(ownership_mismatch_message(
                        build_id,
                        active
                            .as_ref()
                            .map(|build| build.local_wrapper_id.as_deref()),
                    )),
                    slots_released: 0,
                }
            } else {
                ctx.cancellation
                    .forget_build(&ctx, build_id, crate::cancellation::ForgetOrigin::Operator)
                    .await
            };
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::WorkerDrain { worker_id }) => {
            metrics::inc_requests("worker-drain");
            let response = handle_worker_drain(&ctx, &worker_id).await;
            if response.status == "ok" {
                ctx.repo_convergence
                    .invalidate_worker(&worker_id, "worker_drained")
                    .await;
            }
            log_worker_admin_action("drain", &worker_id, &response.status, peer_pid).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::WorkerEnable { worker_id }) => {
            metrics::inc_requests("worker-enable");
            let response = handle_worker_enable(&ctx, &worker_id).await;
            log_worker_admin_action("enable", &worker_id, &response.status, peer_pid).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::WorkerDisable {
            worker_id,
            reason,
            drain_first,
            for_secs,
        }) => {
            metrics::inc_requests("worker-disable");
            let response =
                handle_worker_disable(&ctx, &worker_id, reason, drain_first, for_secs).await;
            if response.status == "ok" {
                ctx.repo_convergence
                    .invalidate_worker(&worker_id, "worker_disabled")
                    .await;
            }
            log_worker_admin_action("disable", &worker_id, &response.status, peer_pid).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::WorkerProcessObservationFailure {
            worker_id,
            build_id,
            local_wrapper_id,
        }) => {
            metrics::inc_requests("worker-process-observation-failure");
            let response = match handle_process_observation_failure(
                &ctx,
                &worker_id,
                build_id,
                local_wrapper_id.as_deref(),
            )
            .await
            {
                Ok(()) => serde_json::json!({
                    "status": "ok",
                    "build_id": build_id,
                    "ownership_retained": true,
                    "slots_released": 0,
                }),
                Err(error) => serde_json::json!({
                    "status": "error",
                    "build_id": build_id,
                    "slots_released": 0,
                    "message": error.to_string(),
                }),
            };
            (response.to_string(), "application/json")
        }
        Ok(ApiRequest::WorkerRuntimeExecutionFailure {
            worker_id,
            build_id,
            local_wrapper_id,
        }) => {
            metrics::inc_requests("worker-runtime-execution-failure");
            let response = match handle_runtime_execution_failure(
                &ctx,
                &worker_id,
                build_id,
                local_wrapper_id.as_deref(),
            )
            .await
            {
                Ok(()) => serde_json::json!({
                    "status": "ok",
                    "build_id": build_id,
                    "ownership_retained": true,
                    "slots_released": 0,
                }),
                Err(error) => serde_json::json!({
                    "status": "error",
                    "build_id": build_id,
                    "slots_released": 0,
                    "message": error.to_string(),
                }),
            };
            (response.to_string(), "application/json")
        }
        Ok(ApiRequest::RepoConvergenceStatus { worker_id }) => {
            metrics::inc_requests("repo-convergence-status");
            let response = handle_repo_convergence_status(&ctx, worker_id.as_ref()).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::RepoConvergenceDryRun { worker_id }) => {
            metrics::inc_requests("repo-convergence-dry-run");
            let response = handle_repo_convergence_dry_run(&ctx, &worker_id).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::RepoConvergenceRepair { worker_id }) => {
            metrics::inc_requests("repo-convergence-repair");
            let response = handle_repo_convergence_repair(&ctx, &worker_id).await;
            (serde_json::to_string(&response)?, "application/json")
        }
        Ok(ApiRequest::RepoConvergenceObserve) => {
            metrics::inc_requests("repo-convergence-observe");
            let mut body = String::new();
            match tokio::time::timeout(
                Duration::from_secs(5),
                read_line_with_limit(&mut reader, &mut body, MAX_LINE_SIZE),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    warn!("Repo convergence observation body read timed out");
                    return Ok(());
                }
            }
            let payload = body.trim();
            if payload.is_empty() {
                (
                    "{\"status\":\"error\",\"accepted\":false,\"reason\":\"empty observation payload\"}"
                        .to_string(),
                    "application/json",
                )
            } else {
                match serde_json::from_str::<RepoConvergenceObservationRequest>(payload) {
                    Ok(observation) => {
                        let response = handle_repo_convergence_observe(&ctx, observation).await;
                        (serde_json::to_string(&response)?, "application/json")
                    }
                    Err(e) => {
                        warn!("Failed to parse repo convergence observation JSON: {}", e);
                        (
                            "{\"status\":\"error\",\"accepted\":false,\"reason\":\"invalid observation payload\"}"
                                .to_string(),
                            "application/json",
                        )
                    }
                }
            }
        }
        Err(e) => return Err(e),
    };

    // Send the response
    let response_bytes = format!(
        "HTTP/1.0 200 OK\r\nContent-Type: {}\r\n\r\n{}\n",
        content_type, response_json
    );

    writer.write_all(response_bytes.as_bytes()).await?;
    writer.flush().await?;

    Ok(())
}

/// Parse a request line into an ApiRequest.
fn parse_request(line: &str) -> Result<ApiRequest> {
    // Expected format: GET /select-worker?project=X&cores=N
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(anyhow!("Invalid request format"));
    }

    let method = parts[0];
    let path = parts[1];

    if method != "GET" && method != "POST" {
        return Err(anyhow!("Only GET and POST methods supported"));
    }

    if route_matches_exact_or_child(path, "/footprints") {
        if !matches!(parts.as_slice(), [_, _] | [_, _, "HTTP/1.0" | "HTTP/1.1"]) {
            return Err(anyhow!(
                "Footprint selection must be contained in one encoded request target"
            ));
        }
        return parse_footprint_request(method, path);
    }

    if path == "/events" && method == "GET" {
        return Ok(ApiRequest::Events);
    }

    if path == "/speedscores" && method == "GET" {
        return Ok(ApiRequest::SpeedScores);
    }

    if path.starts_with("/workers/capabilities") && method == "GET" {
        let (path_only, query) = split_path_query(path);
        if path_only == "/workers/capabilities" {
            let mut refresh = false;
            let mut worker_id = None;
            for param in query.split('&') {
                if param.is_empty() {
                    continue;
                }
                let mut kv = param.splitn(2, '=');
                let key = kv.next().unwrap_or("");
                let value = kv.next().unwrap_or("");
                if key == "refresh" && (value == "1" || value.eq_ignore_ascii_case("true")) {
                    refresh = true;
                } else if key == "worker" {
                    anyhow::ensure!(worker_id.is_none(), "duplicate worker filter");
                    let id = percent_unescape_query_value(value);
                    anyhow::ensure!(!id.is_empty(), "worker filter cannot be empty");
                    worker_id = Some(WorkerId::new(id));
                }
            }
            return Ok(ApiRequest::WorkersCapabilities { refresh, worker_id });
        }
    }

    if path.starts_with("/speedscore") && method == "GET" {
        let (path_only, query) = split_path_query(path);

        if path_only == "/speedscore/history" {
            let mut worker_id = None;
            let mut days = 30u32;
            let mut limit = 100usize;
            let mut offset = 0usize;

            for param in query.split('&') {
                if param.is_empty() {
                    continue;
                }
                let mut kv = param.splitn(2, '=');
                let key = kv.next().unwrap_or("");
                let value = kv.next().unwrap_or("");
                match key {
                    "worker" => worker_id = Some(percent_unescape_query_value(value)),
                    "days" => days = value.parse().unwrap_or(days),
                    "limit" => limit = value.parse().unwrap_or(limit).min(10_000),
                    "offset" => offset = value.parse().unwrap_or(offset).min(1_000_000),
                    _ => {}
                }
            }

            if let Some(worker_id) = worker_id {
                return Ok(ApiRequest::SpeedScoreHistory {
                    worker_id: WorkerId::new(worker_id),
                    days,
                    limit,
                    offset,
                });
            }
        }

        if let Some(rest) = path_only.strip_prefix("/speedscore/") {
            let rest = rest.trim_matches('/');
            if rest.is_empty() {
                return Err(anyhow!("Missing worker id"));
            }

            if let Some(worker_part) = rest.strip_suffix("/history") {
                let worker_part = worker_part.trim_end_matches('/');
                let mut days = 30u32;
                let mut limit = 100usize;
                let mut offset = 0usize;

                for param in query.split('&') {
                    if param.is_empty() {
                        continue;
                    }
                    let mut kv = param.splitn(2, '=');
                    let key = kv.next().unwrap_or("");
                    let value = kv.next().unwrap_or("");
                    match key {
                        "days" => days = value.parse().unwrap_or(days),
                        "limit" => limit = value.parse().unwrap_or(limit).min(10_000),
                        "offset" => offset = value.parse().unwrap_or(offset).min(1_000_000),
                        _ => {}
                    }
                }

                return Ok(ApiRequest::SpeedScoreHistory {
                    worker_id: WorkerId::new(percent_unescape_query_value(worker_part)),
                    days,
                    limit,
                    offset,
                });
            }

            return Ok(ApiRequest::SpeedScore {
                worker_id: WorkerId::new(percent_unescape_query_value(rest)),
            });
        }
    }

    if route_matches_exact_or_child(path, "/benchmark/trigger") {
        if method != "POST" {
            return Err(anyhow!("Only POST method supported for benchmark trigger"));
        }
        let (path_only, query) = split_path_query(path);
        let mut worker_id = path_only
            .strip_prefix("/benchmark/trigger/")
            .map(percent_unescape_query_value);

        for param in query.split('&') {
            if param.is_empty() {
                continue;
            }
            let mut kv = param.splitn(2, '=');
            let key = kv.next().unwrap_or("");
            let value = kv.next().unwrap_or("");
            if key == "worker" {
                worker_id = Some(percent_unescape_query_value(value));
            }
        }

        let Some(worker_id) = worker_id.filter(|value| !value.is_empty()) else {
            return Err(anyhow!("Missing worker id"));
        };

        return Ok(ApiRequest::BenchmarkTrigger {
            worker_id: WorkerId::new(worker_id),
        });
    }

    let (maintenance_path, maintenance_query) = split_path_query(path);
    if maintenance_path == "/restart-admission" && method == "GET" {
        return Ok(ApiRequest::RestartAdmissionStatus);
    }
    if method == "POST"
        && matches!(
            maintenance_path,
            "/shutdown"
                | "/restart-admission"
                | "/restart-admission/renew"
                | "/restart-admission/release"
                | "/restart-admission/recover"
        )
    {
        let MaintenanceQuery {
            fence,
            purpose,
            force,
            owner_identity,
        } = parse_maintenance_query(maintenance_query)?;
        anyhow::ensure!(
            maintenance_path == "/restart-admission" || owner_identity.is_none(),
            "owner_identity is only valid for maintenance acquisition"
        );
        if maintenance_path == "/shutdown" {
            return Ok(ApiRequest::Shutdown { fence, force });
        }
        anyhow::ensure!(!force, "force is only valid for shutdown");
        let action = match maintenance_path {
            "/restart-admission" => MaintenanceAction::Acquire {
                purpose,
                owner_identity: owner_identity
                    .ok_or_else(|| anyhow!("maintenance owner_identity is required"))?,
            },
            "/restart-admission/renew" => MaintenanceAction::Renew,
            "/restart-admission/release" => MaintenanceAction::Release,
            _ => MaintenanceAction::Recover,
        };
        return Ok(ApiRequest::RestartAdmission { fence, action });
    }

    if path == "/reload" && method == "POST" {
        return Ok(ApiRequest::Reload);
    }

    // Build cancellation endpoints
    if method == "POST"
        && let Some(wrapper) = path
            .strip_prefix("/jobs/")
            .and_then(|rest| rest.strip_suffix("/cancel"))
    {
        let uuid = wrapper
            .strip_prefix(LOCAL_WRAPPER_ID_PREFIX)
            .ok_or_else(|| anyhow!("Invalid local wrapper id"))?;
        Uuid::parse_str(uuid).map_err(|_| anyhow!("Invalid local wrapper id"))?;
        return Ok(ApiRequest::CancelJob {
            local_wrapper_id: wrapper.to_owned(),
        });
    }
    if method == "GET" && path.starts_with("/builds/") {
        let (route, query) = path.split_once('?').unwrap_or((path, ""));
        let build_id = route
            .trim_start_matches("/builds/")
            .trim_end_matches('/')
            .parse::<u64>()
            .map_err(|_| anyhow!("Invalid build id"))?;
        let local_wrapper_id = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("local_wrapper_id="))
            .map(percent_unescape_query_value)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| anyhow!("Missing local_wrapper_id"))?;
        return Ok(ApiRequest::BuildRecovery {
            build_id,
            local_wrapper_id,
        });
    }
    if method == "POST" && path.starts_with("/builds") {
        let (path_only, query) = split_path_query(path);

        if path_only == "/builds/cancel-all" {
            let mut force = false;
            for param in query.split('&') {
                if param.is_empty() {
                    continue;
                }
                let mut kv = param.splitn(2, '=');
                let key = kv.next().unwrap_or("");
                let value = kv.next().unwrap_or("");
                if key == "force" {
                    force = value == "1" || value.eq_ignore_ascii_case("true");
                }
            }
            return Ok(ApiRequest::CancelAllBuilds { force });
        }

        if let Some(rest) = path_only.strip_prefix("/builds/") {
            let rest = rest.trim_matches('/');
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() == 2 && parts[1] == "forget" {
                let build_id = parts[0]
                    .parse::<u64>()
                    .map_err(|_| anyhow!("Invalid build id: {}", parts[0]))?;
                let mut local_wrapper_id = None;
                for param in query.split('&') {
                    let (key, value) = param.split_once('=').unwrap_or((param, ""));
                    if key == "local_wrapper_id" {
                        anyhow::ensure!(local_wrapper_id.is_none(), "duplicate local_wrapper_id");
                        let wrapper = percent_unescape_query_value(value);
                        anyhow::ensure!(!wrapper.is_empty(), "local_wrapper_id cannot be empty");
                        local_wrapper_id = Some(wrapper);
                    }
                }
                return Ok(ApiRequest::ForgetBuild {
                    build_id,
                    local_wrapper_id,
                });
            }
            if parts.len() == 2 && parts[1] == "cancel" {
                let build_id = parts[0]
                    .parse::<u64>()
                    .map_err(|_| anyhow!("Invalid build id: {}", parts[0]))?;

                let mut force = false;
                let mut local_wrapper_id = None;
                for param in query.split('&') {
                    if param.is_empty() {
                        continue;
                    }
                    let mut kv = param.splitn(2, '=');
                    let key = kv.next().unwrap_or("");
                    let value = kv.next().unwrap_or("");
                    if key == "force" {
                        force = value == "1" || value.eq_ignore_ascii_case("true");
                    } else if key == "local_wrapper_id" {
                        local_wrapper_id = Some(percent_unescape_query_value(value));
                    }
                }

                return Ok(ApiRequest::CancelBuild {
                    build_id,
                    force,
                    local_wrapper_id,
                });
            }
        }
    }

    if path == "/status" {
        return Ok(ApiRequest::Status);
    }

    if method == "GET"
        && let Some(query) = query_for_exact_route(path, rch_common::admission_preview::ROUTE)
    {
        let request = rch_common::admission_preview::PreviewRequest::from_query(query)
            .map_err(|_| anyhow!("Invalid admission-preview request"))?;
        return Ok(ApiRequest::AdmissionPreview(request));
    }

    if path == "/metrics" {
        return Ok(ApiRequest::Metrics);
    }

    if path == "/health" {
        return Ok(ApiRequest::Health);
    }

    if path == "/ready" {
        return Ok(ApiRequest::Ready);
    }

    if path == "/budget" {
        return Ok(ApiRequest::Budget);
    }

    if path == "/self-test/status" {
        return Ok(ApiRequest::SelfTestStatus);
    }

    if let Some(query) = query_for_exact_route(path, "/self-test/history") {
        let mut limit = 10usize;
        for param in query.split('&') {
            if param.is_empty() {
                continue;
            }
            let mut kv = param.splitn(2, '=');
            let key = kv.next().unwrap_or("");
            let value = kv.next().unwrap_or("");
            if key == "limit" {
                limit = value.parse().unwrap_or(limit).min(10_000);
            }
        }
        return Ok(ApiRequest::SelfTestHistory { limit });
    }

    if let Some(query) = query_for_exact_route(path, "/self-test/run") {
        if method != "POST" {
            return Err(anyhow!("Only POST method supported for self-test run"));
        }

        let mut worker_ids = Vec::new();
        let mut project = None;
        let mut timeout_secs = None;
        let mut release_mode = true;
        let mut scheduled = false;
        let mut retries = None;

        for param in query.split('&') {
            if param.is_empty() {
                continue;
            }
            let mut kv = param.splitn(2, '=');
            let key = kv.next().unwrap_or("");
            let value = kv.next().unwrap_or("");
            match key {
                "worker" => worker_ids.push(percent_unescape_query_value(value)),
                "project" => project = Some(percent_unescape_query_value(value)),
                "timeout" => timeout_secs = value.parse().ok(),
                "retries" => retries = value.parse().ok(),
                "debug" if value == "1" || value.eq_ignore_ascii_case("true") => {
                    release_mode = false;
                }
                "scheduled" if value == "1" || value.eq_ignore_ascii_case("true") => {
                    scheduled = true;
                }
                "all" if value == "1" || value.eq_ignore_ascii_case("true") => {
                    worker_ids.clear();
                }
                _ => {}
            }
        }

        return Ok(ApiRequest::SelfTestRun(SelfTestRunRequest {
            worker_ids,
            project,
            timeout_secs,
            release_mode,
            scheduled,
            retries,
        }));
    }

    if let Some(query) = query_for_exact_route(path, "/self-test/load-canary") {
        if method != "POST" {
            return Err(anyhow!(
                "Only POST method supported for self-test load canary"
            ));
        }

        let mut submission_id: Option<String> = None;
        let mut worker_id: Option<String> = None;
        let mut slots: u32 = 1;
        let mut timeout_secs: u64 = 60;

        for param in query.split('&') {
            if param.is_empty() {
                continue;
            }
            let mut kv = param.splitn(2, '=');
            let key = kv.next().unwrap_or("");
            let value = kv.next().unwrap_or("");
            match key {
                "submission_id" => {
                    let decoded = percent_unescape_query_value(value);
                    if !decoded.trim().is_empty() {
                        submission_id = Some(decoded);
                    }
                }
                "worker" => {
                    let decoded = percent_unescape_query_value(value);
                    if !decoded.trim().is_empty() {
                        worker_id = Some(decoded);
                    }
                }
                "slots" => {
                    if let Ok(parsed) = value.parse::<u32>() {
                        slots = parsed.clamp(1, 8);
                    }
                }
                "timeout" => {
                    if let Ok(parsed) = value.parse::<u64>() {
                        timeout_secs = parsed.clamp(1, 600);
                    }
                }
                _ => {}
            }
        }

        let submission_id = submission_id
            .ok_or_else(|| anyhow!("Missing required submission_id parameter for load canary"))?;
        return Ok(ApiRequest::SelfTestLoadCanary(LoadCanaryRequest {
            submission_id,
            worker_id,
            slots,
            timeout_secs,
        }));
    }

    if let Some(query) = query_for_exact_route(path, "/release-worker") {
        if method != "POST" {
            return Err(anyhow!("Only POST method supported for release"));
        }

        let mut worker_id = None;
        let mut slots = None;
        let mut build_id = None;
        let mut exit_code = None;
        let mut duration_ms = None;
        let mut bytes_transferred = None;
        let mut transfer: Option<rch_common::ReleaseTransferCounts> = None;
        let mut disk_peak_output_bytes = None;
        let mut disk_peak_growth_bytes = None;
        let mut disk_observation = None;
        let mut local_wrapper_id = None;
        let mut worker_fault = false;
        let mut worker_disk_full = false;
        let mut worker_disk_roots = Vec::new();
        let mut worker_live_checkout_refused = false;
        let mut worker_source_busy = false;
        let mut worker_source_topology_mismatch = None;
        let mut prelaunch_refused = false;

        for param in query.split('&') {
            if param.is_empty() {
                continue;
            }
            let mut kv = param.splitn(2, '=');
            let key = kv.next().unwrap_or("");
            let value = kv.next().unwrap_or("");

            match key {
                "worker" => worker_id = Some(percent_unescape_query_value(value)),
                "slots" => slots = value.parse().ok(),
                "build_id" => build_id = value.parse().ok(),
                "exit_code" => {
                    anyhow::ensure!(exit_code.is_none(), "Duplicate release exit code");
                    exit_code = Some(value.parse::<i32>().context("Invalid release exit code")?);
                }
                "duration_ms" => duration_ms = value.parse().ok(),
                "bytes_transferred" => bytes_transferred = value.parse().ok(),
                "upload_bytes" | "upload_files" | "download_bytes" | "download_files" => {
                    // These only feed metrics: like `bytes_transferred`, a
                    // malformed count is dropped rather than failing the
                    // release that returns the build's slots (bd-50j5k).
                    if let Ok(count) = value.parse::<u64>() {
                        let counts = transfer.get_or_insert_with(Default::default);
                        match key {
                            "upload_bytes" => counts.upload_bytes = count,
                            "upload_files" => counts.upload_files = count,
                            "download_bytes" => counts.download_bytes = count,
                            _ => counts.download_files = count,
                        }
                    }
                }
                "disk_peak_output_bytes" => {
                    anyhow::ensure!(
                        disk_peak_output_bytes.is_none(),
                        "Duplicate disk peak output measurement"
                    );
                    disk_peak_output_bytes = Some(
                        value
                            .parse::<u64>()
                            .context("Invalid disk peak output measurement")?,
                    );
                }
                "disk_peak_growth_bytes" => {
                    anyhow::ensure!(
                        disk_peak_growth_bytes.is_none(),
                        "Duplicate failed disk growth measurement"
                    );
                    disk_peak_growth_bytes = Some(
                        value
                            .parse::<u64>()
                            .context("Invalid failed disk growth measurement")?,
                    );
                }
                "disk_observation" => {
                    anyhow::ensure!(disk_observation.is_none(), "Duplicate disk observation");
                    disk_observation = Some(
                        serde_json::from_str::<rch_common::BuildDiskObservation>(
                            &percent_unescape_query_value(value),
                        )
                        .context("Invalid disk observation")?,
                    );
                }
                "local_wrapper_id" => local_wrapper_id = Some(percent_unescape_query_value(value)),
                "worker_fault" => worker_fault = matches!(value, "1" | "true"),
                "prelaunch_refused_v1" => {
                    anyhow::ensure!(
                        !prelaunch_refused && value == "1",
                        "invalid prelaunch evidence"
                    );
                    prelaunch_refused = true;
                }
                "worker_disk_full" => worker_disk_full = matches!(value, "1" | "true"),
                "worker_live_checkout_refused" => {
                    worker_live_checkout_refused = matches!(value, "1" | "true")
                }
                "worker_source_busy" => worker_source_busy = matches!(value, "1" | "true"),
                "worker_source_topology_mismatch" => {
                    anyhow::ensure!(
                        worker_source_topology_mismatch.is_none(),
                        "duplicate source topology refusal"
                    );
                    let mismatch: rch_common::SourceTopologyMismatch =
                        serde_json::from_str(&percent_unescape_query_value(value))
                            .context("invalid source topology refusal")?;
                    mismatch.validate().map_err(anyhow::Error::msg)?;
                    worker_source_topology_mismatch = Some(mismatch);
                }
                "worker_disk_roots" => {
                    worker_disk_roots =
                        serde_json::from_str::<Vec<String>>(&percent_unescape_query_value(value))
                            .context("Invalid worker disk roots")?;
                }
                _ => {} // Ignore unknown parameters
            }
        }

        let worker_id = worker_id.ok_or_else(|| anyhow!("Missing 'worker' parameter"))?;
        let slots = slots.unwrap_or(0);

        anyhow::ensure!(
            disk_peak_output_bytes.is_none() || exit_code.is_some(),
            "Disk output measurement requires an explicit release exit code"
        );
        anyhow::ensure!(
            disk_observation.as_ref().is_none_or(|observation| {
                exit_code.is_some()
                    && disk_peak_output_bytes.is_some_and(|peak| observation.valid_for_peak(peak))
            }),
            "Disk observation requires a valid peak and explicit release exit code"
        );
        let request = ReleaseRequest {
            worker_id: rch_common::WorkerId::new(worker_id),
            slots,
            build_id,
            exit_code,
            duration_ms,
            bytes_transferred,
            transfer,
            disk_peak_output_bytes,
            disk_peak_growth_bytes,
            disk_observation,
            local_wrapper_id,
            timing: None,
            worker_fault,
            worker_disk_full,
            worker_disk_roots,
            worker_live_checkout_refused,
            worker_source_busy,
            worker_source_topology_mismatch,
        };
        validate_failed_disk_growth(&request)?;
        if prelaunch_refused {
            anyhow::ensure!(
                request.build_id.is_some()
                    && request.local_wrapper_id.is_some()
                    && request.exit_code.is_some_and(|code| code != 0)
                    && request.disk_peak_output_bytes.is_none()
                    && request.disk_peak_growth_bytes.is_none()
                    && request.transfer.is_none()
                    && request.worker_source_topology_mismatch.is_none(),
                "prelaunch refusal needs an owned nonzero release without execution measurements"
            );
            return Ok(ApiRequest::ReleaseBeforeLaunch(Box::new(request)));
        }
        return Ok(ApiRequest::ReleaseWorker(Box::new(request)));
    }

    if let Some(query) = query_for_exact_route(path, "/record-build") {
        if method != "POST" {
            return Err(anyhow!("Only POST method supported for record-build"));
        }

        let mut worker_id = None;
        let mut project = None;
        let mut is_test = false;

        for param in query.split('&') {
            if param.is_empty() {
                continue;
            }
            let mut kv = param.splitn(2, '=');
            let key = kv.next().unwrap_or("");
            let value = kv.next().unwrap_or("");

            match key {
                "worker" => worker_id = Some(percent_unescape_query_value(value)),
                "project" => project = Some(percent_unescape_query_value(value)),
                "is_test" => {
                    let query_value = percent_unescape_query_value(value);
                    is_test = matches!(query_value.as_str(), "1" | "true" | "yes" | "y" | "on");
                }
                _ => {}
            }
        }

        let worker_id = worker_id.ok_or_else(|| anyhow!("Missing 'worker' parameter"))?;
        let project = project.ok_or_else(|| anyhow!("Missing 'project' parameter"))?;

        return Ok(ApiRequest::RecordBuild {
            worker_id: WorkerId::new(worker_id),
            project,
            is_test,
        });
    }

    if query_for_exact_route(path, "/build-heartbeat").is_some() {
        if method != "POST" {
            return Err(anyhow!("Only POST method supported for build heartbeat"));
        }
        return Ok(ApiRequest::BuildHeartbeat);
    }

    if query_for_exact_route(path, "/test-run").is_some() {
        if method != "POST" {
            return Err(anyhow!("Only POST method supported for test run"));
        }
        return Ok(ApiRequest::TestRun);
    }

    if path.starts_with("/telemetry") {
        let (path_only, query) = split_path_query(path);

        return match path_only {
            "/telemetry/poll" => {
                if method != "POST" {
                    return Err(anyhow!("Only POST method supported for telemetry polling"));
                }

                let mut worker_id = None;
                for param in query.split('&') {
                    if param.is_empty() {
                        continue;
                    }
                    let mut kv = param.splitn(2, '=');
                    let key = kv.next().unwrap_or("");
                    let value = kv.next().unwrap_or("");
                    if key == "worker" {
                        worker_id = Some(percent_unescape_query_value(value));
                    }
                }

                let worker_id = worker_id.ok_or_else(|| anyhow!("Missing 'worker' parameter"))?;
                Ok(ApiRequest::TelemetryPoll {
                    worker_id: WorkerId::new(worker_id),
                })
            }
            "/telemetry/ingest" => {
                if method != "POST" {
                    return Err(anyhow!(
                        "Only POST method supported for telemetry ingestion"
                    ));
                }

                let mut source = None;
                for param in query.split('&') {
                    if param.is_empty() {
                        continue;
                    }
                    let mut kv = param.splitn(2, '=');
                    let key = kv.next().unwrap_or("");
                    let value = kv.next().unwrap_or("");
                    if key == "source" {
                        source = parse_telemetry_source(&percent_unescape_query_value(value));
                    }
                }

                Ok(ApiRequest::IngestTelemetry(
                    source.unwrap_or(TelemetrySource::Piggyback),
                ))
            }
            _ => Err(anyhow!("Unknown endpoint: {}", path_only)),
        };
    }

    // Worker state management endpoints: POST /workers/{id}/{action}
    if path.starts_with("/workers/") && method == "POST" {
        let rest = path.strip_prefix("/workers/").unwrap_or("");
        let (path_part, query) = split_path_query(rest);
        let parts: Vec<&str> = path_part.split('/').collect();

        if parts.len() == 2 {
            let worker_id = percent_unescape_query_value(parts[0]);
            let action = parts[1];

            match action {
                "drain" => {
                    return Ok(ApiRequest::WorkerDrain {
                        worker_id: WorkerId::new(worker_id),
                    });
                }
                "enable" => {
                    return Ok(ApiRequest::WorkerEnable {
                        worker_id: WorkerId::new(worker_id),
                    });
                }
                "disable" => {
                    let mut reason = None;
                    let mut drain_first = false;
                    let mut for_secs = None;

                    for param in query.split('&') {
                        if param.is_empty() {
                            continue;
                        }
                        let mut kv = param.splitn(2, '=');
                        let key = kv.next().unwrap_or("");
                        let value = kv.next().unwrap_or("");

                        match key {
                            "reason" => reason = Some(percent_unescape_query_value(value)),
                            "drain" => {
                                drain_first = value == "1" || value.eq_ignore_ascii_case("true")
                            }
                            "for_secs" => {
                                anyhow::ensure!(for_secs.is_none(), "duplicate disable duration");
                                let seconds =
                                    value.parse::<u64>().context("invalid disable duration")?;
                                anyhow::ensure!(seconds > 0, "disable duration must be positive");
                                for_secs = Some(seconds);
                            }
                            _ => {}
                        }
                    }

                    return Ok(ApiRequest::WorkerDisable {
                        worker_id: WorkerId::new(worker_id),
                        reason,
                        drain_first,
                        for_secs,
                    });
                }
                "process-observation-failure" | "runtime-execution-failure" => {
                    let mut build_id = None;
                    let mut local_wrapper_id = None;
                    for param in query.split('&').filter(|value| !value.is_empty()) {
                        let (key, value) = param.split_once('=').unwrap_or((param, ""));
                        match key {
                            "build_id" if build_id.is_none() => {
                                build_id = Some(value.parse::<u64>().context("invalid build id")?);
                            }
                            "local_wrapper_id" if local_wrapper_id.is_none() => {
                                let value = percent_unescape_query_value(value);
                                anyhow::ensure!(!value.is_empty(), "empty wrapper identity");
                                local_wrapper_id = Some(value);
                            }
                            _ => anyhow::bail!("unknown or repeated execution-failure parameter"),
                        }
                    }
                    anyhow::ensure!(!worker_id.is_empty(), "empty worker identity");
                    if action == "runtime-execution-failure" {
                        let build_id = build_id.context("missing build_id parameter")?;
                        anyhow::ensure!(build_id > 0, "invalid build id");
                        return Ok(ApiRequest::WorkerRuntimeExecutionFailure {
                            worker_id: WorkerId::new(worker_id),
                            build_id,
                            local_wrapper_id,
                        });
                    }
                    return Ok(ApiRequest::WorkerProcessObservationFailure {
                        worker_id: WorkerId::new(worker_id),
                        build_id: build_id.context("missing build_id parameter")?,
                        local_wrapper_id,
                    });
                }
                _ => {}
            }
        }
    }

    // Repo convergence operator endpoints (bd-vvmd.3.5).
    if path.starts_with("/repo-convergence") {
        let (path_only, query) = split_path_query(path);

        match path_only {
            "/repo-convergence/status" => {
                let mut worker_id = None;
                for param in query.split('&') {
                    if param.is_empty() {
                        continue;
                    }
                    let mut kv = param.splitn(2, '=');
                    let key = kv.next().unwrap_or("");
                    let value = kv.next().unwrap_or("");
                    if key == "worker" {
                        let decoded = percent_unescape_query_value(value);
                        let trimmed = decoded.trim();
                        if !trimmed.is_empty() {
                            worker_id = Some(WorkerId::new(trimmed));
                        }
                    }
                }
                return Ok(ApiRequest::RepoConvergenceStatus { worker_id });
            }
            "/repo-convergence/dry-run" => {
                let mut worker_id = None;
                for param in query.split('&') {
                    if param.is_empty() {
                        continue;
                    }
                    let mut kv = param.splitn(2, '=');
                    let key = kv.next().unwrap_or("");
                    let value = kv.next().unwrap_or("");
                    if key == "worker" {
                        let decoded = percent_unescape_query_value(value);
                        let trimmed = decoded.trim();
                        if !trimmed.is_empty() {
                            worker_id = Some(WorkerId::new(trimmed));
                        }
                    }
                }
                return match worker_id {
                    Some(id) => Ok(ApiRequest::RepoConvergenceDryRun { worker_id: id }),
                    None => Err(anyhow!("Missing required 'worker' parameter for dry-run")),
                };
            }
            "/repo-convergence/repair" => {
                if method != "POST" {
                    return Err(anyhow!("Repair endpoint requires POST method"));
                }
                let mut worker_id = None;
                for param in query.split('&') {
                    if param.is_empty() {
                        continue;
                    }
                    let mut kv = param.splitn(2, '=');
                    let key = kv.next().unwrap_or("");
                    let value = kv.next().unwrap_or("");
                    if key == "worker" {
                        let decoded = percent_unescape_query_value(value);
                        let trimmed = decoded.trim();
                        if !trimmed.is_empty() {
                            worker_id = Some(WorkerId::new(trimmed));
                        }
                    }
                }
                return match worker_id {
                    Some(id) => Ok(ApiRequest::RepoConvergenceRepair { worker_id: id }),
                    None => Err(anyhow!("Missing required 'worker' parameter for repair")),
                };
            }
            "/repo-convergence/observe" => {
                if method != "POST" {
                    return Err(anyhow!("Observe endpoint requires POST method"));
                }
                return Ok(ApiRequest::RepoConvergenceObserve);
            }
            _ => return Err(anyhow!("Unknown convergence endpoint: {}", path_only)),
        }
    }

    let Some((query, resume_queued, disk_budget_route, tools_route)) = [
        ("/select-worker", false, false, false),
        ("/select-worker/resume-queued", true, false, false),
        ("/select-worker/disk-budget", false, true, false),
        (
            "/select-worker/resume-queued/disk-budget",
            true,
            true,
            false,
        ),
        ("/select-verified-tools", false, false, true),
        ("/select-verified-tools/resume-queued", true, false, true),
        ("/select-verified-tools/disk-budget", false, true, true),
        (
            "/select-verified-tools/resume-queued/disk-budget",
            true,
            true,
            true,
        ),
    ]
    .into_iter()
    .find_map(|(route, resume, disk_budget, tools)| {
        query_for_exact_route(path, route).map(|query| (query, resume, disk_budget, tools))
    }) else {
        return Err(anyhow!("Unknown endpoint: {}", path));
    };

    let mut project = None;
    let mut command = None;
    let mut cores = None;
    let mut disk_headroom_gib = None;
    let mut disk_observation_version = None;
    let mut wait_for_worker = false;
    let mut job_mode = false;
    let mut cores_default = false;
    let mut wait_timeout_value = None;
    let mut batch_wait = false;
    let mut toolchain = None;
    let mut required_runtime = RequiredRuntime::default();
    let mut command_priority = CommandPriority::Normal;
    let mut classification_duration_us = None;
    let mut hook_pid = None;
    let mut local_wrapper_id = None;
    let mut preferred_workers = Vec::new();
    let mut required_tools: Vec<String> = Vec::new();
    let mut source_topology = None;
    let mut isolated_source = None;
    let mut convergence_namespace = None;
    let mut convergence_closure_key = None;
    let mut convergence_closure_version = None;
    let mut preview_excluded_workers = Vec::new();
    let mut dry_run = false;

    for param in query.split('&') {
        if param.is_empty() {
            continue;
        }
        let mut kv = param.splitn(2, '=');
        let key = kv.next().unwrap_or("");
        let value = kv.next().unwrap_or("");

        match key {
            "project" => project = Some(percent_unescape_query_value(value)),
            "source_topology" => {
                anyhow::ensure!(
                    source_topology.is_none(),
                    "duplicate source topology requirement"
                );
                let topology: rch_common::SourceTopology =
                    serde_json::from_str(&percent_unescape_query_value(value))
                        .context("invalid source topology requirement")?;
                topology.validate().map_err(anyhow::Error::msg)?;
                source_topology = Some(topology);
            }
            "isolated_source" => {
                anyhow::ensure!(isolated_source.is_none(), "duplicate isolated source mode");
                isolated_source = Some(match value {
                    "true" => true,
                    "false" => false,
                    _ => anyhow::bail!("isolated_source must be true or false"),
                });
            }
            "command" => command = Some(percent_unescape_query_value(value)),
            "cores" => cores = value.parse::<u32>().ok().filter(|cores| *cores > 0),
            "disk_headroom_gib" => {
                anyhow::ensure!(
                    disk_headroom_gib.is_none(),
                    "Duplicate disk_headroom_gib parameter"
                );
                disk_headroom_gib = Some(
                    value
                        .parse::<u32>()
                        .context("disk_headroom_gib must be an unsigned whole GiB count")?,
                );
            }
            "disk_observation_version" => {
                anyhow::ensure!(
                    disk_observation_version.is_none(),
                    "Duplicate disk observation version"
                );
                disk_observation_version = Some(
                    value
                        .parse::<u32>()
                        .context("Invalid disk observation version")?,
                );
            }
            "wait" | "queue" => {
                wait_for_worker = value == "1" || value.eq_ignore_ascii_case("true");
            }
            "wait_timeout_secs" => {
                anyhow::ensure!(
                    wait_timeout_value.replace(value).is_none(),
                    "duplicate wait_timeout_secs"
                );
            }
            "queue_wait_class" => {
                anyhow::ensure!(!batch_wait && value == "batch", "invalid queue wait class");
                batch_wait = true;
            }
            "toolchain" => {
                let json = percent_unescape_query_value(value);
                toolchain = serde_json::from_str(&json).ok();
            }
            "runtime" => {
                // Parse required runtime (rust, bun, node)
                let rt_str = percent_unescape_query_value(value);
                // Use serde_json to parse the enum variant string (e.g. "bun")
                // We wrap in quotes to make it valid JSON string for the enum
                required_runtime = serde_json::from_str(&format!("\"{}\"", rt_str))
                    .ok()
                    .unwrap_or_default();
            }
            "priority" => {
                let pr_str = percent_unescape_query_value(value);
                command_priority = pr_str.parse().unwrap_or(CommandPriority::Normal);
            }
            "job_mode" => {
                job_mode = value == "1" || value.eq_ignore_ascii_case("true");
            }
            "cores_default" => {
                cores_default = value == "1" || value.eq_ignore_ascii_case("true");
            }
            // Repeatable `&require_tool=NAME`. Duplicates are collapsed; the
            // gate itself is order-independent, and an empty value is dropped
            // rather than becoming a requirement no worker can ever satisfy by
            // accident.
            "require_tool" => {
                let name = percent_unescape_query_value(value);
                let name = name.trim();
                if !name.is_empty() && !required_tools.iter().any(|t| t == name) {
                    required_tools.push(name.to_string());
                }
            }
            "classification_us" => {
                // Classification latency from hook (for AGENTS.md compliance tracking)
                classification_duration_us = value.parse().ok();
            }
            "hook_pid" => {
                hook_pid = value.parse().ok();
            }
            "dry_run" => {
                dry_run = value == "1" || value == "true";
            }
            "local_wrapper_id" => {
                let candidate = percent_unescape_query_value(value);
                if candidate.starts_with(LOCAL_WRAPPER_ID_PREFIX) {
                    local_wrapper_id = Some(candidate);
                }
            }
            "worker" | "preferred_worker" | "preferred" => {
                preferred_workers.extend(parse_worker_id_list(value));
            }
            "workers" | "preferred_workers" => {
                preferred_workers.extend(parse_worker_id_list(value));
            }
            "exclude_worker" | "exclude_workers" => {
                preview_excluded_workers.extend(parse_worker_id_list(value));
            }
            "convergence_namespace" => {
                convergence_namespace = Some(percent_unescape_query_value(value));
            }
            "convergence_closure_key" => {
                convergence_closure_key = Some(percent_unescape_query_value(value));
            }
            "convergence_closure_version" => {
                convergence_closure_version = Some(percent_unescape_query_value(value));
            }
            _ => {} // Ignore unknown parameters
        }
    }

    let project = project.ok_or_else(|| anyhow!("Missing 'project' parameter"))?;
    let wait_timeout_secs = wait_timeout_value
        .and_then(|raw| raw.parse::<u64>().ok())
        .filter(|secs| *secs > 0);
    let queue_wait = if batch_wait {
        anyhow::ensure!(
            wait_for_worker
                && !dry_run
                && !job_mode
                && command
                    .as_deref()
                    .is_some_and(|cmd| rch_common::classify_command(cmd).is_compilation),
            "batch queue wait requires a waiting compilation selection"
        );
        QueueWait::Batch {
            batch_wait_secs: wait_timeout_secs
                .context("batch queue wait requires a positive wait_timeout_secs")?,
        }
    } else {
        QueueWait::Standard(wait_timeout_secs)
    };
    let isolated_source = isolated_source.unwrap_or(false);
    if isolated_source {
        source_topology
            .as_ref()
            .ok_or_else(|| {
                anyhow!("isolated source selection requires an explicit source topology")
            })?
            .for_worker_remote_base(true, None)
            .map_err(anyhow::Error::msg)?;
    }
    let estimated_cores = cores.unwrap_or(1);
    let disk_headroom_gib = disk_headroom_gib.unwrap_or(0);
    anyhow::ensure!(
        disk_budget_route == (disk_headroom_gib > 0),
        "A positive disk_headroom_gib requires the exact disk-budget selection route"
    );
    anyhow::ensure!(
        !tools_route || !required_tools.is_empty(),
        "The verified-tools selection route requires explicit tool requirements"
    );
    if resume_queued
        && (dry_run || !wait_for_worker || local_wrapper_id.is_none() || hook_pid.is_none())
    {
        return Err(anyhow!(
            "queued resume requires the original waiting wrapper and process"
        ));
    }
    anyhow::ensure!(
        preview_excluded_workers.is_empty() || dry_run,
        "exclude_worker is only permitted for dry_run preview requests"
    );

    let convergence_scope = match (convergence_namespace, convergence_closure_key) {
        (Some(namespace), Some(closure_key)) => {
            let scope = SelectionConvergenceScope {
                namespace,
                closure_key,
                closure_version: convergence_closure_version.filter(|v| !v.trim().is_empty()),
            };
            scope.validate().map_err(anyhow::Error::msg)?;
            Some(scope)
        }
        (None, None) => None,
        _ => {
            return Err(anyhow!(
                "convergence_namespace and convergence_closure_key must be supplied together"
            ));
        }
    };

    Ok(ApiRequest::SelectWorker {
        request: SelectionRequest {
            project,
            command,
            command_priority,
            estimated_cores,
            disk_headroom_gib,
            disk_observation_version: disk_observation_version.unwrap_or(0),
            preferred_workers,
            toolchain,
            required_runtime,
            classification_duration_us,
            hook_pid,
            job_mode,
            required_tools,
            source_topology,
            isolated_source,
        },
        wait_for_worker,
        queue_wait,
        local_wrapper_id,
        dry_run,
        resume_queued,
        // Only a job's estimate may be a default; a compilation keeps its
        // existing refusal on an undersized pin (rch#35).
        default_job_cores: cores_default && job_mode,
        convergence_scope,
        preview_excluded_workers,
    })
}

fn parse_worker_id_list(encoded_value: &str) -> Vec<WorkerId> {
    percent_unescape_query_value(encoded_value)
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(WorkerId::new)
        .collect()
}

fn parse_footprint_request(method: &str, path: &str) -> Result<ApiRequest> {
    let (route, query) = split_path_query(path);
    let forget = match (method, route) {
        ("GET", "/footprints") => false,
        ("POST", "/footprints/forget") => true,
        _ => return Err(anyhow!("Use GET /footprints or POST /footprints/forget")),
    };
    let mut project = None;
    let mut command = None;
    for parameter in query.split('&') {
        let (key, value) = parameter
            .split_once('=')
            .ok_or_else(|| anyhow!("Footprint parameters must be key=value pairs"))?;
        let slot = match key {
            "project" => &mut project,
            "command" => &mut command,
            _ => return Err(anyhow!("Unknown footprint parameter: {key}")),
        };
        if slot.is_some() {
            return Err(anyhow!("Duplicate footprint parameter: {key}"));
        }
        *slot = Some(decode_footprint_query_value(value)?);
    }
    let project = project.ok_or_else(|| anyhow!("An exact project ID is required"))?;
    rch_common::footprints::validate_selection(&project, command.as_deref())
        .map_err(|reason| anyhow!(reason))?;
    Ok(ApiRequest::Footprints {
        project,
        command: command.map(|command| command.trim().to_owned()),
        forget,
    })
}

/// A reset selector must round-trip exactly. Malformed escapes or lossy UTF-8
/// would risk selecting evidence for a different project or command.
fn decode_footprint_query_value(encoded: &str) -> Result<String> {
    let mut bytes = Vec::with_capacity(encoded.len());
    let mut input = encoded.bytes();
    while let Some(byte) = input.next() {
        match byte {
            b'%' => {
                let high = input.next().and_then(|byte| (byte as char).to_digit(16));
                let low = input.next().and_then(|byte| (byte as char).to_digit(16));
                match (high, low) {
                    (Some(high), Some(low)) => bytes.push(((high << 4) | low) as u8),
                    _ => return Err(anyhow!("Invalid percent escape in footprint selection")),
                }
            }
            b'+' => bytes.push(b' '),
            _ => bytes.push(byte),
        }
    }
    String::from_utf8(bytes).context("Footprint selection must be valid UTF-8")
}

async fn handle_footprints(
    ctx: &DaemonContext,
    project: String,
    command: Option<String>,
    forget: bool,
) -> Result<String> {
    let label = if forget {
        "footprints forget"
    } else {
        "footprints show"
    };
    let history = std::sync::Arc::clone(&ctx.history);
    // Persistence and the footprint mutex are synchronous. Keep both off the
    // socket runtime; BuildHistory commits the candidate before publishing it.
    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        if forget {
            let reset = history.forget_footprints(&project, command.as_deref())?;
            Ok(serde_json::to_value(reset)?)
        } else {
            let snapshot = history.footprint_snapshot(&project, command.as_deref());
            Ok(serde_json::to_value(snapshot)?)
        }
    })
    .await;
    let response = match result {
        Ok(Ok(data)) => rch_common::ApiResponse::ok(label, data),
        Ok(Err(error)) => rch_common::ApiResponse::<serde_json::Value>::err(
            label,
            ApiError::internal(format!("Footprint operation failed: {error}")),
        ),
        Err(error) => rch_common::ApiResponse::<serde_json::Value>::err(
            label,
            ApiError::internal(format!("Footprint operation could not complete: {error}")),
        ),
    };
    Ok(serde_json::to_string(&response)?)
}

fn query_for_exact_route<'a>(path: &'a str, expected_path: &str) -> Option<&'a str> {
    let (path_only, query) = split_path_query(path);
    (path_only == expected_path).then_some(query)
}

fn route_matches_exact_or_child(path: &str, expected_path: &str) -> bool {
    let (path_only, _) = split_path_query(path);
    path_only == expected_path
        || path_only
            .strip_prefix(expected_path)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn parse_telemetry_source(value: &str) -> Option<TelemetrySource> {
    match value.trim().to_lowercase().as_str() {
        "piggyback" => Some(TelemetrySource::Piggyback),
        "ssh-poll" | "ssh_poll" | "ssh" => Some(TelemetrySource::SshPoll),
        "on-demand" | "on_demand" | "ondemand" => Some(TelemetrySource::OnDemand),
        _ => None,
    }
}

fn split_path_query(path: &str) -> (&str, &str) {
    match path.split_once('?') {
        Some((path, query)) => (path, query),
        None => (path, ""),
    }
}

/// URL percent-unescaping for query/path segments.
///
/// Converts %XX hex sequences to their original characters and treats '+'
/// as a query-space marker.
fn percent_unescape_query_value(s: &str) -> String {
    let mut bytes: Vec<u8> = Vec::with_capacity(s.len());
    let mut chars = s.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '%' {
            // Try to read two hex digits
            let hex: String = chars.by_ref().take(2).collect();
            if hex.len() == 2
                && let Ok(byte) = u8::from_str_radix(&hex, 16)
            {
                bytes.push(byte);
                continue;
            }
            // Invalid encoding, keep original
            bytes.push(b'%');
            bytes.extend_from_slice(hex.as_bytes());
        } else if c == '+' {
            // + is space in application/x-www-form-urlencoded
            bytes.push(b' ');
        } else {
            let mut buf = [0; 4];
            let s = c.encode_utf8(&mut buf);
            bytes.extend_from_slice(s.as_bytes());
        }
    }

    String::from_utf8_lossy(&bytes).into_owned()
}

#[derive(Debug, Serialize)]
struct TelemetryPollResponse {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    telemetry: Option<WorkerTelemetry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker_id: Option<String>,
}

async fn handle_telemetry_poll(ctx: &DaemonContext, worker_id: &WorkerId) -> TelemetryPollResponse {
    let worker = match ctx.pool.get(worker_id).await {
        Some(worker) => worker,
        None => {
            return TelemetryPollResponse {
                status: "error".to_string(),
                telemetry: None,
                error: Some("worker not found".to_string()),
                worker_id: Some(worker_id.to_string()),
            };
        }
    };

    let status = worker.status().await;
    if matches!(
        status,
        WorkerStatus::Unreachable | WorkerStatus::Drained | WorkerStatus::Disabled
    ) {
        return TelemetryPollResponse {
            status: "error".to_string(),
            telemetry: None,
            error: Some("worker unavailable".to_string()),
            worker_id: Some(worker_id.to_string()),
        };
    }

    // Preserve the existing per-phase allowance, but carry one scaled and
    // bounded deadline through admission, SSH and local cache publication.
    let result = async {
        let collected = collect_telemetry_from_worker(&worker, Duration::from_secs(20)).await?;
        publish_collected_telemetry(&worker, &ctx.telemetry, collected).await
    }
    .await;
    match result {
        Ok(telemetry) => TelemetryPollResponse {
            status: "ok".to_string(),
            telemetry: Some(telemetry),
            error: None,
            worker_id: None,
        },
        Err(e) => TelemetryPollResponse {
            status: "error".to_string(),
            telemetry: None,
            error: Some(e.to_string()),
            worker_id: Some(worker_id.to_string()),
        },
    }
}

fn speedscore_view(score: SpeedScore) -> SpeedScoreView {
    SpeedScoreView {
        total: score.total,
        cpu_score: score.cpu_score,
        memory_score: score.memory_score,
        disk_score: score.disk_score,
        network_score: score.network_score,
        compilation_score: score.compilation_score,
        measured_at: score.calculated_at.to_rfc3339(),
        version: score.version,
    }
}

/// Create an error response using unified ApiError format.
///
/// Adds worker_id to context and retry_after_secs when provided.
fn error_response(
    code: ErrorCode,
    message: impl Into<String>,
    worker_id: Option<&WorkerId>,
    retry_after: Option<ChronoDuration>,
) -> ApiError {
    let mut error = ApiError::new(code, message);
    if let Some(id) = worker_id {
        error = error.with_context("worker_id", id.as_str());
    }
    if let Some(duration) = retry_after {
        error = error.with_retry_after(duration.num_seconds().max(1) as u64);
    }
    error
}

async fn handle_speedscore(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
) -> ApiResponse<SpeedScoreResponse> {
    if ctx.pool.get(worker_id).await.is_none() {
        return ApiResponse::Error(error_response(
            ErrorCode::ConfigInvalidWorker,
            format!("Worker '{}' not found", worker_id),
            Some(worker_id),
            None,
        ));
    }

    match ctx.telemetry.latest_speedscore(worker_id.as_str()).await {
        Ok(Some(score)) => ApiResponse::Ok(SpeedScoreResponse {
            worker_id: worker_id.to_string(),
            speedscore: Some(speedscore_view(score)),
            message: None,
        }),
        Ok(None) => ApiResponse::Ok(SpeedScoreResponse {
            worker_id: worker_id.to_string(),
            speedscore: None,
            message: Some("Worker has not been benchmarked yet".to_string()),
        }),
        Err(err) => {
            warn!("Failed to load SpeedScore for {}: {}", worker_id, err);
            ApiResponse::Error(error_response(
                ErrorCode::InternalStateError,
                "Failed to retrieve SpeedScore",
                Some(worker_id),
                None,
            ))
        }
    }
}

async fn handle_speedscore_history(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
    days: u32,
    limit: usize,
    offset: usize,
) -> ApiResponse<SpeedScoreHistoryResponse> {
    if ctx.pool.get(worker_id).await.is_none() {
        return ApiResponse::Error(error_response(
            ErrorCode::ConfigInvalidWorker,
            format!("Worker '{}' not found", worker_id),
            Some(worker_id),
            None,
        ));
    }

    let days = days.clamp(1, 365);
    let limit = limit.clamp(1, 1000);
    let since = Utc::now() - ChronoDuration::days(days as i64);

    match ctx
        .telemetry
        .speedscore_history(worker_id.as_str(), since, limit, offset)
        .await
    {
        Ok(page) => {
            let has_more = ((offset + page.entries.len()) as u64) < page.total;
            ApiResponse::Ok(SpeedScoreHistoryResponse {
                worker_id: worker_id.to_string(),
                history: page.entries.into_iter().map(speedscore_view).collect(),
                pagination: PaginationInfo {
                    total: page.total,
                    offset,
                    limit,
                    has_more,
                },
            })
        }
        Err(err) => {
            warn!(
                "Failed to load SpeedScore history for {}: {}",
                worker_id, err
            );
            ApiResponse::Error(error_response(
                ErrorCode::InternalStateError,
                "Failed to retrieve SpeedScore history",
                Some(worker_id),
                None,
            ))
        }
    }
}

async fn handle_speedscore_list(ctx: &DaemonContext) -> ApiResponse<SpeedScoreListResponse> {
    let workers = ctx.pool.all_workers().await;
    let mut entries = Vec::with_capacity(workers.len());

    for worker in workers {
        let status = worker.status().await;
        let worker_id = worker.config.read().await.id.clone();
        let speedscore = match ctx.telemetry.latest_speedscore(worker_id.as_str()).await {
            Ok(score) => score.map(speedscore_view),
            Err(err) => {
                warn!("Failed to load SpeedScore for {}: {}", worker_id, err);
                None
            }
        };

        entries.push(SpeedScoreWorker {
            worker_id: worker_id.to_string(),
            speedscore,
            status,
        });
    }

    ApiResponse::Ok(SpeedScoreListResponse { workers: entries })
}

async fn handle_workers_capabilities(
    ctx: &DaemonContext,
    refresh: bool,
    worker_id: Option<&WorkerId>,
) -> ApiResponse<WorkerCapabilitiesResponse> {
    ApiResponse::Ok(get_workers_capabilities(ctx, refresh, worker_id).await)
}

async fn handle_benchmark_trigger(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
) -> ApiResponse<BenchmarkTriggerResponse> {
    if ctx.pool.get(worker_id).await.is_none() {
        return ApiResponse::Error(error_response(
            ErrorCode::ConfigInvalidWorker,
            format!("Worker '{}' not found", worker_id),
            Some(worker_id),
            None,
        ));
    }

    let request_id = Uuid::new_v4().to_string();
    match ctx
        .benchmark_queue
        .enqueue(worker_id.clone(), request_id.clone())
    {
        Ok(request) => {
            if let Err(err) = ctx
                .benchmark_trigger
                .trigger(worker_id.clone(), request.request_id.clone(), None)
                .await
            {
                warn!(
                    worker = %worker_id,
                    request_id = %request.request_id,
                    "Benchmark trigger dispatch failed: {}",
                    err
                );
                let _ = ctx.benchmark_queue.pop();
                return ApiResponse::Error(error_response(
                    ErrorCode::InternalStateError,
                    "Benchmark scheduler unavailable",
                    Some(worker_id),
                    None,
                ));
            }

            let _ = ctx.benchmark_queue.pop();
            ctx.events.emit(
                "benchmark_queued",
                &serde_json::json!({
                    "worker_id": worker_id.as_str(),
                    "request_id": request.request_id,
                    "queued_at": request.requested_at.to_rfc3339(),
                }),
            );
            ApiResponse::Ok(BenchmarkTriggerResponse {
                status: "queued".to_string(),
                worker_id: worker_id.to_string(),
                request_id,
            })
        }
        Err(rate) => ApiResponse::Error(error_response(
            ErrorCode::WorkerAtCapacity,
            "Benchmark trigger rate limited",
            Some(worker_id),
            Some(rate.retry_after),
        )),
    }
}

async fn handle_event_stream(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    events: EventBus,
) -> Result<()> {
    let mut rx = events.subscribe();
    let header = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n";
    writer.write_all(header.as_bytes()).await?;
    writer.flush().await?;

    loop {
        match rx.recv().await {
            Ok(message) => {
                if let Err(err) = writer.write_all(message.as_bytes()).await {
                    warn!("Event stream write failed: {}", err);
                    break;
                }
                if let Err(err) = writer.write_all(b"\n").await {
                    warn!("Event stream write failed: {}", err);
                    break;
                }
                if let Err(err) = writer.flush().await {
                    warn!("Event stream flush failed: {}", err);
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                warn!("Event stream lagged, skipped {} messages", skipped);
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }

    Ok(())
}

fn cancelled_selection() -> SelectionResponse {
    SelectionResponse {
        worker: None,
        reason: SelectionReason::SelectionError("job_cancelled_before_start".to_owned()),
        build_id: None,
        diagnostics: None,
    }
}

/// Answer "which worker would this build get?" without admitting it.
///
/// `rch diagnose` used to run a real selection, which reserves slots and opens
/// a durable build, and then release it. Since releases require the durable
/// build_id, that release was refused: every diagnose leaked a ghost build that
/// held its slots (and blocked same-project admission) until a daemon restart.
/// Releasing with the build_id would instead record a phantom successful build.
/// A dry run selects exactly as a real request does and stops before
/// reservation.
#[cfg(test)]
async fn handle_select_worker_dry_run(
    ctx: &DaemonContext,
    request: &SelectionRequest,
) -> SelectionResponse {
    handle_select_worker_dry_run_with_convergence(ctx, request, None).await
}

#[cfg(test)]
async fn handle_select_worker_dry_run_with_convergence(
    ctx: &DaemonContext,
    request: &SelectionRequest,
    convergence_scope: Option<&SelectionConvergenceScope>,
) -> SelectionResponse {
    handle_select_worker_dry_run_with_options(ctx, request, convergence_scope, &[]).await
}

async fn handle_select_worker_dry_run_with_options(
    ctx: &DaemonContext,
    request: &SelectionRequest,
    convergence_scope: Option<&SelectionConvergenceScope>,
    extra_excluded_workers: &[WorkerId],
) -> SelectionResponse {
    // Same exclusions as a real request: a worker already building this
    // project would not be handed a second build of it. Diagnostic previews
    // may additionally pass client-discovered exclusions (e.g., live-checkout
    // refusal probes in `rch diagnose`, `bd-1tash`).
    let mut exclusions = project_exclusions(ctx, &request.project);
    for worker_id in extra_excluded_workers {
        exclusions
            .entry(worker_id.as_str().to_owned())
            .or_insert(ProjectExclusion::PreviewExcluded);
    }
    let excluded_worker_ids: std::collections::HashSet<String> =
        exclusions.keys().cloned().collect();
    // A preview is what `rch diagnose` shows, so it reports every worker's
    // decision even when it selects one (GH #125).
    let mut result = ctx
        .worker_selector
        .preview_with_inventory_and_convergence(
            &ctx.pool,
            request,
            &excluded_worker_ids,
            convergence_scope,
        )
        .await;
    if let Some(diagnostics) = result.diagnostics.as_mut() {
        describe_project_exclusions(diagnostics, &exclusions);
    }
    let worker = match result.worker {
        Some(worker) => {
            // Read slot/score state before taking the config lock: tokio's
            // RwLock is fair, and available_slots() reads the config itself.
            let slots_available = worker.available_slots().await;
            let speed_score = worker.get_speed_score();
            let endpoint = worker.endpoint_snapshot().await;
            let config = worker.config.read().await;
            Some(SelectedWorker {
                id: config.id.clone(),
                host: config.host.clone(),
                user: config.user.clone(),
                identity_file: config.identity_file.clone(),
                remote_base: config.remote_base.clone(),
                slots_available,
                reserved_slots: None,
                speed_score,
                declared_os: rch_common::declared_os(&config.tags),
                project_lane: 0,
                disk_budget: ctx
                    .worker_selector
                    .build_disk_budget_for_endpoint(request, &endpoint),
            })
        }
        None => None,
    };
    SelectionResponse {
        worker,
        reason: result.reason,
        build_id: None,
        diagnostics: result.diagnostics,
    }
}

/// Handle a select-worker request.
#[cfg(test)]
async fn handle_select_worker(
    ctx: &DaemonContext,
    request: SelectionRequest,
    wait_for_worker: bool,
    wait_timeout_secs: Option<u64>,
) -> Result<SelectionResponse> {
    handle_select_worker_with_wrapper(ctx, request, wait_for_worker, wait_timeout_secs, None).await
}

#[cfg(test)]
async fn handle_select_worker_with_wrapper(
    ctx: &DaemonContext,
    request: SelectionRequest,
    wait_for_worker: bool,
    wait_timeout_secs: Option<u64>,
    local_wrapper_id: Option<String>,
) -> Result<SelectionResponse> {
    handle_select_worker_mode(
        ctx,
        request,
        wait_for_worker,
        wait_timeout_secs,
        local_wrapper_id,
        false,
    )
    .await
}

#[cfg(test)]
fn queue_selection_digest(
    request: &SelectionRequest,
    wait: impl Into<QueueWait>,
) -> Result<[u8; 32]> {
    queue_selection_digest_with_convergence(request, wait, None)
}

fn queue_selection_digest_with_convergence(
    request: &SelectionRequest,
    wait: impl Into<QueueWait>,
    convergence_scope: Option<&SelectionConvergenceScope>,
) -> Result<[u8; 32]> {
    let mut digest = Sha256::new();
    digest.update(b"rch-queued-selection-v1\0");
    digest.update(serde_json::to_vec(&(request, wait.into()))?);
    if let Some(scope) = convergence_scope {
        digest.update(b"\0convergence-scope-v1\0");
        digest.update(serde_json::to_vec(scope)?);
    }
    Ok(digest.finalize().into())
}

/// The core count to select with for a job whose estimate is only the
/// client's configured default, or `None` to keep the request's own count.
///
/// `rch exec --job` sizes a job from a Cargo job count in the job's own argv,
/// and otherwise from the dispatcher's `build_slots` default: a script's
/// payload is never read (1baf41db). Selection refuses an explicitly requested
/// worker whose total slots are below the estimate (an undersized pin stays
/// terminal), so a default of 4 made `--job --worker W` unrunnable on every
/// 2-3 slot W, with advice to "pass -j 3" that a job cannot follow
/// (bd-8csrs). A default says nothing about the job, so cap it at the largest
/// requested worker's current capacity. The job then reserves that whole
/// worker, which never oversubscribes it, and the worker's `CARGO_BUILD_JOBS`
/// follows the reservation. A count the job states (`cargo test -j 8`) is not
/// a default and is never capped: that pin is still refused. Unpinned jobs
/// keep selection's capacity-degraded path, which already admits a smaller
/// worker with free slots.
async fn fitted_default_job_cores(
    pool: &crate::workers::WorkerPool,
    request: &SelectionRequest,
) -> Option<u32> {
    if !request.job_mode || request.preferred_workers.is_empty() {
        return None;
    }
    let mut largest = 0;
    for id in &request.preferred_workers {
        if let Some(worker) = pool.get(id).await {
            largest = largest.max(worker.effective_total_slots().await);
        }
    }
    // A requested worker derated to zero slots keeps its own refusal.
    (largest > 0 && largest < request.estimated_cores).then_some(largest)
}

pub(crate) async fn fit_default_job_cores<'a>(
    pool: &crate::workers::WorkerPool,
    request: &'a SelectionRequest,
    default_job_cores: bool,
) -> std::borrow::Cow<'a, SelectionRequest> {
    if !default_job_cores {
        return std::borrow::Cow::Borrowed(request);
    }
    match fitted_default_job_cores(pool, request).await {
        Some(estimated_cores) => std::borrow::Cow::Owned(SelectionRequest {
            estimated_cores,
            ..request.clone()
        }),
        None => std::borrow::Cow::Borrowed(request),
    }
}

#[cfg(test)]
async fn handle_select_worker_mode(
    ctx: &DaemonContext,
    request: SelectionRequest,
    wait_for_worker: bool,
    wait: impl Into<QueueWait>,
    local_wrapper_id: Option<String>,
    resume_queued: bool,
) -> Result<SelectionResponse> {
    handle_select_worker_request(
        ctx,
        request,
        false,
        wait_for_worker,
        wait,
        local_wrapper_id,
        resume_queued,
    )
    .await
}

/// Map a terminal `SelectionResponse` to its bounded remediation admission
/// decision and normalized reason label (`rch_remediation_admission_total`).
fn classify_selection_admission(
    response: &SelectionResponse,
) -> (rch_telemetry::remediation::AdmissionDecision, &'static str) {
    use rch_telemetry::remediation::AdmissionDecision;

    if response.worker.is_some() {
        return (
            AdmissionDecision::Remote,
            metrics::selection_reason_label(&response.reason),
        );
    }
    match &response.reason {
        SelectionReason::SourceTopologyIncompatible => {
            (AdmissionDecision::Refused, "source_topology_incompatible")
        }
        SelectionReason::SelectionError(message) => match message.as_str() {
            "restart_admission_barrier_active" | "durable_ownership_uncertain" => {
                (AdmissionDecision::Refused, "admission_closed")
            }
            "cancelled" | "job_cancelled_before_start" => (AdmissionDecision::Refused, "cancelled"),
            "hook_exited" => (AdmissionDecision::Refused, "hook_exited"),
            "queue_timeout" => (AdmissionDecision::Local, "queue_timeout"),
            _ => (AdmissionDecision::Local, "selection_error"),
        },
        other => (
            AdmissionDecision::Local,
            metrics::selection_reason_label(other),
        ),
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SelectionQueueObservation {
    queued: bool,
    queue_depth: u32,
    queue_wait_ms: u64,
}

struct QueueWaitStamp<'a> {
    obs: &'a mut SelectionQueueObservation,
    queued_at: Instant,
}

impl Drop for QueueWaitStamp<'_> {
    fn drop(&mut self) {
        self.obs.queue_wait_ms =
            u64::try_from(self.queued_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    }
}

/// Select (or queue for) a worker. With `default_job_cores`, every selection
/// attempt fits the job's default estimate to the requested workers as they
/// are at that moment (`fit_default_job_cores`); the queue identity and its
/// resume digest keep the count the client sent, so a restart that has not yet
/// measured a worker's capacity cannot orphan a queued job.
#[cfg(test)]
async fn handle_select_worker_request(
    ctx: &DaemonContext,
    request: SelectionRequest,
    default_job_cores: bool,
    wait_for_worker: bool,
    wait: impl Into<QueueWait>,
    local_wrapper_id: Option<String>,
    resume_queued: bool,
) -> Result<SelectionResponse> {
    handle_select_worker_request_with_convergence(
        ctx,
        request,
        default_job_cores,
        wait_for_worker,
        wait,
        local_wrapper_id,
        resume_queued,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_select_worker_request_with_convergence(
    ctx: &DaemonContext,
    request: SelectionRequest,
    default_job_cores: bool,
    wait_for_worker: bool,
    wait: impl Into<QueueWait>,
    local_wrapper_id: Option<String>,
    resume_queued: bool,
    convergence_scope: Option<&SelectionConvergenceScope>,
) -> Result<SelectionResponse> {
    let mut queue_obs = SelectionQueueObservation::default();
    let (response, reason_override) = handle_select_worker_request_inner(
        ctx,
        request,
        default_job_cores,
        wait_for_worker,
        wait.into(),
        local_wrapper_id,
        resume_queued,
        convergence_scope,
        Some(&mut queue_obs),
    )
    .await?;
    let (decision, default_reason) = classify_selection_admission(&response);
    rch_telemetry::remediation::record_admission(
        decision,
        reason_override.unwrap_or(default_reason),
    );
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn handle_select_worker_request_inner(
    ctx: &DaemonContext,
    request: SelectionRequest,
    default_job_cores: bool,
    wait_for_worker: bool,
    wait: QueueWait,
    local_wrapper_id: Option<String>,
    resume_queued: bool,
    convergence_scope: Option<&SelectionConvergenceScope>,
    mut queue_obs: Option<&mut SelectionQueueObservation>,
) -> Result<(SelectionResponse, Option<&'static str>)> {
    if let Some(obs) = queue_obs.as_deref_mut() {
        obs.queue_depth = u32::try_from(ctx.history.queue_depth()).unwrap_or(u32::MAX);
    }
    recover_restart_admission(ctx).await;
    // Resume refusal must close the exchange, never look like a confirmed busy
    // response that permits local fallback. No selector runs before this claim.
    let resumed = if resume_queued {
        anyhow::ensure!(wait_for_worker, "queued resume requires waiting selection");
        let admission = ctx.admission_barrier.read().await;
        anyhow::ensure!(!admission.is_closed(), "restart admission barrier active");
        let wrapper = local_wrapper_id
            .as_deref()
            .ok_or_else(|| anyhow!("missing queued owner"))?;
        let resumed = ctx.history.resume_queued_build(
            wrapper,
            request
                .hook_pid
                .ok_or_else(|| anyhow!("missing queued process"))?,
            &queue_selection_digest_with_convergence(&request, wait, convergence_scope)?,
        )?;
        drop(admission);
        // One line per reattached waiter, so a restart can be checked for
        // queued rows that resumed versus refused (bd-w2qrp).
        info!(
            queue_id = resumed.0.id,
            project_id = %resumed.0.project_id,
            wrapper,
            "Queued waiter resumed its recovered row"
        );
        Some(resumed)
    } else {
        anyhow::ensure!(
            !local_wrapper_id
                .as_deref()
                .is_some_and(|id| ctx.history.has_queued_wrapper(id)),
            "wrapper already owns a queued selection; explicit recovery is required"
        );
        None
    };
    if local_wrapper_id
        .as_deref()
        .is_some_and(|id| ctx.history.wrapper_cancelled(id))
    {
        return Ok((cancelled_selection(), None));
    }
    if ctx.admission_barrier.read().await.is_closed() || ctx.history.ownership_failed() {
        anyhow::ensure!(
            !resume_queued,
            "queued resume blocked by restart admission barrier"
        );
        return Ok((
            SelectionResponse {
                worker: None,
                reason: SelectionReason::SelectionError(
                    "restart_admission_barrier_active".to_string(),
                ),
                build_id: None,
                diagnostics: None,
            },
            None,
        ));
    }
    debug!(
        "Selecting worker for project '{}' with {} cores",
        request.project, request.estimated_cores
    );

    // The client's classification time, as the compilation decision latency
    // (AGENTS.md budget). A resumed waiter continues a selection that already
    // reported it.
    if !resume_queued {
        metrics::latency::record_reported_classification(request.classification_duration_us);
    }

    // Mock support: RCH_MOCK_CIRCUIT_OPEN simulates all circuits open
    if std::env::var("RCH_MOCK_CIRCUIT_OPEN").is_ok() {
        anyhow::ensure!(!resume_queued, "queued resume blocked by circuit override");
        debug!("RCH_MOCK_CIRCUIT_OPEN set, returning AllCircuitsOpen");
        return Ok((
            SelectionResponse {
                worker: None,
                reason: SelectionReason::AllCircuitsOpen,
                build_id: None,
                diagnostics: None,
            },
            None,
        ));
    }

    async fn attempt_select_and_reserve(
        ctx: &DaemonContext,
        request: &SelectionRequest,
        default_job_cores: bool,
        local_wrapper_id: Option<String>,
        waiter: Option<&QueuedWaiterClaim>,
        queue_candidates: &mut std::collections::HashSet<String>,
        convergence_scope: Option<&SelectionConvergenceScope>,
    ) -> Result<SelectionResponse> {
        queue_candidates.clear();
        // Selection, its diagnostics and the reservation all see the fitted
        // count, so a busy fitted pin queues instead of being refused.
        let request = &*fit_default_job_cores(&ctx.pool, request, default_job_cores).await;
        let requested_topology = ctx.worker_selector.source_topology_for(request);
        requested_topology.validate().map_err(anyhow::Error::msg)?;
        if request.isolated_source {
            anyhow::ensure!(
                request.source_topology.is_some(),
                "isolated source selection requires an explicit source topology"
            );
            requested_topology
                .for_worker_remote_base(true, None)
                .map_err(anyhow::Error::msg)?;
        }
        if local_wrapper_id
            .as_deref()
            .is_some_and(|id| ctx.history.wrapper_cancelled(id))
        {
            return Ok(cancelled_selection());
        }
        recover_restart_admission(ctx).await;
        let admission = ctx.admission_barrier.read().await;
        if admission.is_closed() || ctx.history.ownership_failed() {
            return Ok(SelectionResponse {
                worker: None,
                reason: SelectionReason::SelectionError(
                    "restart_admission_barrier_active".to_string(),
                ),
                build_id: None,
                diagnostics: None,
            });
        }
        let response = async {
            // Retry if admission evidence changes between selection and reservation.
            let mut reservation_attempts = 0;
            const MAX_ATTEMPTS: u32 = 3;
            let mut classify_disk_refusal_only = false;
            let mut project_holds = project_exclusions(ctx, &request.project);
            let mut excluded_worker_ids: std::collections::HashSet<String> =
                project_holds.keys().cloned().collect();
            // bd-decdd: a worker held for an older starving waiter is busy for
            // this request. Steer off it only when selection actually picks it,
            // so a request the worker would refuse anyway keeps its own reason.
            let held_worker = ctx.history.queue_hold_against(waiter);
            let mut steered_off_hold = false;

            loop {
                // Use the configured worker selector.
                let (result, candidates) = ctx
                    .worker_selector
                    .select_with_queue_candidates_and_convergence(
                        &ctx.pool,
                        request,
                        &excluded_worker_ids,
                        waiter.is_some(),
                        convergence_scope,
                    )
                    .await;
                *queue_candidates = candidates;
                let selection_reason = result.reason;
                let mut selection_diagnostics = result.diagnostics;

                let Some(worker) = result.worker else {
                    if let Some(diagnostics) = selection_diagnostics.as_mut() {
                        describe_project_exclusions(diagnostics, &project_holds);
                    }
                    if local_wrapper_id
                        .as_deref()
                        .is_some_and(|id| ctx.history.wrapper_cancelled(id))
                    {
                        return Ok(cancelled_selection());
                    }
                    debug!("No worker selected: {}", selection_reason);
                    return Ok(SelectionResponse {
                        worker: None,
                        // The held worker would have taken it: busy, so it can queue.
                        reason: if steered_off_hold
                            && selection_reason != SelectionReason::SourceTopologyIncompatible
                        {
                            SelectionReason::AllWorkersBusy
                        } else {
                            selection_reason
                        },
                        build_id: None,
                        diagnostics: selection_diagnostics,
                    });
                };
                let circuit_permit = result.circuit_permit.ok_or_else(|| {
                    anyhow::anyhow!("selected worker has no circuit admission permit")
                })?;

                let selected_endpoint = worker.endpoint_snapshot().await;
                let source_topology = ctx
                    .worker_selector
                    .source_topology_for_worker(request, &selected_endpoint.config)
                    .map_err(anyhow::Error::msg)?;
                let execution_requirements = crate::admission::ExecutionRequirements::new(request)
                    .with_source_topology(&source_topology);
                let selected_worker_id = selected_endpoint.config.id.clone();
                if held_worker.as_deref() == Some(selected_worker_id.as_str())
                    && ctx.history.queue_hold_against(waiter).as_deref()
                        == Some(selected_worker_id.as_str())
                {
                    steered_off_hold = true;
                    excluded_worker_ids.insert(selected_worker_id.as_str().to_string());
                    continue;
                }
                if classify_disk_refusal_only {
                    // The reservation retry budget is spent. A hard refusal
                    // would already have returned above. This worker is
                    // eligible again, so the caller may queue.
                    return Ok(SelectionResponse {
                        worker: None,
                        reason: SelectionReason::AllWorkersBusy,
                        build_id: None,
                        diagnostics: None,
                    });
                }

                // Reserve the slots.
                //
                // Clamp to what this worker can physically hold. `estimated_cores`
                // is an estimate derived from `compilation.build_slots`, and
                // admission may deliberately hand back a worker whose TOTAL slots
                // are below it (see the `capacity_degraded` path in
                // `selection.rs`) rather than let the build fall back to local.
                // Reserving the unclamped estimate on such a worker can never
                // succeed, so without this clamp the selection loop burns all three
                // attempts on "race condition" retries and then reports
                // AllWorkersBusy — a phantom race against a worker that was simply
                // too small. Observed live on ts1 2026-08-26: repeated
                // "Failed to reserve 4 slots on hz2" against a 2-slot worker.
                //
                // An undersized worker is only offered while it has a free slot,
                // so clamp such a request to what is FREE, not to its total: a
                // 2-slot worker with one slot busy can never reserve 2, and the
                // degraded path then failed exactly when it mattered. A worker
                // that can hold the whole estimate still reserves all of it, so
                // a race that shrank its free slots fails and retries instead of
                // under-reserving and oversubscribing the host.
                reservation_attempts += 1;
                let reserve_slots = {
                    let total = worker.effective_total_slots().await;
                    if request.estimated_cores > total {
                        total.min(worker.available_slots().await.max(1))
                    } else {
                        request.estimated_cores
                    }
                };
                if let Some(slot_admission) = worker
                    .reserve_slots_for_selection(
                        reserve_slots,
                        &selected_endpoint,
                        &execution_requirements,
                        Some(&circuit_permit),
                    )
                    .await
                {
                    // Endpoint identity, execution requirements, toolchain
                    // preflight, and disk evidence were validated before slot
                    // accounting. Through synchronous durable-history publication
                    // there is no await, so cancellation cannot strand capacity
                    // without an owner.
                    let config = &selected_endpoint.config;
                    let (id, host, user, identity_file, declared_os) = (
                        config.id.clone(),
                        config.host.clone(),
                        config.user.clone(),
                        config.identity_file.clone(),
                        rch_common::declared_os(&config.tags),
                    );

                    let command = request
                        .command
                        .clone()
                        .unwrap_or_else(|| "<unknown>".to_string());

                    let disk_budget = ctx
                        .worker_selector
                        .build_disk_budget_for_endpoint(request, &selected_endpoint);
                    let disk = crate::disk_pressure::DiskHeadroomAdmission {
                        requested_gib: disk_budget.map_or(0, |budget| {
                            u32::try_from(
                                budget
                                    .max_growth_bytes
                                    .div_ceil(rch_common::BuildDiskBudget::GIB),
                            )
                            .unwrap_or(u32::MAX)
                        }),
                        floor_gib: disk_budget.map_or(0, |budget| {
                            budget
                                .min_free_bytes
                                .div_ceil(rch_common::BuildDiskBudget::GIB)
                        }),
                        capacity: slot_admission.disk_capacity,
                        warm_policy: disk_budget.and_then(|budget| budget.warm_policy),
                    };

                    let admission = ctx.history.try_start_active_build_in_lanes(
                        request.project.clone(),
                        id.as_str().to_string(),
                        command.clone(),
                        request.hook_pid.unwrap_or(0),
                        local_wrapper_id.clone(),
                        reserve_slots,
                        rch_common::BuildLocation::Remote,
                        waiter,
                        disk,
                        Some(selected_endpoint.clone()),
                        Some(source_topology.clone()),
                        ctx.pool.project_lanes(id.as_str()),
                    );
                    let state = match admission {
                        Ok(ActiveBuildAdmission::Admitted(state)) => *state,
                        Ok(
                            refusal @ (ActiveBuildAdmission::Rejected
                            | ActiveBuildAdmission::DiskHeadroomRejected(_)
                            | ActiveBuildAdmission::HeldForOlderWaiter
                            | ActiveBuildAdmission::SourceFenceChanged),
                        ) => {
                            drop(circuit_permit);
                            worker.release_slots(reserve_slots).await;
                            if local_wrapper_id
                                .as_deref()
                                .is_some_and(|id| ctx.history.wrapper_cancelled(id))
                            {
                                return Ok(cancelled_selection());
                            }
                            if ctx.history.ownership_failed() {
                                anyhow::bail!(
                                    "durable ownership uncertain; admission closed until restart"
                                );
                            }
                            anyhow::ensure!(
                                waiter.is_none_or(|claim| ctx.history.owns_queued_waiter(claim)),
                                "queued waiter no longer owns admission"
                            );
                            anyhow::ensure!(
                                waiter.is_some()
                                    || !local_wrapper_id
                                        .as_deref()
                                        .is_some_and(|id| ctx.history.has_queued_wrapper(id)),
                                "wrapper already owns a queued selection"
                            );
                            if let ActiveBuildAdmission::DiskHeadroomRejected(reason) = refusal {
                                // A concurrent release, reservation or probe changed
                                // the final disk verdict. Re-evaluate the same allow-set
                                // so stale capacity can refresh, contention can queue,
                                // and a real shortage still returns its disk diagnostic.
                                debug!(worker = %id, %reason, reservation_attempts, "Rechecking disk admission");
                                classify_disk_refusal_only = reservation_attempts >= MAX_ATTEMPTS;
                            } else if matches!(refusal, ActiveBuildAdmission::SourceFenceChanged) {
                                if reservation_attempts >= MAX_ATTEMPTS {
                                    return Ok(SelectionResponse {
                                        worker: None,
                                        reason: SelectionReason::AllWorkersBusy,
                                        build_id: None,
                                        diagnostics: None,
                                    });
                                }
                                // A concurrent completion may already have
                                // retired its source. Reconcile outside history
                                // locks before deciding whether to exclude it,
                                // preserving unrelated reservation/queue refusals.
                                project_holds = project_exclusions(ctx, &request.project);
                                excluded_worker_ids.extend(project_holds.keys().cloned());
                            } else {
                                if matches!(refusal, ActiveBuildAdmission::HeldForOlderWaiter) {
                                    steered_off_hold = true;
                                }
                                excluded_worker_ids.insert(id.as_str().to_string());
                            }
                            continue;
                        }
                        Err(error) => {
                            // Durable publication may have reached storage.
                            // Capacity stays fenced for restart recovery; hand
                            // its probe to normal circuit outcome accounting.
                            circuit_permit.commit();
                            return Err(error.into());
                        }
                    };
                    // No await separates slot accounting, durable ownership,
                    // and transferring the circuit probe to this operation.
                    circuit_permit.commit();
                    let build_id = Some(state.id);
                    if !cfg!(test) {
                        metrics::inc_active_builds("remote");
                    }
                    ctx.events.emit(
                        "build_started",
                        &serde_json::json!({
                            "build_id": state.id, "project_id": request.project.clone(),
                            "worker_id": id.as_str(), "command": command,
                            "local_wrapper_id": local_wrapper_id.clone(), "slots": reserve_slots,
                        }),
                    );

                    let slots_available = worker.available_slots().await;
                    let speed_score = worker.get_speed_score();

                    if request.command_priority != CommandPriority::Normal {
                        ctx.events.emit(
                            "priority_hint",
                            &serde_json::json!({
                                "project": request.project.clone(),
                                "worker_id": id.as_str(),
                                "priority": request.command_priority.to_string(),
                                "estimated_cores": request.estimated_cores,
                                "command": request.command.clone(),
                            }),
                        );
                    }

                    return Ok(SelectionResponse {
                        worker: Some(SelectedWorker {
                            id,
                            host,
                            user,
                            identity_file,
                            remote_base: selected_endpoint.config.remote_base.clone(),
                            slots_available,
                            reserved_slots: Some(state.slots),
                            speed_score,
                            declared_os,
                            project_lane: state.project_lane,
                            disk_budget: if state.disk_headroom_gib != 0 {
                                Some(rch_common::BuildDiskBudget {
                                    max_growth_bytes: u64::from(state.disk_headroom_gib)
                                        * rch_common::BuildDiskBudget::GIB,
                                    min_free_bytes: state
                                        .disk_floor_gib
                                        .saturating_mul(rch_common::BuildDiskBudget::GIB),
                                    warm_policy: state.disk_warm_policy,
                                })
                            } else if state.recovered {
                                // Legacy live rows are charged a cold allowance by
                                // history, and replay must enforce the same charge.
                                Some(rch_common::BuildDiskBudget {
                                    max_growth_bytes: u64::from(
                                        rch_common::BuildDiskBudget::growth_budget_gib(f64::from(
                                            rch_common::BuildDiskBudget::cold_growth_gib(
                                                &state.command,
                                            )
                                            .unwrap_or(16),
                                        )),
                                    ) * rch_common::BuildDiskBudget::GIB,
                                    min_free_bytes: disk_budget
                                        .map_or(0, |budget| budget.min_free_bytes),
                                    warm_policy: None,
                                })
                            } else {
                                None
                            },
                        }),
                        reason: selection_reason,
                        build_id,
                        diagnostics: selection_diagnostics,
                    });
                }

                warn!(
                    "Failed to reserve {} slots on {} (race condition), attempt {}/{}",
                    reserve_slots, selected_worker_id, reservation_attempts, MAX_ATTEMPTS
                );

                if reservation_attempts >= MAX_ATTEMPTS {
                    // Give up after max attempts.
                    return Ok(SelectionResponse {
                        worker: None,
                        reason: SelectionReason::AllWorkersBusy,
                        build_id: None,
                        diagnostics: None,
                    });
                }
                // The next selection sees current capacity and runtime evidence.
            }
        }
        .await;
        drop(admission);
        response
    }

    let mut queue_candidates = std::collections::HashSet::new();
    let initial = if resumed.is_some() {
        SelectionResponse {
            worker: None,
            reason: SelectionReason::AllWorkersBusy,
            build_id: None,
            diagnostics: None,
        }
    } else {
        attempt_select_and_reserve(
            ctx,
            &request,
            default_job_cores,
            local_wrapper_id.clone(),
            None,
            &mut queue_candidates,
            convergence_scope,
        )
        .await?
    };
    if initial.worker.is_some()
        || !wait_for_worker
        || initial.reason != SelectionReason::AllWorkersBusy
    {
        return Ok((initial, None));
    }

    // All workers are busy. If the hook opted into waiting, enqueue and wait.
    let hook_pid = request.hook_pid.unwrap_or(0);
    let command = request
        .command
        .clone()
        .unwrap_or_else(|| "<unknown>".to_string());

    let effective_queue_timeout_secs =
        queue_wait_secs(request.job_mode, wait, ctx.queue_timeout_secs);
    let selection_digest =
        queue_selection_digest_with_convergence(&request, wait, convergence_scope)?;
    recover_restart_admission(ctx).await;
    let admission = ctx.admission_barrier.read().await;
    if admission.is_closed() || ctx.history.ownership_failed() {
        anyhow::ensure!(
            !resume_queued,
            "queued resume blocked by restart admission barrier"
        );
        return Ok((
            SelectionResponse {
                worker: None,
                reason: SelectionReason::SelectionError(
                    "restart_admission_barrier_active".to_string(),
                ),
                build_id: None,
                diagnostics: None,
            },
            None,
        ));
    }
    let queued_result = resumed.or_else(|| {
        ctx.history.enqueue_selection_build(
            request.project.clone(),
            command.clone(),
            hook_pid,
            request.estimated_cores,
            local_wrapper_id.clone(),
            QueueSelectionContract {
                digest: selection_digest,
                timeout_secs: effective_queue_timeout_secs,
            },
        )
    });
    drop(admission);
    let Some((queued, waiter)) = queued_result else {
        if ctx.history.ownership_failed() {
            anyhow::bail!("durable ownership uncertain; queue admission closed until restart");
        }
        if local_wrapper_id
            .as_deref()
            .is_some_and(|id| ctx.history.wrapper_cancelled(id))
        {
            return Ok((cancelled_selection(), None));
        }
        anyhow::ensure!(
            !local_wrapper_id
                .as_deref()
                .is_some_and(|id| ctx.history.has_queued_wrapper(id)),
            "wrapper already owns a queued selection"
        );
        // Queue full - fall back to the normal busy response.
        return Ok((initial, Some("queue_full")));
    };

    if !resume_queued {
        rch_telemetry::remediation::record_admission(
            rch_telemetry::remediation::AdmissionDecision::Queued,
            "all_workers_busy",
        );
    }
    let _queue_wait_stamp = queue_obs.map(|obs| {
        obs.queued = true;
        obs.queue_depth = u32::try_from(ctx.history.queue_depth()).unwrap_or(u32::MAX);
        QueueWaitStamp {
            obs,
            queued_at: queued.queued_at_mono,
        }
    });
    ctx.history.update_queue_estimates();
    if !cfg!(test) {
        metrics::set_build_queue_depth(ctx.history.queue_depth());
    }
    ctx.events.emit(
        if resume_queued {
            "build_queue_resumed"
        } else {
            "build_queued"
        },
        &serde_json::json!({
            "queue_id": queued.id,
            "project_id": queued.project_id,
            "command": queued.command,
            "queued_at": queued.queued_at,
            "position": ctx.history.queue_position(queued.id),
            "slots_needed": queued.slots_needed,
        }),
    );

    const QUEUE_POLL_INTERVAL: Duration = Duration::from_secs(1);
    let queue_timeout = Duration::from_secs(
        queued
            .selection_contract
            .as_ref()
            .expect("selection queue has a contract")
            .timeout_secs
            .min(effective_queue_timeout_secs),
    );
    // Every exit from the wait, including errors and a dropped future,
    // releases a hold this waiter took.
    let _hold_release = QueueHoldRelease {
        history: &ctx.history,
        queue_id: queued.id,
    };

    loop {
        if local_wrapper_id
            .as_deref()
            .is_some_and(|id| ctx.history.wrapper_cancelled(id))
        {
            ctx.history
                .finish_queued_build(queued.id, local_wrapper_id.as_deref())?;
            ctx.history.update_queue_estimates();
            if !cfg!(test) {
                metrics::set_build_queue_depth(ctx.history.queue_depth());
            }
            rch_telemetry::remediation::observe_queue_wait(
                queued.queued_at_mono.elapsed().as_secs_f64(),
            );
            rch_telemetry::remediation::record_queue_outcome(
                &rch_common::queue_contract::QueueContractOutcome::CancelledBeforeStart,
            );
            return Ok((cancelled_selection(), None));
        }
        // Check if the queue wait has timed out
        if queued.queued_at_mono.elapsed() > queue_timeout {
            if ctx
                .history
                .finish_queued_build(queued.id, local_wrapper_id.as_deref())?
            {
                rch_telemetry::remediation::observe_queue_wait(
                    queued.queued_at_mono.elapsed().as_secs_f64(),
                );
                rch_telemetry::remediation::record_queue_outcome(
                    &rch_common::queue_contract::QueueContractOutcome::CancelledBeforeStart,
                );
                return Ok((cancelled_selection(), None));
            }
            ctx.history.update_queue_estimates();
            if !cfg!(test) {
                metrics::set_build_queue_depth(ctx.history.queue_depth());
                metrics::inc_local_fallback_queue_timeout();
            }
            rch_telemetry::remediation::observe_queue_wait(
                queued.queued_at_mono.elapsed().as_secs_f64(),
            );
            rch_telemetry::remediation::record_queue_outcome(
                &rch_common::queue_contract::QueueContractOutcome::TimedOutQueued,
            );
            ctx.events.emit(
                "build_queue_removed",
                &serde_json::json!({
                    "queue_id": queued.id,
                    "project_id": queued.project_id,
                    "reason": "timeout",
                    "waited_secs": queued.queued_at_mono.elapsed().as_secs(),
                }),
            );
            warn!(
                "Queue timeout after {}s for project {}, falling back to local",
                queued.queued_at_mono.elapsed().as_secs(),
                queued.project_id
            );
            return Ok((
                SelectionResponse {
                    worker: None,
                    reason: SelectionReason::SelectionError("queue_timeout".to_string()),
                    build_id: None,
                    diagnostics: None,
                },
                None,
            ));
        }

        // If the hook process exited while waiting, drop the queued build to avoid leaking slots.
        if hook_pid > 0 && !is_process_alive(hook_pid) {
            if ctx
                .history
                .finish_queued_build(queued.id, local_wrapper_id.as_deref())?
            {
                rch_telemetry::remediation::observe_queue_wait(
                    queued.queued_at_mono.elapsed().as_secs_f64(),
                );
                rch_telemetry::remediation::record_queue_outcome(
                    &rch_common::queue_contract::QueueContractOutcome::CancelledBeforeStart,
                );
                return Ok((cancelled_selection(), None));
            }
            ctx.history.update_queue_estimates();
            if !cfg!(test) {
                metrics::set_build_queue_depth(ctx.history.queue_depth());
            }
            rch_telemetry::remediation::observe_queue_wait(
                queued.queued_at_mono.elapsed().as_secs_f64(),
            );
            rch_telemetry::remediation::record_queue_outcome(
                &rch_common::queue_contract::QueueContractOutcome::FailedBeforeAdmission {
                    reason: "hook_exited".to_string(),
                },
            );
            ctx.events.emit(
                "build_queue_removed",
                &serde_json::json!({
                    "queue_id": queued.id,
                    "project_id": queued.project_id,
                    "reason": "hook_exited",
                }),
            );
            return Ok((
                SelectionResponse {
                    worker: None,
                    reason: SelectionReason::SelectionError("hook_exited".to_string()),
                    build_id: None,
                    diagnostics: None,
                },
                None,
            ));
        }

        anyhow::ensure!(
            ctx.history.owns_queued_waiter(&waiter),
            "queued waiter ownership lost"
        );
        let response = attempt_select_and_reserve(
            ctx,
            &request,
            default_job_cores,
            local_wrapper_id.clone(),
            Some(&waiter),
            &mut queue_candidates,
            convergence_scope,
        )
        .await?;
        if response.worker.is_some() {
            let _ = ctx.history.remove_queued_build(queued.id);
            ctx.history.update_queue_estimates();
            if !cfg!(test) {
                metrics::set_build_queue_depth(ctx.history.queue_depth());
            }
            rch_telemetry::remediation::observe_queue_wait(
                queued.queued_at_mono.elapsed().as_secs_f64(),
            );
            rch_telemetry::remediation::record_queue_outcome(
                &rch_common::queue_contract::QueueContractOutcome::WaitingStreamed,
            );
            return Ok((response, None));
        }

        // If conditions changed (e.g., all circuits open), stop waiting and fail-open.
        if response.reason != SelectionReason::AllWorkersBusy {
            if ctx
                .history
                .finish_queued_build(queued.id, local_wrapper_id.as_deref())?
            {
                rch_telemetry::remediation::observe_queue_wait(
                    queued.queued_at_mono.elapsed().as_secs_f64(),
                );
                rch_telemetry::remediation::record_queue_outcome(
                    &rch_common::queue_contract::QueueContractOutcome::CancelledBeforeStart,
                );
                return Ok((cancelled_selection(), None));
            }
            ctx.history.update_queue_estimates();
            if !cfg!(test) {
                metrics::set_build_queue_depth(ctx.history.queue_depth());
            }
            rch_telemetry::remediation::observe_queue_wait(
                queued.queued_at_mono.elapsed().as_secs_f64(),
            );
            rch_telemetry::remediation::record_queue_outcome(
                &rch_common::queue_contract::QueueContractOutcome::FailedBeforeAdmission {
                    reason: response.reason.to_string(),
                },
            );
            ctx.events.emit(
                "build_queue_removed",
                &serde_json::json!({
                    "queue_id": queued.id,
                    "project_id": queued.project_id,
                    "reason": response.reason.to_string(),
                }),
            );
            return Ok((response, None));
        }

        if request.job_mode && queued.queued_at_mono.elapsed() >= QUEUE_HOLD_AFTER {
            let current = ctx.history.queue_hold_of(queued.id);
            match response.diagnostics.as_ref().and_then(|diagnostics| {
                queue_hold_candidate(diagnostics, &queue_candidates, current.as_deref())
            }) {
                Some(worker_id) => {
                    if ctx.history.claim_queue_hold(
                        queued.id,
                        queued.queued_at_mono,
                        worker_id.clone(),
                    ) {
                        info!(
                            queue_id = queued.id,
                            project = %queued.project_id,
                            worker = %worker_id,
                            slots = queued.slots_needed,
                            waited_secs = queued.queued_at_mono.elapsed().as_secs(),
                            "Queue hold: draining worker resources for a starving job"
                        );
                    }
                }
                None => ctx.history.release_queue_hold(queued.id),
            }
        }

        tokio::time::sleep(QUEUE_POLL_INTERVAL).await;
    }
}

/// Generous upper bound for a client's explicit extended queue wait.
const JOB_QUEUE_WAIT_CEILING_SECS: u64 = 24 * 3600;

/// This is part of the persisted queue identity. Standard must serialize as
/// the original optional number so pre-upgrade waiters can still reattach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum QueueWait {
    Standard(Option<u64>),
    Batch { batch_wait_secs: u64 },
}

impl From<Option<u64>> for QueueWait {
    fn from(value: Option<u64>) -> Self {
        Self::Standard(value)
    }
}

fn queue_wait_secs(job_mode: bool, wait: impl Into<QueueWait>, daemon_secs: u64) -> u64 {
    let client_secs = match wait.into() {
        QueueWait::Batch { batch_wait_secs } => {
            return batch_wait_secs.min(JOB_QUEUE_WAIT_CEILING_SECS);
        }
        QueueWait::Standard(client_secs) => client_secs,
    };
    let daemon_secs = daemon_secs.max(1);
    let cap = if job_mode {
        daemon_secs.max(JOB_QUEUE_WAIT_CEILING_SECS)
    } else {
        daemon_secs
    };
    client_secs
        .filter(|secs| *secs > 0)
        .map_or(daemon_secs, |secs| secs.min(cap))
}
/// How long a job waits before it may hold CPU or disk capacity (bd-decdd).
const QUEUE_HOLD_AFTER: Duration = Duration::from_secs(120);

struct QueueHoldRelease<'a> {
    history: &'a BuildHistory,
    queue_id: u64,
}

impl Drop for QueueHoldRelease<'_> {
    fn drop(&mut self) {
        self.history.release_queue_hold(self.queue_id);
    }
}

/// Hold only a worker that this selection round checked for suitability.
/// Multi-slot jobs can drain CPU capacity; disk contention also qualifies
/// single-slot jobs. An undersized worker needs only one released slot for
/// degraded admission, but never takes a hold away from a full-size candidate.
/// Keep an existing hold across the required post-completion capacity probe,
/// but never start a new hold from stale capacity alone.
fn queue_hold_candidate(
    diagnostics: &rch_common::SelectionDiagnostics,
    queue_candidates: &std::collections::HashSet<String>,
    current: Option<&str>,
) -> Option<String> {
    let can_hold = |worker: &rch_common::WorkerSelectionDiagnostic| {
        queue_candidates.contains(worker.worker_id.as_str())
            && worker.total_slots > 0
            && worker.reason_codes.len() == 1
            && match worker.reason_codes[0].as_str() {
                "slots.insufficient" => {
                    worker.total_slots >= diagnostics.estimated_cores
                        && diagnostics.estimated_cores > 1
                }
                "slots.request_exceeds_capacity" => {
                    worker.total_slots < diagnostics.estimated_cores && worker.available_slots == 0
                }
                "disk_headroom_reserved" => true,
                "disk_headroom_awaiting_probe" => current == Some(worker.worker_id.as_str()),
                _ => false,
            }
    };
    // Selection waits for a suitable full-size worker before using degraded
    // capacity. Holding a smaller worker while that candidate remains busy
    // cannot advance this request and would only starve younger work.
    let has_full_size_waiter = diagnostics.workers.iter().any(|worker| {
        queue_candidates.contains(worker.worker_id.as_str())
            && worker.total_slots >= diagnostics.estimated_cores
    });
    let candidates = diagnostics.workers.iter().filter(|worker| {
        can_hold(worker)
            && (!has_full_size_waiter || worker.total_slots >= diagnostics.estimated_cores)
    });
    let mut best: Option<&rch_common::WorkerSelectionDiagnostic> = None;
    for worker in candidates {
        if current == Some(worker.worker_id.as_str()) {
            return current.map(str::to_string);
        }
        let rank = |w: &rch_common::WorkerSelectionDiagnostic| {
            (
                w.available_slots,
                w.total_slots,
                std::cmp::Reverse(w.worker_id.as_str().to_string()),
            )
        };
        if best.is_none_or(|b| rank(worker) > rank(b)) {
            best = Some(worker);
        }
    }
    best.map(|worker| worker.worker_id.as_str().to_string())
}

fn maintenance_wall_ms() -> u64 {
    u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0)
}

struct MaintenanceQuery {
    fence: MaintenanceFence,
    purpose: String,
    force: bool,
    owner_identity: Option<ProcessIdentity>,
}

fn parse_maintenance_query(query: &str) -> Result<MaintenanceQuery> {
    let mut values = std::collections::HashMap::new();
    for parameter in query.split('&').filter(|value| !value.is_empty()) {
        let (key, value) = parameter
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid maintenance parameter"))?;
        anyhow::ensure!(
            matches!(
                key,
                "daemon_incarnation" | "token" | "purpose" | "force" | "owner_identity"
            ),
            "unknown maintenance parameter: {key}"
        );
        anyhow::ensure!(
            values
                .insert(key, percent_unescape_query_value(value))
                .is_none(),
            "duplicate maintenance parameter: {key}"
        );
    }
    let daemon_incarnation = values
        .remove("daemon_incarnation")
        .ok_or_else(|| anyhow!("maintenance daemon_incarnation is required"))?;
    let token = values
        .remove("token")
        .ok_or_else(|| anyhow!("maintenance token is required"))?;
    for value in [&daemon_incarnation, &token] {
        anyhow::ensure!(
            Uuid::parse_str(value).is_ok_and(|uuid| uuid.to_string() == *value),
            "maintenance fences require canonical UUIDs"
        );
    }
    let purpose = values
        .remove("purpose")
        .unwrap_or_else(|| "maintenance".into());
    anyhow::ensure!(
        !purpose.is_empty() && purpose.len() <= 96 && !purpose.chars().any(char::is_control),
        "invalid maintenance purpose"
    );
    let force = match values.remove("force").as_deref() {
        None | Some("false" | "0") => false,
        Some("true" | "1") => true,
        _ => return Err(anyhow!("invalid maintenance force flag")),
    };
    let owner_identity = values
        .remove("owner_identity")
        .map(|record| {
            ProcessIdentity::from_record(&record)
                .filter(|identity| identity.to_record().as_deref() == Some(record.as_str()))
                .ok_or_else(|| {
                    anyhow!("maintenance owner_identity must be a canonical process birth record")
                })
        })
        .transpose()?;
    Ok(MaintenanceQuery {
        fence: MaintenanceFence {
            daemon_incarnation,
            token,
        },
        purpose,
        force,
        owner_identity,
    })
}

/// Invoked by worker admission, operator status, and an independent ticker.
/// Taking the write lock fences recovery against any selection still reserving
/// durable work, and against shutdown's final ownership/quiescence check.
pub(crate) async fn recover_restart_admission(ctx: &DaemonContext) {
    // Selection holds a shared guard through probing and durable reservation.
    // An unconditional writer here makes an unrelated worker's slow SSH probe
    // block every new selector, including each retry from the durable queue.
    if !ctx.admission_barrier.read().await.needs_recovery_check() {
        return;
    }
    let mut admission = ctx.admission_barrier.write().await;
    admission.recover(Instant::now(), maintenance_wall_ms());
    let events = admission.take_events();
    drop(admission);
    for event in events {
        event.emit();
    }
}

/// Retire explicitly released client evidence even when no operator asks for
/// restart readiness. Cleanup has its own single-flight budget: a stuck fsync
/// or payload read must not reserve the permit needed for read-only admission.
pub(crate) fn start_client_lease_maintenance(ctx: DaemonContext) -> tokio::task::JoinHandle<()> {
    tokio::spawn(maintain_client_leases(
        ctx,
        Duration::from_secs(60),
        Arc::new(ClientLeaseMaintenance::default()),
    ))
}

async fn maintain_client_leases(
    ctx: DaemonContext,
    interval: Duration,
    maintenance: Arc<ClientLeaseMaintenance>,
) {
    // Run once at startup, then skip missed ticks rather than catching up with
    // repeated full censuses after a stalled filesystem or suspended daemon.
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        // Do not start optional work during restart/shutdown. An already
        // running cleanup may finish under its gates without blocking census.
        if ctx.admission_barrier.read().await.is_closed() {
            continue;
        }
        if let Err(error) =
            bounded_client_lease_maintenance(&ctx, maintenance.clone(), |_| Ok(())).await
        {
            debug!(%error, "Client lease maintenance deferred; retaining evidence");
        }
    }
}

async fn bounded_client_lease_scan(ctx: &DaemonContext) -> Result<Vec<String>> {
    // Retain the permit inside the blocking task even if a caller times out.
    // A stuck filesystem therefore cannot create an unbounded pile of scans.
    // A timed-out census keeps settling verdicts into the shared cache, so a
    // first census over a large history completes over several polls.
    let lease_dir = ctx.client_lease_dir.clone();
    let census = ctx.client_lease_census.clone();
    let socket = std::path::PathBuf::from(&ctx.socket_path);
    run_reported_client_lease_scan(
        ctx.client_lease_scans.clone(),
        Some(census.clone()),
        Duration::from_secs(3),
        move |progress| {
            inspect_client_leases(
                &lease_dir,
                &socket,
                ClientLeaseScanMode::Admission,
                &census,
                progress,
                |_| Ok(()),
            )
        },
    )
    .await
}

async fn bounded_client_lease_maintenance(
    ctx: &DaemonContext,
    maintenance: Arc<ClientLeaseMaintenance>,
    before_reap: impl FnMut(&std::path::Path) -> Result<()> + Send + 'static,
) -> Result<Vec<String>> {
    let lease_dir = ctx.client_lease_dir.clone();
    let census = ctx.client_lease_census.clone();
    let socket = std::path::PathBuf::from(&ctx.socket_path);
    run_bounded_client_lease_scan(
        maintenance.scans.clone(),
        Duration::from_secs(3),
        move |progress| {
            inspect_client_leases(
                &lease_dir,
                &socket,
                ClientLeaseScanMode::Maintenance(maintenance),
                &census,
                progress,
                before_reap,
            )
        },
    )
    .await
}

async fn run_bounded_client_lease_scan(
    scans: std::sync::Arc<tokio::sync::Semaphore>,
    timeout: Duration,
    scan: impl FnOnce(&ClientLeaseScanProgress) -> Result<Vec<String>> + Send + 'static,
) -> Result<Vec<String>> {
    run_reported_client_lease_scan(scans, None, timeout, scan).await
}

/// `in_flight` publishes this census's progress while it holds the permit, so
/// a caller refused as "already in progress" can tell a slow scan from a stuck one.
async fn run_reported_client_lease_scan(
    scans: std::sync::Arc<tokio::sync::Semaphore>,
    in_flight: Option<Arc<ClientLeaseCensus>>,
    timeout: Duration,
    scan: impl FnOnce(&ClientLeaseScanProgress) -> Result<Vec<String>> + Send + 'static,
) -> Result<Vec<String>> {
    let Ok(permit) = scans.try_acquire_owned() else {
        let running = in_flight.as_ref().and_then(|census| census.in_flight());
        return Err(match running {
            Some(progress) => anyhow!(
                "client lease scan already in progress: {}",
                progress.describe()
            ),
            None => anyhow!("client lease scan already in progress"),
        });
    };
    let progress = std::sync::Arc::new(ClientLeaseScanProgress::default());
    let task_progress = progress.clone();
    if let Some(census) = &in_flight {
        census.set_in_flight(Some(progress.clone()));
    }
    tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let result = scan(&task_progress);
            // Clear before the permit is released; the next holder sets its own.
            if let Some(census) = &in_flight {
                census.set_in_flight(None);
            }
            result
        }),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "client lease scan timed out: {}; quiescence is unknown. Preview safe reclamation with `rch jobs prune --older-than 1h`",
            progress.describe()
        )
    })?
    .map_err(|error| anyhow!("client lease scan task failed: {error}"))?
}

async fn admission_response(
    ctx: &DaemonContext,
    admission: &mut RestartAdmissionState,
    include_leases: bool,
) -> RestartAdmissionResponse {
    let scan = if include_leases {
        bounded_client_lease_scan(ctx).await
    } else {
        Ok(Vec::new())
    };
    // The scan can outlive the operator or its deadline. Never return a stale
    // successful acquisition after recovery has invalidated its fence.
    admission.recover(Instant::now(), maintenance_wall_ms());
    let mut response = admission.snapshot(Instant::now(), ctx.history.ownership_failure_reason());
    // A build whose wrapper exited here long ago has nobody to interrupt,
    // and its durable ownership survives the restart. Waiting on it made
    // every drain (and the nightly update's restart) wait forever.
    let now = Instant::now();
    let (orphaned, active): (Vec<_>, Vec<_>) = ctx
        .history
        .active_builds()
        .into_iter()
        .partition(|build| crate::cancellation::is_orphaned_build(build, now));
    response.active_build_ids = active.into_iter().map(|build| build.id).collect();
    response.orphaned_build_ids = orphaned.into_iter().map(|build| build.id).collect();
    response.queued_build_ids = ctx
        .history
        .queued_builds()
        .into_iter()
        .map(|build| build.id)
        .collect();
    match scan {
        Ok(ids) => response.client_lease_ids = ids,
        Err(error) => response.client_lease_scan_error = Some(error.to_string()),
    }
    response.restart_permitted = include_leases
        && response.maintenance_closed
        && !response.shutdown_committed
        && !response.ownership_failed
        && response.active_build_ids.is_empty()
        && response.queued_build_ids.is_empty()
        && response.client_lease_ids.is_empty()
        && response.client_lease_scan_error.is_none();
    response
}

fn maintenance_failure(
    mut response: RestartAdmissionResponse,
    reason: &str,
) -> RestartAdmissionResponse {
    response.success = false;
    response.status = reason.into();
    response.restart_permitted = false;
    response.message = Some(format!(
        "Maintenance operation refused: {reason}. Inspect `rch daemon admission status --json`; only the current owner can release or stop the daemon, and abandoned operations recover after their deadline."
    ));
    response
}

async fn handle_restart_admission(
    ctx: &DaemonContext,
    fence: &MaintenanceFence,
    action: MaintenanceAction,
    connection_peer: Option<&MaintenancePeer>,
) -> RestartAdmissionResponse {
    let mut admission = ctx.admission_barrier.write().await;
    let response = async {
        admission.recover(Instant::now(), maintenance_wall_ms());
        // Verify the original connection identity under the lock, after any
        // request/lock wait. Do not recapture a replacement process as owner.
        let peer = connection_peer.and_then(MaintenancePeer::revalidate);
        let include_leases = matches!(
            action,
            MaintenanceAction::Acquire { .. } | MaintenanceAction::Renew
        );
        let releasing = matches!(
            action,
            MaintenanceAction::Release | MaintenanceAction::Recover
        );
        let (result, status) = match action {
            MaintenanceAction::Acquire {
                purpose,
                owner_identity,
            } => {
                let result = peer
                    .ok_or("maintenance_peer_identity_unknown")
                    .and_then(|peer| peer.validate_acquisition_identity(&owner_identity))
                    .and_then(|()| {
                        admission.acquire(
                            fence,
                            peer,
                            purpose,
                            Instant::now(),
                            maintenance_wall_ms(),
                        )
                    });
                (result, "acquired")
            }
            MaintenanceAction::Renew => (
                admission.renew(fence, peer, Instant::now(), maintenance_wall_ms()),
                "renewed",
            ),
            MaintenanceAction::Release => (admission.release(fence, peer), "released"),
            MaintenanceAction::Recover => (admission.validate_recovery(fence), "recovered"),
        };
        let mut response =
            admission_response(ctx, &mut admission, include_leases && result.is_ok()).await;
        if let Err(reason) = result {
            return maintenance_failure(response, reason);
        }
        if releasing && response.admission_closed {
            return maintenance_failure(response, "ownership_failed");
        }
        if !releasing
            && admission
                .validate_owner(fence, connection_peer.and_then(MaintenancePeer::revalidate))
                .is_err()
        {
            return maintenance_failure(response, "maintenance_ownership_lost");
        }
        response.status = status.into();
        response
    }
    .await;
    let events = admission.take_events();
    drop(admission);
    for event in events {
        event.emit();
    }
    response
}

async fn handle_shutdown(
    ctx: &DaemonContext,
    fence: &MaintenanceFence,
    force: bool,
    connection_peer: Option<&MaintenancePeer>,
    shutdown_tx: &tokio::sync::mpsc::Sender<()>,
) -> RestartAdmissionResponse {
    let mut admission = ctx.admission_barrier.write().await;
    let response = async {
        admission.recover(Instant::now(), maintenance_wall_ms());
        if let Err(reason) =
            admission.validate_owner(fence, connection_peer.and_then(MaintenancePeer::revalidate))
        {
            return maintenance_failure(
                admission_response(ctx, &mut admission, false).await,
                reason,
            );
        }
        let response = admission_response(ctx, &mut admission, !force).await;
        if !force && !response.restart_permitted {
            return maintenance_failure(response, "shutdown_blocked");
        }
        // Revalidate after the filesystem scan, under the same lock that selection
        // needs. Expiry or owner death during the scan invalidates this operation.
        if let Err(reason) =
            admission.commit_shutdown(fence, connection_peer.and_then(MaintenancePeer::revalidate))
        {
            return maintenance_failure(response, reason);
        }
        match shutdown_tx.try_send(()) {
            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(())) => {
                // Arm before any logging or subsequent await. An output sink or
                // stalled runtime cannot strand a committed, closed barrier.
                crate::arm_shutdown_watchdog();
                let mut committed = admission_response(ctx, &mut admission, false).await;
                committed.status = "shutting_down".into();
                committed
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                admission.rollback_shutdown_send_failure();
                maintenance_failure(
                    admission_response(ctx, &mut admission, false).await,
                    "shutdown_delivery_failed",
                )
            }
        }
    }
    .await;
    let events = admission.take_events();
    drop(admission);
    for event in events {
        event.emit();
    }
    if response.shutdown_committed && response.success {
        info!(
            daemon_incarnation = %response.daemon_incarnation,
            token = %fence.token,
            deadline_secs = 30,
            "Committed daemon shutdown; admission remains closed until process exit, with a bounded process deadline"
        );
    }
    response
}

pub(crate) async fn restart_admission_snapshot(
    ctx: &DaemonContext,
    include_leases: bool,
) -> RestartAdmissionResponse {
    let mut admission = ctx.admission_barrier.write().await;
    admission.recover(Instant::now(), maintenance_wall_ms());
    let response = admission_response(ctx, &mut admission, include_leases).await;
    let events = admission.take_events();
    drop(admission);
    for event in events {
        event.emit();
    }
    response
}

/// Status may recover a dead/expired operator, but never another live operation.
async fn restart_admission_status(ctx: &DaemonContext) -> RestartAdmissionResponse {
    restart_admission_snapshot(ctx, true).await
}

struct ClientLeaseMaintenance {
    scans: Arc<tokio::sync::Semaphore>,
    // Scheduling only, never deletion authority. Keep it in the blocking
    // owner's state so progress survives a timed-out or cancelled caller.
    resume_after: Mutex<Option<std::ffi::OsString>>,
    // The same rotation over orphaned journal gates.
    gates_resume_after: Mutex<Option<String>>,
    orphaned_gate_retention: Duration,
}

impl Default for ClientLeaseMaintenance {
    fn default() -> Self {
        Self {
            scans: Arc::new(tokio::sync::Semaphore::new(1)),
            resume_after: Mutex::new(None),
            gates_resume_after: Mutex::new(None),
            orphaned_gate_retention: ORPHANED_GATE_RETENTION,
        }
    }
}

/// Restart-readiness verdicts that cannot change while their journal inode is
/// unchanged, shared by every census this daemon runs (bd-rjxo0).
///
/// Every rch writer publishes a journal by renaming a complete private
/// temporary over its name, so a published inode's bytes never change and
/// each new publication names a new inode. Enumerating the directory reports
/// every child's inode at no extra cost, while one stat per journal costs
/// about as much as reading it on a large, busy directory (55,886 journals on
/// a dispatcher at load ~95: 0.8 s to enumerate, 13-15 s to stat, 36 s to
/// read). A census therefore reopens only journals whose enumerated inode is
/// not the one a settled verdict was read from, so its cost follows live work
/// rather than history; a census that times out keeps settling verdicts, and
/// the next one resumes from them.
///
/// Only verdicts that stay non-blocking for fixed bytes are kept: a terminal,
/// acknowledged journal, which no writer moves out of that state, and an
/// unfinished journal whose heartbeat is stale and whose recorded process
/// identity is provably absent (that process cannot come back, and only it
/// writes fresh heartbeats). Blocking, unknown-owner, waiting, unreadable,
/// malformed and torn journals are reread by every census. A rewrite in place
/// that keeps the inode is not observed; no rch writer rewrites in place.
#[derive(Default)]
pub(crate) struct ClientLeaseCensus {
    settled: Mutex<SettledClientLeases>,
    /// The admission census holding the permit, for callers refused meanwhile.
    in_flight: Mutex<Option<Arc<ClientLeaseScanProgress>>>,
}

#[derive(Default)]
struct SettledClientLeases {
    /// Device and inode of the lease directory the verdicts were read from.
    directory: Option<(u64, u64)>,
    journals: std::collections::HashMap<std::ffi::OsString, SettledClientLease>,
}

#[derive(Clone, Copy)]
struct SettledClientLease {
    inode: u64,
    /// Age alone can make it a reap candidate, so maintenance still reads it.
    reclaimable: bool,
}

impl ClientLeaseCensus {
    fn settled(&self) -> std::sync::MutexGuard<'_, SettledClientLeases> {
        self.settled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn in_flight(&self) -> Option<Arc<ClientLeaseScanProgress>> {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn set_in_flight(&self, progress: Option<Arc<ClientLeaseScanProgress>>) {
        *self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = progress;
    }

    /// Bind the verdicts to the directory just enumerated and forget names it
    /// no longer holds. A different directory starts from nothing.
    fn retain_enumerated(
        &self,
        directory: (u64, u64),
        present: &std::collections::HashSet<&std::ffi::OsStr>,
    ) {
        let mut settled = self.settled();
        if settled.directory != Some(directory) {
            settled.journals.clear();
            settled.directory = Some(directory);
        }
        settled
            .journals
            .retain(|name, _| present.contains(name.as_os_str()));
    }

    /// Whether a census may skip this enumerated journal without reading it.
    fn reuse(
        &self,
        directory: (u64, u64),
        name: &std::ffi::OsStr,
        inode: u64,
        maintenance: bool,
    ) -> bool {
        let settled = self.settled();
        inode != 0
            && settled.directory == Some(directory)
            && settled.journals.get(name).is_some_and(|verdict| {
                verdict.inode == inode && !(maintenance && verdict.reclaimable)
            })
    }

    fn remember(&self, directory: (u64, u64), name: &std::ffi::OsStr, verdict: SettledClientLease) {
        let mut settled = self.settled();
        if verdict.inode != 0 && settled.directory == Some(directory) {
            settled.journals.insert(name.to_owned(), verdict);
        }
    }

    fn forget(&self, name: &std::ffi::OsStr) {
        self.settled().journals.remove(name);
    }
}

#[derive(Clone)]
enum ClientLeaseScanMode {
    Admission,
    Maintenance(Arc<ClientLeaseMaintenance>),
}

/// Progress is diagnostic only. A partial census never grants restart.
#[derive(Default)]
struct ClientLeaseScanProgress {
    entries: AtomicUsize,
    journals: AtomicUsize,
    inspected: AtomicUsize,
    /// Inspected journals settled by an unchanged inode, without a read.
    reused: AtomicUsize,
    enumeration_complete: AtomicBool,
}

impl ClientLeaseScanProgress {
    fn describe(&self) -> String {
        let enumeration_complete = self.enumeration_complete.load(Ordering::Acquire);
        format!(
            "inspected {} of {} lease journals among {} directory entries{} ({} settled without a read)",
            self.inspected.load(Ordering::Relaxed),
            self.journals.load(Ordering::Relaxed),
            self.entries.load(Ordering::Relaxed),
            if enumeration_complete {
                ""
            } else {
                " discovered so far (enumeration incomplete)"
            },
            self.reused.load(Ordering::Relaxed),
        )
    }
}

const CLIENT_LEASE_CLEANUP_JOBS: usize = 64;

/// Orphaned journal gates one maintenance pass may try to remove.
const CLIENT_LEASE_ORPHAN_GATES: usize = 1024;

/// Readiness never spends its deadline on optional history cleanup. A malformed
/// journal still fails closed, including after a large nonblocking prefix.
#[cfg(test)]
fn scan_client_leases(lease_dir: &std::path::Path) -> Result<Vec<String>> {
    inspect_client_leases(
        lease_dir,
        std::path::Path::new("/tmp/test.sock"),
        ClientLeaseScanMode::Admission,
        &ClientLeaseCensus::default(),
        &ClientLeaseScanProgress::default(),
        |_| Ok(()),
    )
}

#[cfg(test)]
fn reap_client_leases(lease_dir: &std::path::Path) -> Result<Vec<String>> {
    reap_client_leases_with(lease_dir, |_| Ok(()))
}

#[cfg(test)]
fn reap_client_leases_with(
    lease_dir: &std::path::Path,
    before_reap: impl FnMut(&std::path::Path) -> Result<()>,
) -> Result<Vec<String>> {
    inspect_client_leases(
        lease_dir,
        std::path::Path::new("/tmp/test.sock"),
        ClientLeaseScanMode::Maintenance(Arc::new(ClientLeaseMaintenance::default())),
        &ClientLeaseCensus::default(),
        &ClientLeaseScanProgress::default(),
        before_reap,
    )
}

fn inspect_client_leases(
    lease_dir: &std::path::Path,
    socket: &std::path::Path,
    mode: ClientLeaseScanMode,
    census: &ClientLeaseCensus,
    progress: &ClientLeaseScanProgress,
    mut before_reap: impl FnMut(&std::path::Path) -> Result<()>,
) -> Result<Vec<String>> {
    let directory = match JobLeaseDirectory::open_if_exists(lease_dir) {
        Ok(Some(directory)) => directory,
        Ok(None) => return Ok(Vec::new()),
        Err(error) => return Err(anyhow!("cannot inspect {}: {error:#}", lease_dir.display())),
    };
    let maintenance = match &mode {
        ClientLeaseScanMode::Admission => None,
        ClientLeaseScanMode::Maintenance(maintenance) => Some(maintenance),
    };
    let entries = directory.entries_with_inodes()?;
    let mut journals = Vec::new();
    let mut gates = Vec::new();
    // Enumerate once before opening journals, so slow reads can name both the
    // complete directory size and the journal progress in a timeout. Sidecars
    // and persistent gates count toward directory size; only maintenance ever
    // opens a gate, and only one whose journal is gone.
    for entry in entries {
        let (name, inode) =
            entry.map_err(|error| anyhow!("cannot enumerate {}: {error}", lease_dir.display()))?;
        progress.entries.fetch_add(1, Ordering::Relaxed);
        if std::path::Path::new(&name)
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            journals.push((name, inode));
            progress.journals.fetch_add(1, Ordering::Relaxed);
        } else if maintenance.is_some() && name.as_encoded_bytes().ends_with(b".recovery.lock") {
            gates.push(name);
        }
    }
    directory.verify()?;
    progress.enumeration_complete.store(true, Ordering::Release);

    let census_directory = directory.identity()?;
    let present: std::collections::HashSet<&std::ffi::OsStr> =
        journals.iter().map(|(name, _)| name.as_os_str()).collect();
    census.retain_enumerated(census_directory, &present);
    // Gates of canonical journals that this enumeration did not see. Each is
    // checked again under its own lock before anything is removed.
    let orphaned_gates: Vec<String> = gates
        .iter()
        .filter_map(|gate| {
            let wrapper = gate.to_str()?.strip_suffix(".recovery.lock")?;
            let canonical = wrapper
                .strip_prefix(LOCAL_WRAPPER_ID_PREFIX)
                .is_some_and(|id| Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id));
            let journal = format!("{wrapper}.json");
            (canonical && !present.contains(std::ffi::OsStr::new(&journal))).then_some(journal)
        })
        .collect();
    drop(present);

    if let Some(maintenance) = maintenance {
        journals.sort();
        let resume_after = maintenance
            .resume_after
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(resume_after) = resume_after {
            let first = journals.partition_point(|(name, _)| name <= &resume_after);
            journals.rotate_left(first);
        }
    }

    let now_unix_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let mut blocked = Vec::new();
    // Every cleanup attempt, including a no-recipe journal, shares these
    // budgets. Exhaustion defers mutations, never the remaining census.
    let mut cleanup_jobs = CLIENT_LEASE_CLEANUP_JOBS;
    // A valid maximum-size payload must still fit alongside its bounded
    // journal. Keep independent quotas rather than silently excluding it.
    let mut cleanup_payload_bytes = rch_common::job_identity::JOB_CUSTODY_RELEASE_MAX_BYTES;
    let mut cleanup_journal_bytes = rch_common::job_identity::MAX_JOB_LEASE_JOURNAL_BYTES;
    for (name, inode) in journals {
        if census.reuse(census_directory, &name, inode, maintenance.is_some()) {
            progress.inspected.fetch_add(1, Ordering::Relaxed);
            progress.reused.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let path = lease_dir.join(&name);
        let (read_inode, bytes) = match directory.read_lease_bytes_with_inode(&name) {
            Ok(read) => read,
            Err(error) if lease_journal_not_found(&error) => {
                // A concurrent supported prune may remove a finished journal
                // after enumeration. The held parent must still be current;
                // a renamed/disappeared directory is not proof of quiescence.
                directory.verify()?;
                census.forget(&name);
                progress.inspected.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Err(error) if maintenance.is_some() => {
                directory.verify()?;
                census.forget(&name);
                progress.inspected.fetch_add(1, Ordering::Relaxed);
                debug!(path = %path.display(), error = %format!("{error:#}"), "Retaining unreadable lease; continuing optional maintenance");
                continue;
            }
            Err(error) => {
                return Err(anyhow!("cannot read {}: {error:#}", path.display()));
            }
        };
        progress.inspected.fetch_add(1, Ordering::Relaxed);
        if torn_legacy_lease(&path, &bytes) {
            census.forget(&name);
            continue;
        }
        let lease: DurableJobLease = match serde_json::from_slice(&bytes) {
            Ok(lease) => lease,
            Err(error) if maintenance.is_some() => {
                directory.verify()?;
                census.forget(&name);
                debug!(path = %path.display(), %error, "Retaining malformed lease; continuing optional maintenance");
                continue;
            }
            Err(error) => return Err(anyhow!("cannot parse {}: {error}", path.display())),
        };
        match lease.is_owned_by_daemon_socket(socket) {
            Ok(true) => {}
            Ok(false) => {
                // This user's other daemons share the journal directory.
                // Their live jobs neither fence our restart nor authorize
                // us to retire their terminal evidence.
                census.forget(&name);
                continue;
            }
            Err(error) if maintenance.is_some() => {
                census.forget(&name);
                debug!(path = %path.display(), %error, "Retaining lease with unverifiable daemon ownership");
                continue;
            }
            Err(error) => {
                return Err(anyhow!(
                    "cannot verify daemon ownership for {}: {error}",
                    path.display()
                ));
            }
        }
        let mut presence = None;
        if lease_blocks_restart(&lease, now_unix_ms, || {
            let observed = owner_presence(lease.wrapper_pid, lease.owner_identity().as_ref());
            presence = Some(observed);
            observed
        }) {
            census.forget(&name);
            blocked.push(lease.identity.local_wrapper_id);
            continue;
        }
        // Eligible once old enough: the time-independent half of reaping.
        let reclaimable = lease_reap_candidate(&path, &lease, lease.heartbeat_unix_ms, 0)
            && lease_bytes_fully_modeled(&bytes, &lease);
        // A heartbeat from a future clock stops counting as stale once the
        // clock reaches it, so only a heartbeat already in the past settles.
        let settled = (lease.state.is_terminal() && lease.terminal_acknowledged)
            || (presence == Some(OwnerPresence::Absent)
                && lease.owner_identity().is_some()
                && lease.heartbeat_unix_ms <= now_unix_ms);
        // The descriptor read must be the inode enumeration reported, or a
        // later census could not recognize these bytes from enumeration alone.
        if settled && read_inode == inode {
            census.remember(
                census_directory,
                &name,
                SettledClientLease { inode, reclaimable },
            );
        } else {
            census.forget(&name);
        }
        if let Some(maintenance) = maintenance
            && cleanup_jobs > 0
            && reclaimable
            && lease_reap_candidate(&path, &lease, now_unix_ms, LEASE_REAP_RETENTION_MS)
        {
            let payload_bytes = lease.custody_release.as_ref().map_or(0, |release| {
                release
                    .payloads
                    .iter()
                    .map(|payload| payload.bytes)
                    .sum::<u64>()
            });
            let journal_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            if payload_bytes > cleanup_payload_bytes || journal_bytes > cleanup_journal_bytes {
                // Resume at this candidate with fresh quotas next time. Taking
                // smaller later candidates indefinitely could starve this one.
                cleanup_jobs = 0;
                continue;
            }
            cleanup_jobs -= 1;
            cleanup_payload_bytes -= payload_bytes;
            cleanup_journal_bytes -= journal_bytes;
            // Advance before trying a gate: busy or unreadable gates consume
            // bounded work too, and cannot monopolize every future pass.
            *maintenance
                .resume_after
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(name.clone());
            let result = before_reap(&path).and_then(|()| {
                directory.verify()?;
                reap_client_lease(&directory, &path, &lease, &bytes, now_unix_ms)
            });
            match result {
                Ok(Some(wrapper)) => {
                    census.forget(&name);
                    blocked.push(wrapper);
                }
                Ok(None) => {}
                Err(error) => {
                    // Optional cleanup cannot make restart readiness fail.
                    // Changed/unknown evidence is retained for a later scan.
                    debug!(path = %path.display(), %error, "Client lease cleanup deferred; retaining evidence");
                }
            }
        }
    }
    if let Some(maintenance) = maintenance {
        reap_orphaned_gates(&directory, lease_dir, maintenance, orphaned_gates);
    }
    directory.verify()?;
    blocked.sort();
    Ok(blocked)
}

/// How long a journal gate must have existed before it may be removed once
/// its journal is gone. A wrapper publishes its journal right after creating
/// its gate; a journal is reaped only an hour after its final heartbeat.
const ORPHANED_GATE_RETENTION: Duration = Duration::from_millis(LEASE_REAP_RETENTION_MS);

/// Remove a bounded, rotating batch of old empty gates whose journal is gone
/// (mac-studio held 74,063 of them beside 55,884 journals). Each removal is
/// decided under the gate's own exclusive lock, bound to the inspected
/// directory; busy, young, nonempty or unsafe gates are kept.
fn reap_orphaned_gates(
    directory: &JobLeaseDirectory,
    lease_dir: &std::path::Path,
    maintenance: &ClientLeaseMaintenance,
    mut journals: Vec<String>,
) {
    // Acquisition opens the gate by path; never create gates in a directory
    // that replaced the one just inspected.
    if journals.is_empty() || directory.verify().is_err() {
        return;
    }
    journals.sort();
    let resume_after = maintenance
        .gates_resume_after
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(resume_after) = resume_after {
        let first = journals.partition_point(|name| *name <= resume_after);
        journals.rotate_left(first);
    }
    for journal in journals.into_iter().take(CLIENT_LEASE_ORPHAN_GATES) {
        let path = lease_dir.join(&journal);
        *maintenance
            .gates_resume_after
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(journal);
        let result = JobJournalGate::try_acquire(&path).and_then(|gate| {
            let Some(gate) = gate else {
                return Ok(false);
            };
            directory.verify_gate(&gate)?;
            gate.remove_orphaned_gate(maintenance.orphaned_gate_retention)
        });
        if let Err(error) = result {
            debug!(path = %path.display(), %error, "Orphaned journal gate retained");
        }
    }
}

fn lease_journal_not_found(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn reap_client_lease(
    directory: &JobLeaseDirectory,
    path: &std::path::Path,
    expected: &DurableJobLease,
    expected_bytes: &[u8],
    now_unix_ms: u64,
) -> Result<Option<String>> {
    // Writers and detached recovery own this same persistent gate. The first
    // read is only a candidate; reload before authorizing any mutation.
    let Some(gate) = JobJournalGate::try_acquire(path)? else {
        return Ok(None);
    };
    directory.verify_gate(&gate)?;
    let (snapshot, current_bytes) = match gate.read_snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) if lease_journal_not_found(&error) => {
            gate.verify()?;
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let current: DurableJobLease = serde_json::from_slice(&current_bytes)
        .with_context(|| format!("cannot reload {}", path.display()))?;
    if lease_blocks_restart(&current, now_unix_ms, || {
        owner_presence(current.wrapper_pid, current.owner_identity().as_ref())
    }) {
        return Ok(Some(current.identity.local_wrapper_id));
    }
    if current != *expected
        || current_bytes != expected_bytes
        || !lease_reap_candidate(path, &current, now_unix_ms, LEASE_REAP_RETENTION_MS)
        || !lease_bytes_fully_modeled(&current_bytes, &current)
    {
        return Ok(None);
    }
    if current.custody_release.is_some()
        && !gate.remove_released_payloads_if_unchanged(&snapshot, &current_bytes)?
    {
        return Ok(None);
    }
    // The exact released payload set precedes its index. Persistent gates,
    // predecessor snapshots, sources, staging and caller outputs stay intact.
    let _ = gate.remove_journal_if_unchanged(&snapshot, &current_bytes)?;
    Ok(None)
}

/// Wrappers before atomic journal publication created the file and then wrote
/// it, so ENOSPC or a crash in between left an empty journal. Once no writer can
/// still be filling it, it names no job and holds no recovery recipe, so it
/// cannot block a restart. Before this check, one such file made every scan
/// fail, which left restart readiness unknown for good. The file stays on disk.
fn torn_legacy_lease(path: &std::path::Path, bytes: &[u8]) -> bool {
    bytes.is_empty()
        && std::fs::symlink_metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| {
                age >= std::time::Duration::from_millis(DEAD_WRAPPER_HEARTBEAT_STALE_MS)
            })
}

/// How long an acknowledged terminal lease is kept after its last heartbeat
/// before the scan may reap its explicitly released evidence or no-recipe file.
/// Failed, archived, recovered and legacy evidence retains its existing policy.
const LEASE_REAP_RETENTION_MS: u64 = 60 * 60 * 1000;

/// Heartbeat age past which a lease whose wrapper owner is provably absent is
/// treated as abandoned for restart-admission purposes. Wrappers heartbeat
/// every few seconds while alive, so fifteen minutes of silence combined with
/// an absent owner is affirmative evidence the client is gone — not a pause.
const DEAD_WRAPPER_HEARTBEAT_STALE_MS: u64 = 15 * 60 * 1000;

/// Whether one durable client lease blocks the restart-admission barrier.
///
/// A lease only stops blocking on affirmative evidence: either the wrapper
/// acknowledged a terminal state, or the wrapper owner is provably absent
/// AND its heartbeat is stale past [`DEAD_WRAPPER_HEARTBEAT_STALE_MS`]. A
/// recycled PID or a previous boot proves that the recorded owner is absent;
/// the existence of an unrelated process does not keep its lease alive.
/// Fresh heartbeats, live owners, and uncertain ownership stay blocking.
/// Without the absent-wrapper arm, leases
/// orphaned by killed wrappers accumulate forever and permanently wedge
/// `rch daemon restart` (observed live 2026-08-09: ~450 dead `running` leases,
/// heartbeats days old, no restart possible).
///
/// `wrapper_presence` is a thunk so the durable identity probe only
/// runs for leases that already passed the cheap heartbeat-staleness filter.
/// A lease whose recovery recipe is not retired is the only authority that
/// can release its worker-side source claim (`rch jobs recover`). Reaping it
/// after its wrapper died stranded the claim forever and fenced every
/// overlapping build on that worker (bd-dmg2k: 69 such claims fleet-wide).
/// Worker source fencing applies to unretired recipes that name source roots,
/// a source pair, or a tree to retire. Journal custody has a separate, broader
/// retention predicate.
/// Workers this project must not be placed on: one running build per project
/// per worker, workers whose failed build's client lease still owns worker
/// source (their registry would refuse the same root, bd-jqhno), and workers
/// whose live checkout of the project refused a recent sync (bd-fbtws), and
/// workers where another owner recently kept the project's source (bd-p3kuz).
#[cfg(test)]
fn project_excluded_workers(
    ctx: &DaemonContext,
    project: &str,
) -> std::collections::HashSet<String> {
    project_exclusions(ctx, project).into_keys().collect()
}

/// Why selection skips a worker for one project. Selection only needs the
/// set; `rch diagnose` names the cause (GH #125).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProjectExclusion {
    /// Every project lane on the worker holds an active build of it.
    LanesFull,
    /// A failed build's client lease still owns the project's source there.
    SourceFenced(String),
    /// The worker's live checkout of the project refused a source sync.
    LiveCheckout,
    /// Another owner held the project's source there past the admission wait.
    SourceBusy,
    /// Excluded by a read-only diagnostic preview re-query (e.g., after a
    /// client-side live-checkout refusal probe, `bd-1tash`).
    PreviewExcluded,
}

impl ProjectExclusion {
    fn reason_code(&self) -> &'static str {
        match self {
            Self::LanesFull => "project.lanes_full",
            Self::SourceFenced(_) => "project.source_fenced",
            Self::LiveCheckout => "project.live_checkout_fenced",
            Self::SourceBusy => "project.source_busy_fenced",
            Self::PreviewExcluded => "project.preview_excluded",
        }
    }

    fn reason(&self) -> String {
        match self {
            Self::LanesFull => "every project lane on this worker holds an active build".into(),
            Self::SourceFenced(wrapper) => format!(
                "a failed build's client lease has unresolved source on this worker; run `rch jobs recover {wrapper}`"
            ),
            Self::LiveCheckout => {
                "this worker's live checkout of the project refused a source sync".into()
            }
            Self::SourceBusy => "another owner holds this project's source on this worker".into(),
            Self::PreviewExcluded => "excluded by diagnostic preview".into(),
        }
    }
}

/// The workers excluded for `project`, each with the first cause found.
fn project_exclusions(
    ctx: &DaemonContext,
    project: &str,
) -> std::collections::HashMap<String, ProjectExclusion> {
    // A worker is full for this project once every one of its project lanes
    // holds an active build (bd-sgvod; one lane unless daemon.toml says more).
    let mut excluded: std::collections::HashMap<String, ProjectExclusion> = ctx
        .history
        .active_build_counts_for_project(project)
        .into_iter()
        .filter(|(worker, count)| *count >= ctx.pool.project_lanes(worker) as usize)
        .map(|(worker, _)| (worker, ProjectExclusion::LanesFull))
        .collect();
    let owners = ctx.history.source_fence_owners(project, |wrapper| {
        crate::cancellation::client_lease_owns_source(&ctx.client_lease_dir, wrapper)
    });
    for (worker, wrapper) in owners {
        excluded
            .entry(worker)
            .or_insert(ProjectExclusion::SourceFenced(wrapper));
    }
    let fences = [
        (
            ctx.history.live_checkout_fenced_workers(project),
            ProjectExclusion::LiveCheckout,
        ),
        (
            ctx.history.source_busy_fenced_workers(project),
            ProjectExclusion::SourceBusy,
        ),
    ];
    for (workers, cause) in fences {
        for worker in workers {
            excluded.entry(worker).or_insert_with(|| cause.clone());
        }
    }
    excluded
}

/// Name each project exclusion's actual cause in the per-worker diagnostics.
/// The selector reports them all as `active_project_exclusion` because it
/// sees only the excluded set; that code stays for existing consumers.
fn describe_project_exclusions(
    diagnostics: &mut rch_common::SelectionDiagnostics,
    exclusions: &std::collections::HashMap<String, ProjectExclusion>,
) {
    for worker in &mut diagnostics.workers {
        let Some(cause) = exclusions.get(worker.worker_id.as_str()) else {
            continue;
        };
        if worker
            .reason_codes
            .iter()
            .any(|code| code == "active_project_exclusion")
        {
            worker.final_reason = cause.reason();
            worker.reason_codes.push(cause.reason_code().to_string());
        }
    }
}

pub(crate) fn lease_owns_unretired_source(lease: &DurableJobLease) -> bool {
    lease.recovery.as_ref().is_some_and(|recipe| {
        let owns = recipe
            .get("source_roots")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|roots| !roots.is_empty())
            || recipe.get("pair").is_some_and(|pair| !pair.is_null())
            || recipe
                .get("retire_root")
                .is_some_and(|root| !root.is_null());
        owns && recipe.get("retired").and_then(serde_json::Value::as_bool) != Some(true)
    })
}

pub(crate) fn lease_blocks_restart(
    lease: &DurableJobLease,
    now_unix_ms: u64,
    wrapper_presence: impl FnOnce() -> OwnerPresence,
) -> bool {
    if lease.state.is_terminal() && lease.terminal_acknowledged {
        return false;
    }
    if lease_waits_for_restart_admission(lease) {
        // A new wrapper waiting outside the gate owns no execution, queue row
        // or worker source. Counting it as active makes every new build extend
        // a drain forever. Its live journal is retained separately by the scan.
        return false;
    }
    // A durable timestamp from a future wall clock cannot establish recent
    // liveness. Fall back to identity, keeping live/unknown owners conservative.
    let heartbeat_stale = lease.heartbeat_unix_ms > now_unix_ms
        || now_unix_ms.saturating_sub(lease.heartbeat_unix_ms) >= DEAD_WRAPPER_HEARTBEAT_STALE_MS;
    if !heartbeat_stale {
        return true;
    }
    wrapper_presence() != OwnerPresence::Absent
}

fn lease_waits_for_restart_admission(lease: &DurableJobLease) -> bool {
    lease.phase == "restart_admission_wait"
        && lease.state == rch_common::job_identity::JobLifecycleState::Queued
        && lease.identity.remote_build_id.is_none()
        && lease.worker_id.is_none()
        && lease.recovery.is_none()
        && lease.exit_code.is_none()
        && !lease.terminal_acknowledged
}

/// Failed growth is a lower bound from a stopped worker execution. It cannot
/// qualify a successful result or replace the complete retained-pool proof.
/// The durable owner applies the tighter cold/warm bound before completion.
fn validate_failed_disk_growth(request: &ReleaseRequest) -> Result<()> {
    anyhow::ensure!(
        request.disk_peak_growth_bytes.is_none_or(|growth| {
            request.exit_code == Some(137)
                && request.build_id.is_some_and(|id| id > 0)
                && request.worker_fault
                && request.disk_observation.is_none()
                && request.disk_peak_output_bytes.is_some_and(|peak| {
                    peak <= i64::MAX as u64
                        && growth <= i64::MAX as u64
                        && growth <= peak.saturating_mul(2)
                })
        }),
        "Failed disk growth requires bounded output and a started worker failure"
    );
    Ok(())
}

/// Handle a release-worker request that has no connection peer.
#[cfg(test)]
pub(crate) async fn handle_release_worker(
    ctx: &DaemonContext,
    request: ReleaseRequest,
) -> Result<()> {
    handle_release_worker_from(ctx, request, None, false).await
}

/// Handle a release-worker request.
///
/// `peer` is the release connection's kernel-reported process, captured when
/// the connection was accepted. It is consulted only for a release that omits
/// `local_wrapper_id` (GH #119, see [`BuildHistory::legacy_release_wrapper`]).
async fn handle_release_worker_from(
    ctx: &DaemonContext,
    mut request: ReleaseRequest,
    peer: Option<&MaintenancePeer>,
    prelaunch_refused: bool,
) -> Result<()> {
    validate_failed_disk_growth(&request)?;
    anyhow::ensure!(
        request.disk_peak_output_bytes.is_none() || request.exit_code.is_some(),
        "Disk output measurement requires an explicit release exit code"
    );
    anyhow::ensure!(
        request.disk_observation.as_ref().is_none_or(|observation| {
            request.exit_code.is_some()
                && request
                    .disk_peak_output_bytes
                    .is_some_and(|peak| observation.valid_for_peak(peak))
        }),
        "Disk observation requires a valid peak and explicit release exit code"
    );
    let _release_guard = ctx.history.lock_releases().await;
    if request.local_wrapper_id.is_none()
        && let (Some(build_id), Some(peer)) = (request.build_id, peer)
        && let Some(wrapper) = ctx.history.legacy_release_wrapper(
            build_id,
            request.worker_id.as_str(),
            peer.pid,
            &peer.identity,
        )
    {
        info!(
            build_id,
            worker_id = %request.worker_id,
            local_wrapper_id = %wrapper,
            client_pid = peer.pid,
            "Accepting a release without local_wrapper_id from the build's own client \
             process (pre-2.1 client, GH #119)"
        );
        request.local_wrapper_id = Some(wrapper);
    }
    let started = std::time::Instant::now();
    let exit_code = request.exit_code.unwrap_or(0);
    let worker_disk_full = exit_code != 0 && request.worker_disk_full;
    if let Some(mismatch) = &request.worker_source_topology_mismatch {
        anyhow::ensure!(
            exit_code != 0,
            "successful release cannot report incompatible topology"
        );
        ctx.history.record_source_topology_mismatch(
            request
                .build_id
                .context("source topology refusal requires durable build_id")?,
            request.worker_id.as_str(),
            request.local_wrapper_id.as_deref(),
            mismatch,
        )?;
    }
    let (
        release_worker_id,
        release_slots,
        record,
        remote_command_started,
        released_disk_budget,
        worker_endpoint,
    ) = if let Some(build_id) = request.build_id {
        let completion = ctx
            .history
            .complete_durable_with_disk_fault(
                build_id,
                request.worker_id.as_str(),
                request.local_wrapper_id.as_deref(),
                crate::history::BuildCompletion {
                    exit_code,
                    duration_ms: request.duration_ms,
                    bytes_transferred: request.bytes_transferred,
                    disk_peak_output_bytes: request.disk_peak_output_bytes,
                    disk_peak_growth_bytes: request.disk_peak_growth_bytes,
                    disk_observation: request.disk_observation,
                    timing: request.timing,
                    cancellation: None,
                },
                worker_disk_full.then_some(request.worker_disk_roots),
                prelaunch_refused,
            )
            .inspect_err(|error| {
                if error.kind() == std::io::ErrorKind::PermissionDenied {
                    let recorded = ctx.history.active_build(build_id);
                    let recorded = recorded.as_ref();
                    warn!(
                        build_id,
                        worker_id = %request.worker_id,
                        presented_wrapper =
                            request.local_wrapper_id.as_deref().unwrap_or("<none>"),
                        recorded_worker =
                            recorded.map_or("<none>", |state| state.worker_id.as_str()),
                        recorded_wrapper = recorded
                            .and_then(|state| state.local_wrapper_id.as_deref())
                            .unwrap_or("<none>"),
                        "Refusing release: build ownership mismatch"
                    );
                }
            })?;
        // A retry acknowledges only its original, owner-validated fault.
        // Its newly supplied flags/paths cannot rewrite a terminal build.
        let Some((state, record)) = completion else {
            if let Some(fault) = ctx.history.pending_disk_fault(build_id) {
                anyhow::ensure!(
                    apply_pending_disk_fault(ctx, &fault).await?,
                    "disk-fault endpoint is absent; durable incident is pending reintroduction"
                );
            }
            return Ok(());
        };
        let remote_command_started = !prelaunch_refused && state.remote_command_started();
        let released_disk_budget = state.has_disk_budget_reservation();
        (
            WorkerId::new(state.worker_id),
            state.slots,
            Some(record),
            remote_command_started,
            released_disk_budget,
            state.worker_endpoint,
        )
    } else {
        anyhow::bail!("release requires durable build_id; unowned slot release refused")
    };
    let ownership_done = started.elapsed();

    // A completed build's exact owner, not an uncorrelated error string or
    // arbitrary worker id, supplies this signal. Quarantine before returning
    // its slots so another selection cannot reuse them on the exhausted disk.
    // The eligibility axis and its durable recovery record leave admin intent
    // unchanged; ordinary SSH success cannot reopen this worker.
    let quarantine_result = if let Some(fault) = ctx.history.pending_disk_fault(
        request
            .build_id
            .expect("durable build identity checked above"),
    ) {
        apply_pending_disk_fault(ctx, &fault)
            .await
            .and_then(|resolved| {
                anyhow::ensure!(
                    resolved,
                    "disk-fault endpoint is absent; durable incident is pending reintroduction"
                );
                Ok(())
            })
    } else {
        Ok(())
    };

    debug!(
        "Releasing {} slots on worker {}",
        release_slots, release_worker_id
    );
    ctx.pool
        .release_slots(&release_worker_id, release_slots)
        .await;
    let slots_done = started.elapsed();

    if let Some(ref rec) = record {
        // Expire cached repo convergence observations whenever ownership,
        // topology, live-checkout, or worker-fault drift is confirmed by the
        // build's authenticated owner (`bd-vvmd.3.2`).
        if request.worker_source_topology_mismatch.is_some() {
            ctx.repo_convergence
                .invalidate_worker(&release_worker_id, "source_topology_mismatch")
                .await;
        } else if exit_code != 0 && request.worker_live_checkout_refused {
            ctx.repo_convergence
                .invalidate_worker(&release_worker_id, "live_checkout_refused")
                .await;
        } else if exit_code != 0 && request.worker_source_busy {
            ctx.repo_convergence
                .invalidate_worker(&release_worker_id, "source_ownership_busy")
                .await;
        } else if exit_code != 0 && (request.worker_fault || worker_disk_full) {
            ctx.repo_convergence
                .invalidate_worker(&release_worker_id, "worker_fault_drift")
                .await;
        }

        // The owner-validated worker refused this project's source because it
        // is a live checkout there; every later sync would be refused too.
        if exit_code != 0 && request.worker_live_checkout_refused {
            ctx.history
                .fence_live_checkout(&rec.project_id, release_worker_id.as_str());
            info!(
                project_id = %rec.project_id,
                worker_id = %release_worker_id,
                hours = crate::history::LIVE_CHECKOUT_FENCE_MAX_AGE.as_secs() / 3600,
                "Keeping project off worker: its live checkout refused the source sync (bd-fbtws)"
            );
        }
        // Another owner, often a stopped client whose build rchd already
        // retired, holds this project's source there; every placement would
        // wait out the admission timeout and be refused (bd-p3kuz).
        if exit_code != 0 && request.worker_source_busy {
            ctx.history
                .fence_source_busy(&rec.project_id, release_worker_id.as_str());
            info!(
                project_id = %rec.project_id,
                worker_id = %release_worker_id,
                minutes = crate::history::SOURCE_BUSY_FENCE_MAX_AGE.as_secs() / 60,
                "Keeping project off worker: another owner holds its source there (bd-p3kuz)"
            );
        }
        if !cfg!(test) {
            metrics::dec_active_builds("remote");
            if remote_command_started {
                let outcome = if exit_code == 0 { "success" } else { "failure" };
                metrics::inc_build_total(outcome, "remote");
            }
        }
        // Unlike the gauge and counter above, these histograms are recorded
        // under test too: no test asserts their exact contents. The build
        // duration covers the same builds rch_builds_total counts.
        if remote_command_started {
            metrics::observe_build_duration("remote", rec.duration_ms as f64 / 1000.0);
        }
        if let Some(timing) = rec.timing.as_ref() {
            metrics::observe_transfer_timing(timing);
        }
        // Counted once, here, where the build first becomes terminal: a
        // retried release of it returned above.
        if let Some(transfer) = request.transfer.as_ref() {
            metrics::record_transfer_counts(transfer);
        }
        ctx.events.emit(
            if remote_command_started {
                "build_completed"
            } else {
                "build_preparation_completed"
            },
            &serde_json::json!({
                "build_id": rec.id,
                "project_id": rec.project_id,
                "worker_id": rec.worker_id,
                "command": rec.command,
                "exit_code": rec.exit_code,
                "duration_ms": rec.duration_ms,
                "location": format!("{:?}", rec.location),
            }),
        );

        // Only successful command completions are positive worker-health
        // signals. A nonzero command exit is a build/test result, not an
        // infrastructure failure for the worker circuit.
        if remote_command_started
            && let Some(endpoint) = worker_endpoint.as_ref()
            && let Some(worker) = ctx.pool.get(&endpoint.config.id).await
        {
            if exit_code == 0
                && let Some(_endpoint_guard) = worker.lock_current_endpoint(endpoint).await
            {
                worker.record_success().await;
            }

            // A failure the hook blamed on the worker (missing toolchain or
            // system library, SIGILL, full disk) says the worker is broken
            // for this project, not that its pool is worth returning to.
            ctx.worker_selector
                .record_bound_remote_completion(
                    &worker,
                    endpoint,
                    &rec.project_id,
                    &rec.command,
                    exit_code,
                    remote_command_started && !request.worker_fault && !worker_disk_full,
                )
                .await;
        }

        // Prelaunch RCH-E330 admission refusal (exit 120 with worker_fault,
        // without disk-full quarantine) indicates competing reservations or
        // stale free-space telemetry on this worker. Invalidate cached disk
        // capacity so subsequent selections refresh before picking it again.
        let mut invalidated_disk_capacity = false;
        if exit_code == 120
            && request.worker_fault
            && !worker_disk_full
            && let Some(endpoint) = worker_endpoint.as_ref()
            && let Some(worker) = ctx.pool.get(&endpoint.config.id).await
            && worker.invalidate_disk_capacity_for_endpoint(endpoint).await
        {
            invalidated_disk_capacity = true;
            info!(
                build_id = rec.id,
                worker_id = %release_worker_id,
                exit_code,
                "Invalidated cached worker disk capacity after prelaunch RCH-E330 admission refusal"
            );
        }

        // Proactively refresh build-disk capacity in the background as soon as
        // a disk-budgeted build finishes or E330 invalidates the old sample so
        // the next selection sees a fresh sample instead of stalling inline
        // over SSH (bd-yeb9u). Admission still enforces the completion fence
        // until the fresh post-completion probe lands.
        if (released_disk_budget || invalidated_disk_capacity)
            && !worker_disk_full
            && quarantine_result.is_ok()
            && let Some(endpoint) = worker_endpoint.as_ref()
            && let Some(worker) = ctx.pool.get(&endpoint.config.id).await
        {
            crate::health::spawn_background_disk_capacity_refresh(
                worker,
                ctx.worker_selector.ssh_pool.clone(),
            );
        }
    }

    // This path is reached only for a newly durable terminal transition.
    // Returning slots does not prove worker health: request a fresh trial on
    // the build's exact endpoint while retaining every recovery/admin fence.
    // Duplicate acknowledgments returned above cannot reset failure backoff.
    if quarantine_result.is_ok()
        && let Some(endpoint) = worker_endpoint.as_ref()
    {
        crate::bypass_recovery_service::request_recovery_after_settlement(
            &ctx.pool,
            ctx.bypass_store.as_deref(),
            endpoint,
        )
        .await;
    }

    // The hook fails a finished build closed when this ack is late, so name
    // the slow stage instead of leaving only the client-side timeout.
    let total = started.elapsed();
    if total >= SLOW_RELEASE_WARN {
        warn!(
            build_id = ?request.build_id,
            worker_id = %release_worker_id,
            ownership_ms = ownership_done.as_millis() as u64,
            slots_ms = (slots_done - ownership_done).as_millis() as u64,
            completion_ms = (total - slots_done).as_millis() as u64,
            "Slow release-worker handling ({} ms)",
            total.as_millis()
        );
    }
    // Ownership is already terminal even if the separate quarantine journal
    // failed. Release its slots exactly once, but refuse acknowledgment until
    // the pending durable fault can be finished by retry or daemon startup.
    quarantine_result
}

/// This is health evidence, never a completion receipt. Require the admitted
/// owner and its endpoint, and serialize against release/cancellation. An old
/// job may not quarantine a different host that now uses the same worker ID.
async fn handle_process_observation_failure(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
    build_id: u64,
    local_wrapper_id: Option<&str>,
) -> Result<()> {
    let _release = ctx.history.lock_releases().await;
    let build = ctx
        .history
        .active_build(build_id)
        .context("process-observation report has no active build owner")?;
    anyhow::ensure!(
        build.worker_id == worker_id.as_str()
            && build.local_wrapper_id.as_deref() == local_wrapper_id
            && build.location == rch_common::BuildLocation::Remote,
        "process-observation build ownership mismatch"
    );
    let endpoint = build
        .worker_endpoint
        .as_ref()
        .context("process-observation report has no admitted worker endpoint")?;
    anyhow::ensure!(
        !rch_common::declared_os(&endpoint.config.tags)
            .is_some_and(|os| os.eq_ignore_ascii_case("windows")),
        "POSIX process-observation recovery is not supported for a Windows worker"
    );
    let worker = ctx
        .pool
        .get(worker_id)
        .await
        .context("process-observation worker is no longer in inventory")?;
    let Some(store) = &ctx.bypass_store else {
        let _endpoint = worker
            .lock_current_endpoint(endpoint)
            .await
            .context("process-observation worker endpoint changed")?;
        worker
            .enter_bypass(rch_common::BypassFailureClass::ProcessObservation)
            .await;
        anyhow::bail!("process-observation quarantine requires durable bypass storage");
    };
    crate::bypass_recovery_service::record_process_observation_failure(
        store,
        &worker,
        endpoint,
        &format!("build:{build_id}:{}", build.started_at),
        u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0),
    )
    .await
}

/// A typed SIGILL report is bound to the active admission before release. It
/// grants no CPU diagnosis, slot release, terminal result or administrative
/// mutation; a separate fresh runtime trial controls eventual eligibility.
async fn handle_runtime_execution_failure(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
    build_id: u64,
    local_wrapper_id: Option<&str>,
) -> Result<()> {
    let _release = ctx.history.lock_releases().await;
    let build = ctx
        .history
        .active_build(build_id)
        .context("runtime-execution report has no active build owner")?;
    anyhow::ensure!(
        build.worker_id == worker_id.as_str()
            && build.local_wrapper_id.as_deref() == local_wrapper_id
            && build.location == rch_common::BuildLocation::Remote,
        "runtime-execution build ownership mismatch"
    );
    let endpoint = build
        .worker_endpoint
        .as_ref()
        .context("runtime-execution report has no admitted worker endpoint")?;
    let worker = ctx
        .pool
        .get(worker_id)
        .await
        .context("runtime-execution worker is no longer in inventory")?;
    let Some(store) = &ctx.bypass_store else {
        let _endpoint = worker
            .lock_current_endpoint(endpoint)
            .await
            .context("runtime-execution worker endpoint changed")?;
        worker
            .enter_bypass(rch_common::BypassFailureClass::RuntimeExecution)
            .await;
        anyhow::bail!("runtime-execution quarantine requires durable bypass storage");
    };
    crate::bypass_recovery_service::record_runtime_execution_failure(
        store,
        &worker,
        endpoint,
        &format!("build:{build_id}:{}", build.started_at),
        u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0),
    )
    .await
}

async fn apply_pending_disk_fault(
    ctx: &DaemonContext,
    fault: &crate::history::PendingDiskFault,
) -> Result<bool> {
    let worker = ctx.pool.get(&WorkerId::new(&fault.worker_id)).await;
    let Some(store) = &ctx.bypass_store else {
        let Some(endpoint) = fault.worker_endpoint.as_ref() else {
            ctx.history
                .archive_disk_fault(fault.build_id, &fault.incident_id)?;
            return Ok(true);
        };
        let Some(worker) = worker else {
            return Ok(false);
        };
        let Some(_config) = worker
            .lock_disk_fault_endpoint(endpoint, fault.runtime_endpoint.as_ref())
            .await
        else {
            if worker.is_endpoint_retired() {
                return Ok(false);
            }
            ctx.history
                .archive_disk_fault(fault.build_id, &fault.incident_id)?;
            return Ok(true);
        };
        worker
            .enter_bypass(rch_common::BypassFailureClass::DiskInodePressure)
            .await;
        anyhow::bail!("worker disk fault cannot be acknowledged without durable bypass storage");
    };
    crate::bypass_recovery_service::apply_owned_disk_fault(
        store,
        worker.as_ref(),
        &ctx.history,
        fault,
    )
    .await
}

/// Finish completion's durable side effects before startup enables admission
/// or background recovery. Absent workers retain an endpoint-bound pending
/// obligation, retried by the recovery service after inventory changes. Their
/// old filesystem cannot quarantine a different endpoint reusing the ID.
pub(crate) async fn replay_pending_disk_faults(ctx: &DaemonContext) -> Result<()> {
    let _release_guard = ctx.history.lock_releases().await;
    for fault in ctx.history.pending_disk_faults() {
        apply_pending_disk_fault(ctx, &fault).await?;
    }
    Ok(())
}

/// A build-id cancel refused because a durable wrapper owns the build. Name
/// the owner and the paths that do work, so the operator neither retries a
/// refusal nor reaches for a daemon restart (which keeps durable ownership).
/// `owner` is `None` when the build is already terminal, `Some(None)` when an
/// active build has no wrapper identity.
fn ownership_mismatch_message(build_id: u64, owner: Option<Option<&str>>) -> String {
    match owner {
        Some(Some(wrapper)) => format!(
            "build ownership mismatch: build {build_id} is owned by wrapper {wrapper}. \
             Cancel it with `rch jobs cancel {wrapper}`. If that wrapper and its lease are \
             gone, the stuck detector releases the build on its own once it has been silent \
             for 15 min (never started remote work) or 6h (started); if its worker cannot \
             answer, `rch jobs forget {build_id}` retires it"
        ),
        Some(None) => format!(
            "build ownership mismatch: build {build_id} has no wrapper identity; cancel it \
             by build id alone"
        ),
        None => format!("build ownership mismatch: build {build_id} has already completed"),
    }
}

/// Release handling at or above this logs its per-stage breakdown.
const SLOW_RELEASE_WARN: Duration = Duration::from_secs(1);

/// Handle a record-build request.
async fn handle_record_build(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
    project: &str,
    is_test: bool,
) -> Result<()> {
    debug!(
        "Recording build for project '{}' on worker {}",
        project, worker_id
    );
    ctx.worker_selector
        .record_build(worker_id.as_str(), project, is_test)
        .await;
    Ok(())
}

fn heartbeat_phase_to_str(phase: &rch_common::BuildHeartbeatPhase) -> &'static str {
    match phase {
        rch_common::BuildHeartbeatPhase::SyncUp => "sync_up",
        rch_common::BuildHeartbeatPhase::Execute => "execute",
        rch_common::BuildHeartbeatPhase::SyncDown => "sync_down",
        rch_common::BuildHeartbeatPhase::Finalize => "finalize",
    }
}

/// Handle a build-heartbeat request.
async fn handle_build_heartbeat(
    ctx: &DaemonContext,
    request: BuildHeartbeatRequest,
) -> BuildHeartbeatResponse {
    let build_id = request.build_id;
    let worker_id = request.worker_id.as_str().to_string();
    let phase = heartbeat_phase_to_str(&request.phase).to_string();
    let detail = request.detail.clone();
    let progress_counter = request.progress_counter;
    let progress_percent = request.progress_percent;

    if ctx.history.ownership_failed() {
        return BuildHeartbeatResponse {
            status: "error: durable ownership uncertain; restart required".to_string(),
            build_id,
            worker_id,
            phase,
        };
    }
    if let Some(state) = ctx.history.record_build_heartbeat(request) {
        let event_phase = heartbeat_phase_to_str(&state.heartbeat_phase).to_string();
        let event_detail = state.heartbeat_detail.clone();
        let event_counter = state.heartbeat_counter;
        let event_percent = state.heartbeat_percent;
        ctx.events.emit(
            "build_heartbeat",
            &serde_json::json!({
                "build_id": state.id,
                "project_id": state.project_id,
                "worker_id": state.worker_id,
                "phase": event_phase,
                "detail": event_detail,
                "progress_counter": event_counter,
                "progress_percent": event_percent,
            }),
        );
        BuildHeartbeatResponse {
            status: "ok".to_string(),
            build_id,
            worker_id,
            phase,
        }
    } else {
        if ctx.history.ownership_failed() {
            return BuildHeartbeatResponse {
                status: "error: failed to persist heartbeat ownership; restart required"
                    .to_string(),
                build_id,
                worker_id,
                phase,
            };
        }
        warn!(
            "Ignoring heartbeat for unknown build {} on worker {}",
            build_id, worker_id
        );
        ctx.events.emit(
            "build_heartbeat_ignored",
            &serde_json::json!({
                "build_id": build_id,
                "worker_id": worker_id.clone(),
                "phase": phase.clone(),
                "detail": detail,
                "progress_counter": progress_counter,
                "progress_percent": progress_percent,
            }),
        );
        BuildHeartbeatResponse {
            status: "ignored".to_string(),
            build_id,
            worker_id,
            phase,
        }
    }
}

/// Handle a health check request.
fn handle_health(ctx: &DaemonContext) -> HealthResponse {
    HealthResponse {
        status: "healthy".to_string(),
        version: ctx.version.to_string(),
        uptime_seconds: ctx.started_at.elapsed().as_secs(),
    }
}

struct WorkerCapacity {
    admin_disable: Option<rch_common::bypass_record::AdminDisableRecord>,
    status: WorkerStatus,
    total_slots: u32,
    used_slots: u32,
    circuit_stats: rch_common::CircuitStats,
    pressure: crate::disk_pressure::PressureAssessment,
    network_allowed: bool,
}

#[derive(Default)]
struct PoolCapacity {
    workers: usize,
    slots: u32,
}

impl PoolCapacity {
    /// Use the same observations for the worker rows and the pool summary.
    async fn sample(
        &mut self,
        ctx: &DaemonContext,
        worker: &crate::workers::WorkerState,
        worker_id: &str,
    ) -> WorkerCapacity {
        // Include failed-persistence intent. Respect the administration -> worker
        // lock order of enable/disable, releasing both before reading other facts.
        let (admin_disable, lifecycle) = match &ctx.admin_disable_store {
            Some(store) => {
                let store = store.lock().await;
                (store.effective_disable(worker_id), worker.status().await)
            }
            None => (None, worker.status().await),
        };
        let status = if admin_disable.is_some() {
            WorkerStatus::Disabled
        } else {
            lifecycle
        };
        let total_slots = worker.effective_total_slots().await;
        let used_slots = worker.used_slots();
        let circuit_stats = worker.circuit_stats().await;
        let pressure = worker.pressure_assessment().await;
        let network_allowed = worker.background_network_allowed().await;
        if network_allowed
            && total_slots > used_slots
            && matches!(status, WorkerStatus::Healthy | WorkerStatus::Degraded)
            && pressure.state != crate::disk_pressure::PressureState::Critical
            && ctx.worker_selector.health_allows_selection(&circuit_stats)
        {
            self.workers += 1;
            self.slots = self.slots.saturating_add(total_slots - used_slots);
        }
        WorkerCapacity {
            admin_disable,
            status,
            total_slots,
            used_slots,
            circuit_stats,
            pressure,
            network_allowed,
        }
    }
}

/// Sample the gate last, just as selection rechecks it before admitting work.
/// A probe never needs the full build history or a client lease census.
pub(crate) async fn handle_ready(ctx: &DaemonContext) -> PoolReadiness {
    let observed = maintenance_wall_ms();
    let mut capacity = PoolCapacity::default();
    for worker in ctx.pool.all_workers().await {
        let id = worker.config.read().await.id.to_string();
        capacity.sample(ctx, &worker, &id).await;
    }
    recover_restart_admission(ctx).await;
    let gate = ctx.admission_barrier.read().await;
    let admission = gate.snapshot(Instant::now(), ctx.history.ownership_failure_reason());
    PoolReadiness::observe(&admission, capacity.workers, capacity.slots, observed)
}

/// Handle a budget status request.
fn handle_budget() -> BudgetStatusResponse {
    budget::get_budget_status()
}

pub(crate) fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    // Signal 0 performs error checking without sending a signal: the process
    // exists (0) or errors. EPERM still means "exists". This MUST be a direct
    // syscall, not a forked `/bin/kill` — the lease scan calls it once per
    // stale lease, and with thousands of leaked leases the forks monopolized
    // every runtime thread and wedged the daemon socket (bd-daspu).
    #[cfg(unix)]
    {
        let Ok(pid) = i32::try_from(pid) else {
            return false;
        };
        match nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None) {
            Ok(()) => true,
            // EPERM: the process exists but is not ours to signal — alive,
            // which is also the conservative direction for lease blocking.
            Err(nix::errno::Errno::EPERM) => true,
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        std::process::Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
}

async fn handle_cancel_job(
    ctx: &DaemonContext,
    wrapper: &str,
    force: bool,
) -> Result<serde_json::Value> {
    use crate::history::WrapperCancellation;
    match ctx.history.cancel_wrapper(wrapper)? {
        WrapperCancellation::BeforeStart => {
            ctx.history.update_queue_estimates();
            if !cfg!(test) {
                metrics::set_build_queue_depth(ctx.history.queue_depth());
            }
            ctx.events.emit(
                "job_cancelled_before_start",
                &serde_json::json!({"local_wrapper_id":wrapper}),
            );
            Ok(
                serde_json::json!({"status":"cancelled_before_start", "local_wrapper_id":wrapper, "exit_code":130, "slots_released":0}),
            )
        }
        WrapperCancellation::Active(build_id) => {
            let response = handle_cancel_build(ctx, build_id, force).await;
            let mut response = serde_json::to_value(response)?;
            response["local_wrapper_id"] = serde_json::json!(wrapper);
            Ok(response)
        }
        WrapperCancellation::Completed(record) => Ok(
            serde_json::json!({"status":"completed", "local_wrapper_id":wrapper, "record":record}),
        ),
        WrapperCancellation::NotQueued => Ok(
            serde_json::json!({"status":"not_queued", "local_wrapper_id":wrapper, "message":"Job is not currently queued; no cancellation-before-start was acknowledged"}),
        ),
    }
}

/// Handle a build cancellation request.
///
/// Delegates to the CancellationOrchestrator for deterministic state machine,
/// bounded escalation (SIGTERM → remote kill → SIGKILL), and cleanup.
async fn handle_cancel_build(
    ctx: &DaemonContext,
    build_id: u64,
    force: bool,
) -> CancelBuildResponse {
    ctx.cancellation
        .cancel_build(
            ctx,
            build_id,
            crate::cancellation::CancelReason::User,
            force,
        )
        .await
}

/// Handle cancellation of all active builds.
///
/// Delegates to the CancellationOrchestrator for each active build.
async fn handle_cancel_all_builds(ctx: &DaemonContext, force: bool) -> CancelAllBuildsResponse {
    ctx.cancellation.cancel_all_builds(ctx, force).await
}

fn cancellation_issues_from_recent_builds(recent_builds: &[BuildRecord]) -> Vec<Issue> {
    let mut cancelled = 0usize;
    let mut cleanup_failures = 0usize;
    let mut sigkill_escalations = 0usize;
    let mut unreachable_workers = 0usize;
    let mut latest_operation: Option<String> = None;

    for build in recent_builds {
        let Some(cancellation) = &build.cancellation else {
            continue;
        };
        cancelled += 1;
        latest_operation = Some(cancellation.operation_id.clone());
        if !cancellation.cleanup_ok {
            cleanup_failures += 1;
        }
        if cancellation.escalation_stage == "sigkill" {
            sigkill_escalations += 1;
        }
        if cancellation
            .worker_health
            .as_ref()
            .is_some_and(|health| health.status == "unreachable")
        {
            unreachable_workers += 1;
        }
    }

    let mut issues = Vec::new();
    if cleanup_failures > 0 {
        let operation_hint = latest_operation
            .map(|op| format!(" Last operation: {op}."))
            .unwrap_or_default();
        issues.push(Issue {
            severity: "error".to_string(),
            summary: format!(
                "{} recent cancellation(s) finished with cleanup failures.{operation_hint}",
                cleanup_failures
            ),
            remediation: Some(
                "Run `rch workers probe --all`, then inspect daemon logs for `cancellation_failed` events before retrying affected builds.".to_string(),
            ),
            worker_id: None,
        });
    }

    if sigkill_escalations > 0 {
        issues.push(Issue {
            severity: "warning".to_string(),
            summary: format!(
                "{} recent cancellation(s) escalated to SIGKILL (stuck or unresponsive process trees).",
                sigkill_escalations
            ),
            remediation: Some(
                "Check for stuck toolchain phases with `rch status --jobs` and investigate long-running remote processes.".to_string(),
            ),
            worker_id: None,
        });
    }

    if unreachable_workers > 0 {
        issues.push(Issue {
            severity: "warning".to_string(),
            summary: format!(
                "{} cancellation(s) ended while worker health reported unreachable.",
                unreachable_workers
            ),
            remediation: Some(
                "Validate worker reachability with `rch workers probe --all` and confirm SSH connectivity before resuming remote builds.".to_string(),
            ),
            worker_id: None,
        });
    }

    if cancelled > 0 && issues.is_empty() {
        issues.push(Issue {
            severity: "info".to_string(),
            summary: format!(
                "{} recent cancellation(s) completed cleanly with deterministic cleanup.",
                cancelled
            ),
            remediation: Some(
                "No action required. Use `rch status --json` to inspect cancellation metadata if debugging build interruptions.".to_string(),
            ),
            worker_id: None,
        });
    }

    issues
}

fn active_build_issues_from_active_builds(
    active_builds: &[crate::history::ActiveBuildState],
) -> Vec<Issue> {
    let stalled_live_hook_builds: Vec<_> = active_builds
        .iter()
        .filter(|build| {
            build.detector_progress_stale
                && build.detector_hook_alive
                && !build.detector_heartbeat_stale
        })
        .collect();

    if stalled_live_hook_builds.is_empty() {
        return Vec::new();
    }

    let representative = stalled_live_hook_builds
        .iter()
        .max_by_key(|build| build.detector_build_age_secs)
        .expect("non-empty stalled live-hook build list");

    // Stale progress with a live hook and fresh heartbeats is the normal shape
    // of one large crate compiling silently, which the stuck detector no longer
    // cancels (9f8692f2). The old remediation told readers to cancel the build
    // and drain the worker; agents followed it literally, cancelling healthy
    // builds and draining a 64-core worker (hz4, 2026-09-28). Keep it
    // informational and point at inspection, not intervention.
    vec![Issue {
        severity: "info".to_string(),
        summary: format!(
            "{} active build(s) have stale progress while hook heartbeats remain fresh (longest: build {} on worker {}); usually a large crate compiling silently.",
            stalled_live_hook_builds.len(),
            representative.id,
            representative.worker_id
        ),
        remediation: Some(format!(
            "No action needed while the hook stays alive. Inspect with `rch queue --json`; cancel build {} only if it is past its build/test timeout budget. Do not drain {} for this: the worker is healthy.",
            representative.id, representative.worker_id
        )),
        worker_id: None,
    }]
}

/// Handle a status request.
/// Assemble the operator-facing remediation view (bd-..14.4) from the live
/// daemon state already gathered for `/status`. Single source of truth: the
/// TUI, CLI, and web all render this struct, so the three surfaces cannot
/// disagree on counts or posture.
///
/// Zero extra I/O on the (TUI-polled) status path: worker rows come from the
/// already-built `worker_infos`, jobs from the already-fetched build history,
/// and recent incidents from the in-memory active alerts. The deferred-proof
/// conveyor is not daemon-resident yet (bd-..5.3 is foundation-only), so the
/// proof-queue census is empty here; the assembler supports a populated census
/// once the conveyor is wired.
fn build_remediation_view(
    worker_infos: &[WorkerStatusInfo],
    active_builds: &[crate::history::ActiveBuildState],
    queued_count: usize,
    alerts: &[AlertInfo],
    now: chrono::DateTime<Utc>,
) -> rch_common::remediation_view::RemediationView {
    use rch_common::bypass_record::BypassState;
    use rch_common::fleet_diff::WorkerObservation;
    use rch_common::fleet_status::DEFAULT_ABSENCE_THRESHOLD_SECS;
    use rch_common::remediation_view::{
        DiskLevel, JobsInput, MAX_VIEW_INCIDENTS, ProofQueueInput, RemediationIncidentLine,
        RemediationWorkerRow, assemble, build_inputs,
    };

    let rows: Vec<RemediationWorkerRow> = worker_infos
        .iter()
        .map(|w| {
            let facts_known = w.pressure_state != "telemetry_gap";
            RemediationWorkerRow {
                observation: WorkerObservation {
                    worker_id: w.id.clone(),
                    configured: true,
                    in_daemon_pool: true,
                    reachable: w.status != "unreachable",
                    admin_disabled: w.status == "disabled",
                    temporarily_bypassed: w.bypass.is_some(),
                    facts_known,
                    // The bare dashboard view is not tied to a specific command.
                    command_admissible: true,
                },
                disk_level: DiskLevel::from_pressure_state(&w.pressure_state),
                // Per-worker reclaim progress is not surfaced in the status row;
                // critical pressure without a reclaim signal reads as operator
                // action, which is the safe default.
                reclaiming: false,
                free_ratio: w.pressure_disk_free_ratio,
                slots_used: w.used_slots,
                slots_total: w.total_slots,
                telemetry_known: facts_known,
                telemetry_fresh: w.pressure_telemetry_fresh,
                telemetry_age_secs: w.pressure_telemetry_age_secs,
                recovered_pending_canary: w
                    .bypass
                    .as_ref()
                    .is_some_and(|b| b.state == BypassState::RecoveredPendingCanary),
                absent_secs: None,
            }
        })
        .collect();

    let stuck = active_builds
        .iter()
        .filter(|b| {
            !b.detector_hook_alive || (b.detector_heartbeat_stale && b.detector_progress_stale)
        })
        .count();
    let jobs = JobsInput {
        active: active_builds.len(),
        queued: queued_count,
        stuck,
    };

    let incidents: Vec<RemediationIncidentLine> = alerts
        .iter()
        .filter(|a| a.state == "active")
        .take(MAX_VIEW_INCIDENTS)
        .map(|a| {
            let age = chrono::DateTime::parse_from_rfc3339(&a.last_seen)
                .ok()
                .map(|t| {
                    u64::try_from((now - t.with_timezone(&Utc)).num_seconds().max(0)).unwrap_or(0)
                })
                .unwrap_or(0);
            RemediationIncidentLine::new(
                a.kind.clone(),
                "alert",
                a.worker_id.clone(),
                age,
                a.message.clone(),
            )
        })
        .collect();

    let inputs = build_inputs(
        &rows,
        jobs,
        ProofQueueInput::default(),
        incidents,
        DEFAULT_ABSENCE_THRESHOLD_SECS,
    );
    let now_ms = u64::try_from(now.timestamp_millis()).unwrap_or(0);
    assemble(&inputs, now_ms)
}

/// The single most actionable issue for one worker, or `None` when it is fine.
///
/// Ordering is by *actionability*, not severity. The administrative axis
/// (`Disabled` / `Drained`) is checked FIRST and deliberately suppresses every
/// downstream signal, because on a worker the operator has taken out of service
/// those signals are both expected and unfixable:
///
/// `TelemetryPoller::should_poll_worker` skips `AdminIntent::Drained |
/// AdminIntent::Disabled` outright, so such a worker's telemetry ALWAYS decays
/// into `PressureState::TelemetryGap`. Reporting that gap here used to mask the
/// real reason and, worse, offered "wait for the next poll, or run `rch daemon
/// restart`" as the fix — two things that provably cannot work: the poller
/// never polls it, and an admin disable is persisted in `AdminDisableStore` and
/// re-applied verbatim on daemon startup, so a restart reinstates it. That is
/// precisely the confident-wrong remediation the TelemetryGap arm warns about
/// (issue #16), reintroduced one branch further down.
///
/// Observed in the field: worker `hz3` was auto-quarantined with reason
/// `e104-timeout-orphan-unverified` and then sat at `0/10` top-priority slots
/// for ~18 h while `rch status` reported only "stale/missing pressure
/// telemetry". The real fix is `rch workers enable <id>`, which also deletes
/// the durable record.
fn worker_issue(
    worker_id: &str,
    status: WorkerStatus,
    circuit_state: CircuitState,
    pressure_state: crate::disk_pressure::PressureState,
    pressure_reason_code: &str,
    disabled_reason: Option<&str>,
) -> Option<Issue> {
    // --- Administrative axis: deliberate, durable, and it silences the rest. ---
    if status == WorkerStatus::Disabled {
        let reason = disabled_reason.unwrap_or("no reason recorded");
        return Some(Issue {
            severity: "warning".to_string(),
            summary: format!(
                "Worker '{worker_id}' is administratively disabled ({reason}); its slots are withheld, it is not polled for telemetry, and the disable is durable — restarting the daemon re-applies it"
            ),
            // Agents act on this line. An operator disable can protect a
            // production host, so name the condition, not just the command.
            remediation: Some(format!(
                "only once the recorded reason no longer applies (an operator decision): rch workers enable {worker_id}"
            )),
            worker_id: Some(worker_id.to_string()),
        });
    }
    if status == WorkerStatus::Drained {
        return Some(Issue {
            severity: "warning".to_string(),
            summary: format!(
                "Worker '{worker_id}' is drained; its slots are withheld and it is not polled for telemetry"
            ),
            remediation: Some(format!("rch workers enable {worker_id}")),
            worker_id: Some(worker_id.to_string()),
        });
    }

    // --- Eligibility axis. ---
    if circuit_state == CircuitState::Open {
        return Some(Issue {
            severity: "error".to_string(),
            summary: format!("Circuit open for worker '{worker_id}'"),
            remediation: Some(format!("rch workers probe {worker_id}")),
            worker_id: Some(worker_id.to_string()),
        });
    }
    if pressure_state == crate::disk_pressure::PressureState::Critical {
        return Some(Issue {
            severity: "error".to_string(),
            summary: format!(
                "Worker '{worker_id}' in critical pressure state ({pressure_reason_code})"
            ),
            remediation: Some(
                "rch workers capabilities --refresh (inspect pressure metrics and ballast policy)"
                    .to_string(),
            ),
            worker_id: Some(worker_id.to_string()),
        });
    }
    if pressure_state == crate::disk_pressure::PressureState::TelemetryGap {
        return Some(Issue {
            severity: "warning".to_string(),
            summary: format!(
                "Worker '{worker_id}' has stale/missing pressure telemetry ({pressure_reason_code})"
            ),
            // Telemetry ingest is daemon-driven: only the periodic
            // TelemetryPoller (or worker piggyback) calls
            // TelemetryStore::ingest(). No client-side `rch workers ...`
            // subcommand can move an ACTIVE worker out of TelemetryGap; emitting
            // one as a Fix would train agents to run confident-wrong
            // commands (issue #16). Workers whose telemetry is stale *because*
            // they are out of service are handled by the admin arms above.
            remediation: Some(
                "telemetry ingest is daemon-driven; wait for next poll (~poll-interval) or run `rch daemon restart` to force a fresh poll cycle"
                    .to_string(),
            ),
            worker_id: Some(worker_id.to_string()),
        });
    }
    if status == WorkerStatus::Unreachable {
        return Some(Issue {
            severity: "error".to_string(),
            summary: format!("Worker '{worker_id}' is unreachable"),
            remediation: Some(format!("rch workers probe {worker_id}")),
            worker_id: Some(worker_id.to_string()),
        });
    }
    if status == WorkerStatus::Degraded {
        return Some(Issue {
            severity: "warning".to_string(),
            summary: format!("Worker '{worker_id}' is degraded (slow response)"),
            remediation: None,
            worker_id: Some(worker_id.to_string()),
        });
    }

    None
}

/// Full daemon status — the socket `/status` body. Also served over TCP by the
/// tailnet API (`http_api::create_api_router`), so it is crate-visible.
pub(crate) async fn handle_status(ctx: &DaemonContext) -> Result<DaemonFullStatus> {
    let workers = ctx.pool.all_workers().await;
    let now_unix_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);

    // Current temporary-bypass records, persisted across daemon restarts. The
    // store file is the single source of truth; a missing/corrupt file yields an
    // empty store, so status never fails because of bypass state
    // (bd-session-history-remediation-ocv9i.1.2).
    let bypass_store = BypassRecordStore::load(default_bypass_record_path());

    let mut workers_healthy = 0;
    let mut slots_total = 0u32;
    let mut capacity = PoolCapacity::default();

    let mut worker_infos = Vec::with_capacity(workers.len());
    let mut issues = Vec::new();

    for worker in &workers {
        let (worker_id, host, user, probe_times) = {
            let config = worker.config.read().await;
            (
                config.id.to_string(),
                config.host.clone(),
                config.user.clone(),
                worker.probe_times(),
            )
        };
        let WorkerCapacity {
            admin_disable,
            status,
            total_slots,
            used_slots,
            circuit_stats,
            pressure,
            network_allowed,
        } = capacity.sample(ctx, worker, &worker_id).await;
        let circuit_state = circuit_stats.state();
        let capabilities = worker.capabilities().await;
        let source_topology_mismatches = crate::workers::source_topology_mismatches(
            &ctx.history,
            &*worker.config.read().await,
            &capabilities,
        );
        // Count healthy workers
        if status == WorkerStatus::Healthy && network_allowed {
            workers_healthy += 1;
        }

        slots_total = slots_total.saturating_add(total_slots);

        // Build worker status info
        let status_str = match status {
            WorkerStatus::Healthy => "healthy",
            WorkerStatus::Degraded => "degraded",
            WorkerStatus::Unreachable => "unreachable",
            WorkerStatus::Draining => "draining",
            WorkerStatus::Drained => "drained",
            WorkerStatus::Disabled => "disabled",
        };

        let circuit_str = match circuit_state {
            CircuitState::Closed => "closed",
            CircuitState::Open => "open",
            CircuitState::HalfOpen => "half_open",
        };

        // Report the actual transport deadline, including a configured long
        // cooldown. A default-config estimate claimed recovery in 30 seconds
        // even when the operator requested fifteen minutes.
        let recovery_in_secs = if status == WorkerStatus::Disabled {
            None
        } else if status == WorkerStatus::Unreachable && worker.transport_is_down().await {
            Some(
                worker
                    .next_health_probe_in()
                    .await
                    .unwrap_or_default()
                    .as_secs(),
            )
        } else {
            circuit_stats.recovery_remaining_secs(&ctx.worker_selector.circuit_config)
        };

        worker_infos.push(WorkerStatusInfo {
            id: worker_id.clone(),
            host,
            user,
            status: status_str.to_string(),
            circuit_state: circuit_str.to_string(),
            used_slots,
            total_slots,
            speed_score: worker.get_speed_score(),
            latency_ms: worker.last_latency_ms(),
            probe_times,
            last_error: worker.last_error().await,
            source_topology_mismatches: source_topology_mismatches.clone(),
            consecutive_failures: circuit_stats.consecutive_failures(),
            recovery_in_secs,
            failure_history: circuit_stats.recent_results().to_vec(),
            pressure_state: pressure.state.to_string(),
            pressure_confidence: pressure.confidence.to_string(),
            pressure_reason_code: pressure.reason_code.clone(),
            pressure_policy_rule: pressure.policy_rule.clone(),
            pressure_disk_free_gb: pressure.disk_free_gb,
            pressure_disk_total_gb: pressure.disk_total_gb,
            pressure_disk_free_ratio: pressure.disk_free_ratio,
            pressure_build_disk_free_gb: pressure.build_disk_free_gb,
            pressure_build_disk_total_gb: pressure.build_disk_total_gb,
            pressure_disk_io_util_pct: pressure.disk_io_util_pct,
            pressure_memory_pressure: pressure.memory_pressure,
            pressure_telemetry_age_secs: pressure.telemetry_age_secs,
            pressure_telemetry_fresh: pressure.telemetry_fresh,
            bypass: bypass_store.get(&worker_id).cloned(),
            admin_disable: admin_disable.clone(),
        });

        // Generate issues based on worker state
        for mismatch in source_topology_mismatches {
            issues.push(Issue {
                severity: "error".to_string(),
                summary: format!("Worker '{worker_id}' cannot satisfy source topology canonical={} alias={}: {}", mismatch.topology.canonical_root, mismatch.topology.alias_root, mismatch.detail),
                remediation: Some("Safely reconcile the reported physical mappings after source owners retire, or select a compatible worker; then run rch workers capabilities --refresh. Existing aliases are never replaced automatically.".to_string()),
                worker_id: Some(worker_id.clone()),
            });
        }
        if let Some(disabled) = &admin_disable {
            issues.push(Issue {
                severity: "warning".to_string(),
                summary: format!(
                    "Worker '{worker_id}' is administratively disabled: {}",
                    disabled.describe(now_unix_ms)
                ),
                remediation: Some(format!(
                    "Review the recorded reason; run rch workers probe {worker_id} --verify-disabled <connectivity|cpu-v3|disk> for the relevant condition. Enable only after an operator confirms the reason no longer applies."
                )),
                worker_id: Some(worker_id.clone()),
            });
        } else if let Some(issue) = worker_issue(
            &worker_id,
            status,
            circuit_state,
            pressure.state,
            &pressure.reason_code,
            worker.disabled_reason().await.as_deref(),
        ) {
            issues.push(issue);
        }
    }

    // Calculate uptime
    let uptime_secs = ctx.started_at.elapsed().as_secs();

    // Get started_at as ISO 8601 (approximation using current time - uptime)
    let started_at = {
        use std::time::{SystemTime, UNIX_EPOCH};
        // Use unwrap_or_default to handle edge case of system time before UNIX_EPOCH
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // `saturating_sub` guards against a wall-clock jump backward (NTP
        // step) that would make `uptime_secs > now`. Plain subtraction
        // panics in debug and wraps in release, turning a harmless
        // displayed start time into a crash or a nonsensical date.
        let start = now.saturating_sub(uptime_secs);
        // Format as ISO 8601
        let dt = chrono::DateTime::from_timestamp(start as i64, 0).unwrap_or_else(chrono::Utc::now);
        dt.to_rfc3339()
    };

    // Get recent and active builds from history.
    let recent_builds = ctx.history.recent(20);
    issues.extend(cancellation_issues_from_recent_builds(&recent_builds));
    let active_builds = ctx.history.active_builds();
    issues.extend(active_build_issues_from_active_builds(&active_builds));
    let stats = ctx.history.stats();
    let test_stats = ctx.telemetry.test_run_stats().await;

    // Collect active alerts from the alert manager
    let alerts = ctx.alert_manager.active_alerts();

    // Update queue depth metric
    let queue_depth = ctx.history.queue_depth();
    if !cfg!(test) {
        metrics::set_build_queue_depth(queue_depth);
    }

    // Assemble the operator-facing remediation view from the live state above,
    // before `active_builds`/`worker_infos` are moved into the response.
    let remediation = build_remediation_view(
        &worker_infos,
        &active_builds,
        queue_depth,
        &alerts,
        Utc::now(),
    );

    let admission = restart_admission_snapshot(ctx, false).await;
    let readiness =
        PoolReadiness::observe(&admission, capacity.workers, capacity.slots, now_unix_ms);
    Ok(DaemonFullStatus {
        daemon: DaemonStatusInfo {
            pid: ctx.pid,
            uptime_secs,
            version: ctx.version.to_string(),
            socket_path: ctx.socket_path.clone(),
            started_at,
            workers_total: workers.len(),
            workers_healthy,
            slots_total,
            slots_available: readiness.total_available_slots,
        },
        admission,
        readiness,
        workers: worker_infos,
        active_builds: active_builds
            .into_iter()
            .map(|b| {
                let heartbeat_age_secs = b.heartbeat_age().as_secs();
                let progress_age_secs = b.progress_age().as_secs();
                ActiveBuild {
                    id: b.id,
                    id_text: b.id.to_string(),
                    project_id: b.project_id,
                    worker_id: b.worker_id,
                    command: b.command,
                    started_at: b.started_at,
                    last_heartbeat_at: b.last_heartbeat_at,
                    heartbeat_age_secs,
                    last_progress_at: b.last_progress_at,
                    progress_age_secs,
                    heartbeat_phase: heartbeat_phase_to_str(&b.heartbeat_phase).to_string(),
                    heartbeat_detail: b.heartbeat_detail,
                    heartbeat_counter: b.heartbeat_counter,
                    heartbeat_percent: b.heartbeat_percent,
                    slots: b.slots,
                    detector_hook_alive: b.detector_hook_alive,
                    detector_heartbeat_stale: b.detector_heartbeat_stale,
                    detector_progress_stale: b.detector_progress_stale,
                    detector_confidence: b.detector_confidence,
                    detector_build_age_secs: b.detector_build_age_secs,
                    detector_slots_owned: b.detector_slots_owned,
                    detector_last_evaluated_at: b.detector_last_evaluated_at,
                }
            })
            .collect(),
        queued_builds: ctx
            .history
            .queued_builds()
            .into_iter()
            .enumerate()
            .map(|(i, b)| {
                let wait_secs = b.queued_at_mono.elapsed().as_secs();
                QueuedBuild {
                    id: b.id,
                    id_text: b.id.to_string(),
                    project_id: b.project_id,
                    command: b.command,
                    queued_at: b.queued_at,
                    position: i + 1,
                    slots_needed: b.slots_needed,
                    estimated_start: b.estimated_start,
                    wait_time: format_wait_time(wait_secs),
                }
            })
            .collect(),
        recent_builds,
        issues,
        alerts,
        stats,
        test_stats,
        saved_time: ctx.history.saved_time_stats(),
        remediation,
    })
}

// ============================================================================
// Repo Convergence Handlers (bd-vvmd.3.5)
// ============================================================================

/// Build remediation suggestions based on worker convergence state.
fn convergence_remediation(state: &crate::repo_convergence::WorkerConvergenceState) -> Vec<String> {
    use crate::repo_convergence::ConvergenceDriftState;

    let wid = &state.worker_id;
    let mut hints = Vec::new();
    match state.current_state {
        ConvergenceDriftState::Ready => {}
        ConvergenceDriftState::Drifting => {
            if !state.missing_repos.is_empty() {
                hints.push(format!(
                    "Missing {} repo(s): {}",
                    state.missing_repos.len(),
                    state.missing_repos.join(", ")
                ));
            }
            hints.push(format!(
                "Preview with 'rch convergence dry-run {wid}' or repair with 'rch convergence repair {wid}'."
            ));
        }
        ConvergenceDriftState::Converging => {
            hints.push("Sync in progress — wait for completion.".into());
        }
        ConvergenceDriftState::Failed => {
            hints.push(format!(
                "Budget exhausted (attempts: {}, time: {}ms remaining).",
                state.attempt_budget_remaining, state.time_budget_remaining_ms
            ));
            hints.push(format!(
                "Preview with 'rch convergence dry-run {wid}' then reset with 'rch convergence repair {wid}'."
            ));
        }
        ConvergenceDriftState::Stale => {
            hints.push(format!(
                "No recent status check — inspect with 'rch convergence dry-run {wid}'."
            ));
        }
    }
    hints
}

/// Convert a WorkerConvergenceState into a JSON-safe view with remediation.
fn build_convergence_worker_view(
    state: &crate::repo_convergence::WorkerConvergenceState,
) -> ConvergenceWorkerView {
    let drift_confidence = state.drift_confidence();

    ConvergenceWorkerView {
        worker_id: state.worker_id.clone(),
        drift_state: state.current_state.to_string(),
        drift_confidence,
        required_repos: state.required_repos.clone(),
        synced_repos: state.synced_repos.clone(),
        missing_repos: state.missing_repos.clone(),
        attempt_budget_remaining: state.attempt_budget_remaining,
        time_budget_remaining_ms: state.time_budget_remaining_ms,
        last_status_check_unix_ms: state.last_status_check_unix_ms,
        remediation: convergence_remediation(state),
    }
}

/// Read-only evaluation of a worker's convergence scope, admission, ownership,
/// and path-allowlist safety shared by `/repo-convergence/dry-run` and
/// `/repo-convergence/repair` (`bd-vvmd.3.5`).
struct EvaluatedConvergenceScope {
    pool_config: Option<rch_common::WorkerConfig>,
    worker_admissible: bool,
    refusal_action: Option<&'static str>,
    refusal_reason: Option<String>,
    active_build_count: usize,
    tracked_state: Option<crate::repo_convergence::WorkerConvergenceState>,
    bound_closures: Vec<crate::repo_convergence::BoundClosure>,
    scoped_candidate_repos: Vec<String>,
    rejected_repos: Vec<String>,
    adapter_available: bool,
    prober: Option<Arc<dyn crate::repo_convergence::ConvergenceClosureProber>>,
}

async fn evaluate_worker_convergence_scope(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
) -> EvaluatedConvergenceScope {
    use std::collections::BTreeSet;

    let svc = &ctx.repo_convergence;
    let pool_workers = ctx.pool.all_workers().await;
    let pool_worker = ctx.pool.get(worker_id).await;
    let pool_config = match pool_worker.as_ref() {
        Some(w) => Some(w.config.read().await.clone()),
        None => None,
    };
    let pool_status = match pool_worker.as_ref() {
        Some(w) => Some(w.status().await),
        None => None,
    };
    let used_slots = pool_worker.as_ref().map_or(0, |w| w.used_slots());
    let history_active = ctx
        .history
        .active_builds()
        .into_iter()
        .filter(|b| b.worker_id == worker_id.as_str())
        .count();
    let active_build_count = history_active.max(usize::from(used_slots > 0));

    let (worker_admissible, refusal_action, refusal_reason) = match pool_status {
        Some(
            status @ (WorkerStatus::Disabled
            | WorkerStatus::Drained
            | WorkerStatus::Draining
            | WorkerStatus::Unreachable),
        ) => (
            false,
            Some("refused_worker_denied"),
            Some(format!(
                "Worker '{}' is {:?} and denied for convergence operations.",
                worker_id, status
            )),
        ),
        Some(_) => (true, None, None),
        None if !pool_workers.is_empty() => (
            false,
            Some("refused_unknown_worker"),
            Some(format!(
                "Worker '{}' is not registered in the daemon worker pool.",
                worker_id
            )),
        ),
        None => (true, None, None),
    };

    let tracked_state = svc.get_worker_state(worker_id).await;
    let bound_closures = svc.bound_closures_for_worker(worker_id).await;
    let configured_roots = svc.allowed_roots().await;
    let prober = svc.prober().await;
    let adapter_available = prober.is_some() && !rch_common::mock::is_mock_enabled();

    let mut candidate_set = BTreeSet::new();
    let mut rejected_set = BTreeSet::new();

    for closure in &bound_closures {
        let roots = svc.effective_allowed_roots_for_closure(closure).await;
        for repo in &closure.required_repos {
            match crate::repo_convergence::validate_probe_paths_against_allowlist(
                std::slice::from_ref(repo),
                &roots,
            ) {
                Ok(valid) => {
                    for p in valid {
                        candidate_set.insert(p);
                    }
                }
                Err(_) => {
                    rejected_set.insert(repo.clone());
                }
            }
        }
    }

    if let Some(ref ws) = tracked_state {
        for repo in ws.required_repos.iter().chain(ws.missing_repos.iter()) {
            let trimmed = repo.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.chars().any(char::is_control)
                || trimmed == "/"
                || std::path::Path::new(trimmed)
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                rejected_set.insert(trimmed.to_string());
                continue;
            }
            if !configured_roots.is_empty() {
                match crate::repo_convergence::validate_probe_paths_against_allowlist(
                    &[trimmed.to_string()],
                    &configured_roots,
                ) {
                    Ok(valid) => {
                        for p in valid {
                            candidate_set.insert(p);
                        }
                    }
                    Err(_) => {
                        rejected_set.insert(trimmed.to_string());
                    }
                }
            } else if trimmed.starts_with('/') {
                // Fail closed when absolute paths are present without an explicit allowlist.
                rejected_set.insert(trimmed.to_string());
            } else if !rejected_set.contains(trimmed) {
                candidate_set.insert(trimmed.to_string());
            }
        }
    }

    EvaluatedConvergenceScope {
        pool_config,
        worker_admissible,
        refusal_action,
        refusal_reason,
        active_build_count,
        tracked_state,
        bound_closures,
        scoped_candidate_repos: candidate_set.into_iter().collect(),
        rejected_repos: rejected_set.into_iter().collect(),
        adapter_available,
        prober,
    }
}

/// Handle GET /repo-convergence/status — full convergence dashboard.
///
/// `pub(crate)` because the tailnet API (`http_api.rs`) serves the same body
/// on `GET /repo-convergence/status`.
pub(crate) async fn handle_repo_convergence_status(
    ctx: &DaemonContext,
    worker_id: Option<&WorkerId>,
) -> ApiResponse<RepoConvergenceStatusResponse> {
    let svc = &ctx.repo_convergence;
    let mut untracked_workers = Vec::new();

    let workers: Vec<ConvergenceWorkerView> = if let Some(wid) = worker_id {
        match svc.get_worker_state(wid).await {
            Some(ws) => vec![build_convergence_worker_view(&ws)],
            None => {
                let remediation = if let Some(pool_w) = ctx.pool.get(wid).await {
                    let st = pool_w.status().await;
                    if matches!(st, WorkerStatus::Disabled | WorkerStatus::Drained) {
                        format!(
                            "Worker '{}' is {:?}; no convergence data recorded.",
                            wid, st
                        )
                    } else {
                        format!(
                            "No convergence data for '{}' yet — run 'rch convergence dry-run {}'.",
                            wid, wid
                        )
                    }
                } else {
                    "No convergence data — run status refresh.".into()
                };
                let rec = svc.reconciliation();
                // Worker not tracked — return explicit Stale view (never Ready).
                vec![ConvergenceWorkerView {
                    worker_id: wid.as_str().to_string(),
                    drift_state: "stale".into(),
                    drift_confidence: 0.0,
                    required_repos: vec![],
                    synced_repos: vec![],
                    missing_repos: vec![],
                    attempt_budget_remaining: rec.max_attempts,
                    time_budget_remaining_ms: rec.time_budget_secs.saturating_mul(1_000),
                    last_status_check_unix_ms: 0,
                    remediation: vec![remediation],
                }]
            }
        }
    } else {
        let all = svc.get_all_worker_states().await;
        let tracked_ids: std::collections::HashSet<&str> =
            all.iter().map(|ws| ws.worker_id.as_str()).collect();
        for w in ctx.pool.all_workers().await {
            let status = w.status().await;
            if matches!(status, WorkerStatus::Disabled | WorkerStatus::Drained) {
                continue;
            }
            let wid = w.config.read().await.id.as_str().to_string();
            if !tracked_ids.contains(wid.as_str()) {
                untracked_workers.push(wid);
            }
        }
        untracked_workers.sort();
        untracked_workers.dedup();
        all.iter().map(build_convergence_worker_view).collect()
    };

    // Build summary counts.
    let mut summary = ConvergenceSummary {
        total_workers: workers.len(),
        ready: 0,
        drifting: 0,
        converging: 0,
        failed: 0,
        stale: 0,
    };
    for w in &workers {
        match w.drift_state.as_str() {
            "ready" => summary.ready += 1,
            "drifting" => summary.drifting += 1,
            "converging" => summary.converging += 1,
            "failed" => summary.failed += 1,
            _ => summary.stale += 1,
        }
    }

    let recent_outcomes = svc.get_recent_outcomes(20).await;

    let status = if summary.failed > 0 {
        "degraded"
    } else if summary.drifting > 0 || summary.converging > 0 {
        "converging"
    } else if summary.total_workers == 0 || summary.stale == summary.total_workers {
        "unknown"
    } else if !untracked_workers.is_empty() || summary.stale > 0 {
        "partial"
    } else {
        "healthy"
    };

    ApiResponse::Ok(RepoConvergenceStatusResponse {
        status: status.into(),
        workers,
        recent_outcomes,
        summary,
        untracked_workers,
    })
}

/// Handle GET /repo-convergence/dry-run — strictly read-only simulation of what
/// convergence would do, returning the exact scoped candidate set and reasons.
/// Guarantees zero writes on preview or refusal (`bd-vvmd.3.5`).
async fn handle_repo_convergence_dry_run(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
) -> ApiResponse<RepoConvergenceDryRunResponse> {
    use crate::repo_convergence::ConvergenceDriftState;

    let svc = &ctx.repo_convergence;
    let has_budget = svc.has_budget(worker_id).await;
    let scope = evaluate_worker_convergence_scope(ctx, worker_id).await;
    let bound_closure_keys: Vec<String> = scope
        .bound_closures
        .iter()
        .map(|c| c.closure_key.clone())
        .collect();

    let (current_state, missing_repos, attempt_budget, time_budget, mut remediation) =
        match scope.tracked_state.as_ref() {
            Some(ws) => (
                ws.current_state.to_string(),
                ws.missing_repos.clone(),
                ws.attempt_budget_remaining,
                ws.time_budget_remaining_ms,
                convergence_remediation(ws),
            ),
            None => {
                let rec = svc.reconciliation();
                (
                    "stale".to_string(),
                    vec![],
                    rec.max_attempts,
                    rec.time_budget_secs.saturating_mul(1_000),
                    vec!["No convergence data — run status refresh.".into()],
                )
            }
        };

    // 1. Refuse denied or unknown pool workers without writing anything.
    if !scope.worker_admissible {
        let reason = scope
            .refusal_reason
            .unwrap_or_else(|| format!("Worker '{}' is not admissible.", worker_id));
        return ApiResponse::Ok(RepoConvergenceDryRunResponse {
            status: "refused".into(),
            worker_id: worker_id.as_str().to_string(),
            current_state,
            missing_repos,
            has_budget,
            attempt_budget_remaining: attempt_budget,
            time_budget_remaining_ms: time_budget,
            would_attempt: false,
            reason: reason.clone(),
            remediation: vec![reason],
            scoped_candidate_repos: scope.scoped_candidate_repos,
            rejected_repos: scope.rejected_repos,
            bound_closures: bound_closure_keys,
            adapter_available: scope.adapter_available,
            worker_admissible: false,
            active_build_count: scope.active_build_count,
            preview_only: true,
        });
    }

    // 2. Refuse untrusted / out-of-allowlist paths locally before any remote probe.
    if !scope.rejected_repos.is_empty() {
        let reason = format!(
            "Refused {} untrusted repo path(s) outside allowed roots: {}",
            scope.rejected_repos.len(),
            scope.rejected_repos.join(", ")
        );
        return ApiResponse::Ok(RepoConvergenceDryRunResponse {
            status: "refused".into(),
            worker_id: worker_id.as_str().to_string(),
            current_state,
            missing_repos,
            has_budget,
            attempt_budget_remaining: attempt_budget,
            time_budget_remaining_ms: time_budget,
            would_attempt: false,
            reason: reason.clone(),
            remediation: vec![reason],
            scoped_candidate_repos: scope.scoped_candidate_repos,
            rejected_repos: scope.rejected_repos,
            bound_closures: bound_closure_keys,
            adapter_available: scope.adapter_available,
            worker_admissible: true,
            active_build_count: scope.active_build_count,
            preview_only: true,
        });
    }

    // 3. Defer if an active build currently holds ownership on this worker.
    if scope.active_build_count > 0 {
        let reason = format!(
            "Worker '{}' has {} active build(s); convergence repair deferred until active build ownership clears.",
            worker_id, scope.active_build_count
        );
        remediation.insert(0, reason.clone());
        return ApiResponse::Ok(RepoConvergenceDryRunResponse {
            status: "ok".into(),
            worker_id: worker_id.as_str().to_string(),
            current_state,
            missing_repos,
            has_budget,
            attempt_budget_remaining: attempt_budget,
            time_budget_remaining_ms: time_budget,
            would_attempt: false,
            reason,
            remediation,
            scoped_candidate_repos: scope.scoped_candidate_repos,
            rejected_repos: scope.rejected_repos,
            bound_closures: bound_closure_keys,
            adapter_available: scope.adapter_available,
            worker_admissible: true,
            active_build_count: scope.active_build_count,
            preview_only: true,
        });
    }

    if !scope.adapter_available && !bound_closure_keys.is_empty() {
        remediation.push(
            "Read-only convergence observation adapter unavailable; repair will reset state without live probe refresh."
                .into(),
        );
    }

    let (would_attempt, reason) = match scope.tracked_state.as_ref() {
        Some(ws) => match ws.current_state {
            ConvergenceDriftState::Ready => (false, "Worker is already converged.".into()),
            ConvergenceDriftState::Drifting => {
                if has_budget {
                    let adapter_note = if !scope.adapter_available && !bound_closure_keys.is_empty()
                    {
                        " (observation adapter unavailable; reset only)"
                    } else {
                        ""
                    };
                    (
                        true,
                        format!(
                            "Would reset and re-verify {} scoped candidate repo(s) ({} missing){}.",
                            scope.scoped_candidate_repos.len(),
                            ws.missing_repos.len(),
                            adapter_note
                        ),
                    )
                } else {
                    (false, "Budget exhausted — cannot attempt sync.".into())
                }
            }
            ConvergenceDriftState::Converging => (false, "Sync already in progress.".into()),
            ConvergenceDriftState::Failed => (
                false,
                format!(
                    "Budget exhausted — manual repair ('rch convergence repair {}') required.",
                    worker_id
                ),
            ),
            ConvergenceDriftState::Stale => {
                let adapter_note = if !scope.adapter_available && !bound_closure_keys.is_empty() {
                    " (observation adapter unavailable)"
                } else {
                    ""
                };
                (
                    true,
                    format!(
                        "Stale convergence state — would refresh {} scoped repo(s){}.",
                        scope.scoped_candidate_repos.len(),
                        adapter_note
                    ),
                )
            }
        },
        None => (
            true,
            "No convergence data — would attempt fresh status check and sync.".into(),
        ),
    };

    ApiResponse::Ok(RepoConvergenceDryRunResponse {
        status: "ok".into(),
        worker_id: worker_id.as_str().to_string(),
        current_state,
        missing_repos,
        has_budget,
        attempt_budget_remaining: attempt_budget,
        time_budget_remaining_ms: time_budget,
        would_attempt,
        reason,
        remediation,
        scoped_candidate_repos: scope.scoped_candidate_repos,
        rejected_repos: scope.rejected_repos,
        bound_closures: bound_closure_keys,
        adapter_available: scope.adapter_available,
        worker_admissible: true,
        active_build_count: 0,
        preview_only: true,
    })
}

/// Execute a scheduler-admitted live load canary (`POST /self-test/load-canary`, `bd-tx1bf`).
///
/// Runs through the real daemon scheduler, capacity queue, and durable
/// `BuildHistory` ownership, verifies remote toolchain execution without
/// falling back to a local build, always releases its admitted slots/build_id,
/// and returns an authoritative [`rch_common::storm_control::LoadCanaryReceipt`].
async fn execute_load_canary_on_worker(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
    timeout: Duration,
) -> Result<()> {
    if rch_common::mock::is_mock_enabled() {
        tokio::time::sleep(Duration::from_millis(20)).await;
        return Ok(());
    }
    let worker = ctx
        .pool
        .get(worker_id)
        .await
        .ok_or_else(|| anyhow!("admitted worker '{}' disappeared from pool", worker_id))?;
    let worker_config = worker.config.read().await.clone();
    let deadline = tokio::time::Instant::now() + timeout;
    let cmd = "rustc --version";

    let result = if let Some(pool) = ctx.worker_selector.ssh_pool.as_ref() {
        pool.run_with_timeout_until(&worker_config, cmd, timeout, deadline)
            .await?
    } else {
        let ssh_options = rch_common::SshOptions {
            connect_timeout: timeout,
            command_timeout: timeout,
            control_master: false,
            ..Default::default()
        };
        let mut client = rch_common::SshClient::new(worker_config, ssh_options);
        client.connect().await?;
        let out = client.execute(cmd).await;
        let _ = client.disconnect().await;
        out?
    };
    anyhow::ensure!(
        result.success(),
        "remote load canary exited {} on {}: {}",
        result.exit_code,
        worker_id,
        result.stderr.trim()
    );
    Ok(())
}

async fn handle_self_test_load_canary(
    ctx: &DaemonContext,
    request: LoadCanaryRequest,
) -> Result<rch_common::storm_control::LoadCanaryReceipt> {
    use rch_common::storm_control::{LiveDisposition, LoadCanaryReceipt};

    let timeout_secs = request.timeout_secs.clamp(1, 600);
    let slots = request.slots.clamp(1, 8);
    let selection_request = SelectionRequest {
        project: format!("rch-load-canary-{}", request.submission_id),
        command: Some("rustc --version".to_string()),
        command_priority: CommandPriority::Normal,
        estimated_cores: slots,
        disk_headroom_gib: 0,
        disk_observation_version: 0,
        preferred_workers: request.worker_id.into_iter().map(WorkerId::new).collect(),
        toolchain: None,
        required_runtime: RequiredRuntime::Rust,
        classification_duration_us: None,
        hook_pid: None,
        job_mode: false,
        required_tools: Vec::new(),
        source_topology: None,
        isolated_source: false,
    };

    let mut queue_obs = SelectionQueueObservation::default();
    let (selection, reason_override) = handle_select_worker_request_inner(
        ctx,
        selection_request,
        false,
        true,
        QueueWait::Standard(Some(timeout_secs)),
        Some(request.submission_id.clone()),
        false,
        None,
        Some(&mut queue_obs),
    )
    .await?;
    let (decision, default_reason) = classify_selection_admission(&selection);
    let reason_label = reason_override.unwrap_or(default_reason);
    rch_telemetry::remediation::record_admission(decision, reason_label);

    let Some(selected) = selection.worker else {
        let disposition = match &selection.reason {
            SelectionReason::SelectionError(msg)
                if msg == "cancelled" || msg == "job_cancelled_before_start" =>
            {
                LiveDisposition::Cancelled
            }
            _ => LiveDisposition::ProofRefused,
        };
        return Ok(LoadCanaryReceipt {
            submission_id: request.submission_id,
            disposition,
            selected_worker: None,
            remote_job_id: None,
            admitted_slots: 0,
            queued: queue_obs.queued,
            queue_depth: queue_obs.queue_depth,
            queue_wait_ms: queue_obs.queue_wait_ms,
            runtime_ms: 0,
            canary_verified: false,
            reason: reason_label.to_string(),
            detail: Some(selection.reason.to_string()),
        });
    };

    let admitted_slots = selected.reserved_slots.unwrap_or(slots);

    let Some(build_id) = selection.build_id else {
        ctx.pool.release_slots(&selected.id, admitted_slots).await;
        return Ok(LoadCanaryReceipt {
            submission_id: request.submission_id,
            disposition: LiveDisposition::ProofRefused,
            selected_worker: None,
            remote_job_id: None,
            admitted_slots: 0,
            queued: queue_obs.queued,
            queue_depth: queue_obs.queue_depth,
            queue_wait_ms: queue_obs.queue_wait_ms,
            runtime_ms: 0,
            canary_verified: false,
            reason: "missing_build_id".to_string(),
            detail: Some(
                "Scheduler selected a worker without issuing a durable build_id".to_string(),
            ),
        });
    };

    let exec_started = Instant::now();
    let exec_timeout = Duration::from_secs(timeout_secs);
    let exec_result = execute_load_canary_on_worker(ctx, &selected.id, exec_timeout).await;
    let runtime_ms = u64::try_from(exec_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let exit_code = if exec_result.is_ok() { 0 } else { 1 };

    // Always release admitted slots and durable BuildHistory ownership.
    if let Err(release_err) = handle_release_worker_from(
        ctx,
        ReleaseRequest {
            worker_id: selected.id.clone(),
            slots: admitted_slots,
            build_id: Some(build_id),
            exit_code: Some(exit_code),
            duration_ms: Some(runtime_ms),
            bytes_transferred: None,
            transfer: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            local_wrapper_id: Some(request.submission_id.clone()),
            timing: None,
            worker_fault: exec_result.is_err(),
            worker_disk_full: false,
            worker_disk_roots: Vec::new(),
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_source_topology_mismatch: None,
        },
        None,
        false,
    )
    .await
    {
        // Do NOT call `ctx.pool.release_slots` here: `handle_release_worker_from`
        // may return `Err` after slots were already released (e.g. quarantine
        // journal error), or while `BuildHistory` still owns `build_id`.
        warn!(
            worker = %selected.id,
            build_id,
            admitted_slots,
            error = %release_err,
            "load canary release returned error"
        );
    }

    match exec_result {
        Ok(()) => Ok(LoadCanaryReceipt {
            submission_id: request.submission_id,
            disposition: LiveDisposition::Remote,
            selected_worker: Some(selected.id.to_string()),
            remote_job_id: Some(build_id),
            admitted_slots,
            queued: queue_obs.queued,
            queue_depth: queue_obs.queue_depth,
            queue_wait_ms: queue_obs.queue_wait_ms,
            runtime_ms,
            canary_verified: true,
            reason: "admitted_and_verified".to_string(),
            detail: None,
        }),
        Err(error) => Ok(LoadCanaryReceipt {
            submission_id: request.submission_id,
            disposition: LiveDisposition::ProofRefused,
            selected_worker: None,
            remote_job_id: None,
            admitted_slots: 0,
            queued: queue_obs.queued,
            queue_depth: queue_obs.queue_depth,
            queue_wait_ms: queue_obs.queue_wait_ms,
            runtime_ms,
            canary_verified: false,
            reason: "canary_remote_execution_failed".to_string(),
            detail: Some(format!("{error:#}")),
        }),
    }
}

/// Handle POST /repo-convergence/repair — separately authorized targeted repair.
///
/// Revalidates worker identity, pool admission status, active build ownership,
/// and path-allowlist safety BEFORE mutating any state (zero writes on refusal).
/// After resetting convergence state and budgets, refreshes from independent
/// read-only observation when a prober and active canonical bound closures are
/// present (`bd-vvmd.3.5`).
async fn handle_repo_convergence_repair(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
) -> ApiResponse<RepoConvergenceRepairResponse> {
    let svc = &ctx.repo_convergence;
    let scope = evaluate_worker_convergence_scope(ctx, worker_id).await;
    let audit_id = format!("conv-repair-{}", uuid::Uuid::new_v4());
    let now_ms = chrono::Utc::now().timestamp_millis();
    let current_state_str = scope
        .tracked_state
        .as_ref()
        .map_or_else(|| "stale".to_string(), |ws| ws.current_state.to_string());

    let emit_and_return = |resp: RepoConvergenceRepairResponse| {
        svc.emit_repair_audit(&crate::repo_convergence::ConvergenceRepairAuditEvent {
            audit_id: resp.audit_id.clone(),
            worker_id: resp.worker_id.clone(),
            action: resp.action.clone(),
            status: resp.status.clone(),
            previous_state: resp.previous_state.clone(),
            new_state: resp.new_state.clone(),
            scoped_repos: resp.scoped_repos.clone(),
            refreshed_from_observation: resp.refreshed_from_observation,
            probe_error: resp.probe_error.clone(),
            timestamp_unix_ms: now_ms,
        });
        ApiResponse::Ok(resp)
    };

    // 1. Revalidate worker identity and admission status (zero writes on refusal).
    if !scope.worker_admissible {
        let action = scope.refusal_action.unwrap_or("refused_worker_denied");
        let message = scope
            .refusal_reason
            .unwrap_or_else(|| format!("Worker '{}' is denied for repair.", worker_id));
        return emit_and_return(RepoConvergenceRepairResponse {
            status: "refused".into(),
            worker_id: worker_id.as_str().to_string(),
            action: action.into(),
            previous_state: current_state_str.clone(),
            new_state: current_state_str,
            message,
            scoped_repos: scope.scoped_candidate_repos,
            refreshed_from_observation: false,
            probe_error: None,
            audit_id,
        });
    }

    // 2. Revalidate path allowlist safety before any mutation (zero writes on refusal).
    if !scope.rejected_repos.is_empty() {
        let message = format!(
            "Refused untrusted repo path(s) outside allowed roots: {}",
            scope.rejected_repos.join(", ")
        );
        return emit_and_return(RepoConvergenceRepairResponse {
            status: "refused".into(),
            worker_id: worker_id.as_str().to_string(),
            action: "refused_untrusted_path".into(),
            previous_state: current_state_str.clone(),
            new_state: current_state_str,
            message,
            scoped_repos: scope.scoped_candidate_repos,
            refreshed_from_observation: false,
            probe_error: None,
            audit_id,
        });
    }

    // 3. Revalidate active build ownership before mutating worker state.
    if scope.active_build_count > 0 {
        let message = format!(
            "Refused repair: worker '{}' has {} active build(s) holding ownership.",
            worker_id, scope.active_build_count
        );
        return emit_and_return(RepoConvergenceRepairResponse {
            status: "refused".into(),
            worker_id: worker_id.as_str().to_string(),
            action: "refused_active_build_ownership".into(),
            previous_state: current_state_str.clone(),
            new_state: current_state_str,
            message,
            scoped_repos: scope.scoped_candidate_repos,
            refreshed_from_observation: false,
            probe_error: None,
            audit_id,
        });
    }

    // 4. Atomically enter repair (refusing concurrent repair while already
    // `Converging`), reset tracked state & budgets, then refresh from
    // independent read-only observation within a bounded wall-clock budget.
    let will_probe =
        scope.pool_config.is_some() && !scope.bound_closures.is_empty() && scope.prober.is_some();
    match svc.begin_repair_worker(worker_id, will_probe).await {
        Err(refusal_action) => {
            let message = format!(
                "Refused repair: convergence repair or sync is already in progress on worker '{}'.",
                worker_id
            );
            emit_and_return(RepoConvergenceRepairResponse {
                status: "refused".into(),
                worker_id: worker_id.as_str().to_string(),
                action: refusal_action.into(),
                previous_state: current_state_str.clone(),
                new_state: current_state_str,
                message,
                scoped_repos: scope.scoped_candidate_repos,
                refreshed_from_observation: false,
                probe_error: None,
                audit_id,
            })
        }
        Ok(Some(previous_state)) => {
            let mut refreshed_from_observation = false;
            let mut refreshed_count = 0usize;
            let mut probe_errors: Vec<String> = Vec::new();

            if let Some(ref worker_cfg) = scope.pool_config
                && !scope.bound_closures.is_empty()
            {
                if let Some(ref prober) = scope.prober {
                    // Bound total synchronous repair probing under the Unix-socket
                    // command I/O timeout so multi-closure repairs never hang.
                    let repair_deadline = Instant::now() + Duration::from_secs(7);
                    let per_probe_cap = Duration::from_secs(5);
                    for closure in &scope.bound_closures {
                        let remaining = repair_deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            let err = "independent observation repair deadline exceeded (7000ms)"
                                .to_string();
                            let obs_now_ms = chrono::Utc::now().timestamp_millis();
                            svc.record_background_probe_failure(
                                worker_id, closure, &err, obs_now_ms, 30_000, 600_000,
                            )
                            .await;
                            probe_errors.push(format!("{}: {}", closure.closure_key, err));
                            continue;
                        }
                        let probe_timeout = remaining.min(per_probe_cap);
                        let roots = svc.effective_allowed_roots_for_closure(closure).await;
                        let validated_paths =
                            match crate::repo_convergence::validate_probe_paths_against_allowlist(
                                &closure.required_repos,
                                &roots,
                            ) {
                                Ok(paths) => paths,
                                Err(err) => {
                                    let obs_now_ms = chrono::Utc::now().timestamp_millis();
                                    svc.record_background_probe_failure(
                                        worker_id, closure, &err, obs_now_ms, 30_000, 600_000,
                                    )
                                    .await;
                                    probe_errors.push(format!("{}: {}", closure.closure_key, err));
                                    continue;
                                }
                            };
                        match tokio::time::timeout(
                            probe_timeout,
                            prober.probe_closure(
                                worker_cfg,
                                closure,
                                &validated_paths,
                                probe_timeout,
                            ),
                        )
                        .await
                        {
                            Ok(Ok(outcome)) => {
                                let obs_now_ms = chrono::Utc::now().timestamp_millis();
                                svc.record_repair_refresh_observation(
                                    worker_id, closure, &outcome, obs_now_ms,
                                )
                                .await;
                                refreshed_count += 1;
                                refreshed_from_observation = true;
                            }
                            Ok(Err(err)) => {
                                let obs_now_ms = chrono::Utc::now().timestamp_millis();
                                svc.record_background_probe_failure(
                                    worker_id, closure, &err, obs_now_ms, 30_000, 600_000,
                                )
                                .await;
                                probe_errors.push(format!("{}: {}", closure.closure_key, err));
                            }
                            Err(_) => {
                                let err = format!(
                                    "independent observation probe timed out after {}ms",
                                    probe_timeout.as_millis()
                                );
                                let obs_now_ms = chrono::Utc::now().timestamp_millis();
                                svc.record_background_probe_failure(
                                    worker_id, closure, &err, obs_now_ms, 30_000, 600_000,
                                )
                                .await;
                                probe_errors.push(format!("{}: {}", closure.closure_key, err));
                            }
                        }
                    }
                } else {
                    probe_errors.push(
                        "convergence_adapter_unavailable: no read-only observation prober configured"
                            .to_string(),
                    );
                }
            }

            let new_state = if will_probe {
                svc.finish_repair_worker(worker_id, !probe_errors.is_empty())
                    .await
            } else {
                svc.get_drift_state(worker_id).await
            };
            if new_state == crate::repo_convergence::ConvergenceDriftState::Ready {
                ctx.alert_manager
                    .handle_repo_convergence_recovered(worker_id.as_str());
            }
            let probe_error = if probe_errors.is_empty() {
                None
            } else {
                Some(probe_errors.join("; "))
            };
            let (status, action, message) = if let Some(ref err) = probe_error {
                if refreshed_count > 0 {
                    (
                        "partial",
                        "reset_and_partial_refresh",
                        format!(
                            "Worker convergence state reset from {} to {}; {} closure(s) refreshed, partial probe failure: {}",
                            previous_state, new_state, refreshed_count, err
                        ),
                    )
                } else {
                    (
                        "degraded",
                        "reset_without_refresh",
                        format!(
                            "Worker convergence state reset from {} to {}; independent observation refresh unavailable/failed: {}",
                            previous_state, new_state, err
                        ),
                    )
                }
            } else if refreshed_from_observation {
                (
                    "ok",
                    "reset_and_refreshed",
                    format!(
                        "Worker convergence state reset from {} and independently refreshed to {} ({} closure(s)).",
                        previous_state, new_state, refreshed_count
                    ),
                )
            } else {
                (
                    "ok",
                    "reset_convergence",
                    format!(
                        "Worker convergence state reset from {} to {}.",
                        previous_state, new_state
                    ),
                )
            };

            emit_and_return(RepoConvergenceRepairResponse {
                status: status.into(),
                worker_id: worker_id.as_str().to_string(),
                action: action.into(),
                previous_state: previous_state.to_string(),
                new_state: new_state.to_string(),
                message,
                scoped_repos: scope.scoped_candidate_repos,
                refreshed_from_observation,
                probe_error,
                audit_id,
            })
        }
        Ok(None) => emit_and_return(RepoConvergenceRepairResponse {
            status: "noop".into(),
            worker_id: worker_id.as_str().to_string(),
            action: "none".into(),
            previous_state: "stale".into(),
            new_state: "stale".into(),
            message:
                "Worker not tracked — no authenticated build convergence observations recorded yet."
                    .into(),
            scoped_repos: scope.scoped_candidate_repos,
            refreshed_from_observation: false,
            probe_error: if !scope.adapter_available && !scope.bound_closures.is_empty() {
                Some(
                    "convergence_adapter_unavailable: no read-only observation prober configured"
                        .to_string(),
                )
            } else {
                None
            },
            audit_id,
        }),
    }
}

/// Handle POST /repo-convergence/observe — ingest an authenticated per-build
/// repository convergence observation (`bd-vvmd.3.2`).
///
/// Authenticates the report against the daemon's active remote build ownership
/// (`build_id`, `worker_id`, `local_wrapper_id`) and live worker pool before
/// updating `RepoConvergenceService`. Unauthenticated, cross-incarnation, or
/// reordered observations are rejected cleanly without mutating state.
async fn handle_repo_convergence_observe(
    ctx: &DaemonContext,
    observation: RepoConvergenceObservationRequest,
) -> RepoConvergenceObservationResponse {
    let worker_id_str = observation.worker_id.clone();
    let build_id = observation.build_id;
    let reject = |reason: String| RepoConvergenceObservationResponse {
        status: "rejected".into(),
        worker_id: worker_id_str.clone(),
        build_id,
        drift_state: None,
        accepted: false,
        reason: Some(reason),
    };

    if let Err(err) = observation.validate() {
        return reject(err);
    }
    if ctx.history.ownership_failed() {
        return reject("durable ownership uncertain; restart required".into());
    }

    let wid = WorkerId::new(&observation.worker_id);
    if ctx.pool.get(&wid).await.is_none() {
        return reject(format!("unknown worker {}", observation.worker_id));
    }

    let Some(active) = ctx.history.active_build(build_id) else {
        return reject(format!("build {build_id} is not an active remote build"));
    };
    if active.location != BuildLocation::Remote
        || active.worker_id != observation.worker_id
        || active.local_wrapper_id.as_deref() != Some(observation.local_wrapper_id.as_str())
    {
        return reject("build ownership mismatch".into());
    }
    if active.recovered_from_prior_incarnation {
        return reject("daemon_incarnation_mismatch".into());
    }
    if observation.namespace.trim().starts_with("canonical:") {
        let allowed_roots = ctx.repo_convergence.allowed_roots().await;
        if !allowed_roots.is_empty()
            && let Err(err) = crate::repo_convergence::validate_probe_paths_against_allowlist(
                &observation.required_repos,
                &allowed_roots,
            )
        {
            return reject(format!("allowlist_violation: {err}"));
        }
    }

    match ctx
        .repo_convergence
        .record_build_observation(&observation)
        .await
    {
        Ok(result) => RepoConvergenceObservationResponse {
            status: if result.accepted {
                "ok".into()
            } else {
                "ignored".into()
            },
            worker_id: worker_id_str,
            build_id,
            drift_state: Some(result.drift_state.to_string()),
            accepted: result.accepted,
            reason: Some(result.reason),
        },
        Err(err) => reject(err),
    }
}

#[cfg(test)]
#[allow(clippy::assertions_on_constants)]
mod tests {
    use super::*;
    use crate::disk_pressure::{PressureAssessment, PressureConfidence, PressureState};
    use crate::history::BuildHistory;
    use crate::selection::WorkerSelector;
    use crate::self_test::{SelfTestHistory, SelfTestService};
    use crate::telemetry::TelemetryStore;
    use crate::workers::{WorkerCapabilitiesInfo, WorkerPool, WorkerStateResponse};
    use crate::{
        benchmark_queue::BenchmarkQueue,
        benchmark_scheduler::{BenchmarkScheduler, BenchmarkTriggerHandle, SchedulerConfig},
        events::EventBus,
    };
    use chrono::Duration as ChronoDuration;
    use rch_common::test_guard;
    use rch_common::{
        BuildCancellationMetadata, BuildCancellationWorkerHealth, SelfTestConfig,
        WorkerCapabilities,
    };
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn make_test_context(pool: WorkerPool) -> DaemonContext {
        let history = Arc::new(SelfTestHistory::new(
            crate::self_test::DEFAULT_RUN_CAPACITY,
            crate::self_test::DEFAULT_RESULT_CAPACITY,
        ));
        let self_test = Arc::new(SelfTestService::new(
            pool.clone(),
            SelfTestConfig::default(),
            history,
        ));
        let alert_manager = Arc::new(crate::alerts::AlertManager::new(
            crate::alerts::AlertConfig::default(),
        ));
        let events = EventBus::new(16);
        let history = Arc::new(BuildHistory::new(100));
        let admission_state = RestartAdmissionState::default();
        let incarnation = admission_state.incarnation().to_owned();
        let repo_convergence = Arc::new(
            crate::repo_convergence::RepoConvergenceService::with_reconciliation_and_incarnation(
                events.clone(),
                rch_common::remediation_config::ReconciliationConfig::default(),
                incarnation,
            ),
        );
        let mut selector = WorkerSelector::new();
        selector.set_build_history(history.clone());
        selector.set_repo_convergence(repo_convergence.clone());
        DaemonContext {
            pool,
            worker_selector: Arc::new(selector),
            history,
            telemetry: Arc::new(TelemetryStore::new(Duration::from_secs(300), None)),
            benchmark_queue: Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5))),
            benchmark_trigger: make_test_benchmark_trigger(),
            repo_convergence,
            cancellation: Arc::new(crate::cancellation::CancellationOrchestrator::new(
                crate::cancellation::CancellationConfig::default(),
                events.clone(),
            )),
            events,
            self_test,
            alert_manager,
            started_at: Instant::now(),
            socket_path: "/tmp/test.sock".to_string(),
            version: "0.1.0",
            pid: 1234,
            queue_timeout_secs: 300,
            bypass_store: None,
            admin_disable_store: None,
            workers_config_path: None,
            client_lease_dir: crate::test_client_lease_directory(),
            client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
            client_lease_census: Default::default(),
            admission_barrier: Arc::new(tokio::sync::RwLock::new(admission_state)),
        }
    }

    fn make_test_benchmark_trigger() -> BenchmarkTriggerHandle {
        let pool = WorkerPool::new();
        let telemetry = Arc::new(TelemetryStore::new(Duration::from_secs(300), None));
        let (scheduler, handle) = BenchmarkScheduler::new(
            SchedulerConfig::default(),
            pool,
            telemetry,
            EventBus::new(16),
        );
        let scheduler = Arc::new(scheduler);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(scheduler.run());
        }
        handle
    }

    fn replace_test_history(ctx: &mut DaemonContext, history: BuildHistory) {
        let history = Arc::new(history);
        Arc::make_mut(&mut ctx.worker_selector).set_build_history(Arc::clone(&history));
        ctx.history = history;
    }

    async fn set_test_build_disk(pool: &WorkerPool, worker_id: &str, free_gib: f64) {
        let worker = pool.get(&WorkerId::new(worker_id)).await.unwrap();
        let mut capabilities = worker.capabilities().await;
        capabilities.build_disk_free_gb = Some(free_gib);
        capabilities.build_disk_total_gb = Some(200.0);
        // A `remote_base` override is a second required build root. Since
        // 3de1c974 pressure is Critical until a probe measures it, so a healthy
        // probe of such a worker reports both filesystems.
        if let Some(staging) = capabilities.staging_disk.as_mut() {
            staging.free_gb = Some(free_gib);
            staging.total_gb = Some(200.0);
        }
        worker.set_capabilities(capabilities).await;
    }

    /// Interrupt the actual waiting handler only after its queue row is durable,
    /// then construct a fresh history manager exactly as daemon startup does.
    async fn queue_resume_fixture(
        queue_timeout_secs: u64,
    ) -> (
        tempfile::TempDir,
        DaemonContext,
        SelectionRequest,
        String,
        u64,
    ) {
        let hook_pid = crate::history::observable_test_process_id();
        assert!(
            crate::history::process_identity(hook_pid).is_some() && is_process_alive(hook_pid),
            "queue resume integration requires one PID namespace for procfs and kill(0): \
             getpid={}, procfs owner={hook_pid}; the live test owner must pass both unchanged production checks",
            std::process::id(),
        );
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("requested", 4)).await;
        set_test_build_disk(&pool, "requested", 100.0).await;
        assert!(
            pool.get(&WorkerId::new("requested"))
                .await
                .unwrap()
                .reserve_slots(4)
                .await
        );
        let mut ctx = make_test_context(pool);
        ctx.queue_timeout_secs = queue_timeout_secs;
        replace_test_history(
            &mut ctx,
            BuildHistory::new(10).with_persistence(path.clone()),
        );
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            project: "resume-project".into(),
            command: Some("cargo build".into()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("requested")],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: Some(9),
            job_mode: false,
            required_tools: vec![],
            hook_pid: Some(hook_pid),
        };
        let wrapper = format!("rchw-{}", Uuid::new_v4());
        let old_ctx = ctx.clone();
        let old_request = request.clone();
        let old_wrapper = wrapper.clone();
        let waiter = tokio::spawn(async move {
            handle_select_worker_with_wrapper(
                &old_ctx,
                old_request,
                true,
                Some(30),
                Some(old_wrapper),
            )
            .await
        });
        // Only a guard against hanging: the row appears after a durable write,
        // which can take seconds while a worker's disk is busy.
        tokio::time::timeout(Duration::from_secs(30), async {
            while ctx.history.queue_depth() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let queue_id = ctx.history.queued_builds()[0].id;
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        replace_test_history(&mut ctx, BuildHistory::load_from_file(&path, 10).unwrap());
        assert!(ctx.history.queued_build(queue_id).unwrap().recovered);
        (tmp, ctx, request, wrapper, queue_id)
    }

    #[tokio::test]
    async fn queue_resume_socket_route_continues_the_original_waiter_once() {
        let _guard = test_guard!();
        let (tmp, ctx, request, wrapper, queue_id) = queue_resume_fixture(300).await;
        let original = ctx.history.queued_build(queue_id).unwrap();
        let worker = ctx.pool.get(&WorkerId::new("requested")).await.unwrap();
        worker.release_slots(4).await;
        // An ordinary selection cannot consume a restored row even now that
        // slots are free. Only the distinct recovery route may do so.
        assert!(
            handle_select_worker_with_wrapper(
                &ctx,
                request.clone(),
                true,
                Some(30),
                Some(wrapper.clone())
            )
            .await
            .is_err()
        );
        assert_eq!(worker.available_slots().await, 4);
        let (mut client, server) = UnixStream::pair().unwrap();
        let (shutdown_tx, _) = tokio::sync::mpsc::channel(1);
        let connection = tokio::spawn(handle_connection(server, ctx.clone(), shutdown_tx));
        let line = format!(
            "GET /select-worker/resume-queued?project=resume-project&command=cargo%20build&cores=2&worker=requested&classification_us=9&hook_pid={}&local_wrapper_id={wrapper}&wait=1&wait_timeout_secs=30\n",
            crate::history::observable_test_process_id(),
        );
        client.write_all(line.as_bytes()).await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        connection.await.unwrap().unwrap();
        assert!(response.starts_with("HTTP/1.0 200"), "{response}");
        let body: serde_json::Value =
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
        let build_id = body["build_id"].as_u64().unwrap();
        assert_eq!(body["worker"]["id"], "requested");
        assert_eq!(worker.available_slots().await, 2);
        assert_eq!(ctx.history.queue_depth(), 0);
        assert_eq!(ctx.history.active_builds().len(), 1);
        assert_eq!(
            ctx.history
                .active_build(build_id)
                .unwrap()
                .local_wrapper_id
                .as_deref(),
            Some(wrapper.as_str())
        );
        let restored = BuildHistory::load_from_file(&tmp.path().join("history.jsonl"), 10).unwrap();
        assert!(restored.queued_build(original.id).is_none());
        assert!(restored.active_build(build_id).is_some());
        // A lost resumed response cannot authorize another selection.
        assert!(
            handle_select_worker_mode(&ctx, request, true, Some(30), Some(wrapper), true)
                .await
                .is_err()
        );
        assert_eq!(worker.available_slots().await, 2);
    }

    #[tokio::test]
    async fn queue_resume_rejects_changed_selection_constraints_without_claiming() {
        let _guard = test_guard!();
        let (_tmp, ctx, request, wrapper, queue_id) = queue_resume_fixture(300).await;
        let worker = ctx.pool.get(&WorkerId::new("requested")).await.unwrap();
        worker.release_slots(4).await;
        let original = serde_json::to_value(&request).unwrap();
        for (field, value) in [
            ("project", serde_json::json!("different-project")),
            ("command", serde_json::json!("cargo test")),
            ("estimated_cores", serde_json::json!(1)),
            ("disk_headroom_gib", serde_json::json!(64)),
            ("command_priority", serde_json::json!("high")),
            ("preferred_workers", serde_json::json!(["alternate"])),
            (
                "toolchain",
                serde_json::json!({"channel":"nightly", "date":"2026-09-01", "full_version":"different compiler"}),
            ),
            ("required_runtime", serde_json::json!("rust")),
            ("job_mode", serde_json::json!(true)),
            ("required_tools", serde_json::json!(["git"])),
            ("classification_duration_us", serde_json::json!(10)),
            ("hook_pid", serde_json::json!(1)),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            let changed: SelectionRequest = serde_json::from_value(changed).unwrap();
            assert!(
                handle_select_worker_mode(
                    &ctx,
                    changed,
                    true,
                    Some(30),
                    Some(wrapper.clone()),
                    true
                )
                .await
                .is_err(),
                "accepted changed {field}"
            );
            assert!(ctx.history.queued_build(queue_id).unwrap().recovered);
            assert_eq!(worker.available_slots().await, 4);
        }
        for timeout in [None, Some(29), Some(31)] {
            assert!(
                handle_select_worker_mode(
                    &ctx,
                    request.clone(),
                    true,
                    timeout,
                    Some(wrapper.clone()),
                    true
                )
                .await
                .is_err()
            );
        }
        let response =
            handle_select_worker_mode(&ctx, request, true, Some(30), Some(wrapper), true)
                .await
                .unwrap();
        assert!(response.worker.is_some());
        assert_eq!(worker.available_slots().await, 2);
    }

    #[tokio::test]
    async fn queue_resume_expired_original_timeout_never_reserves_free_worker() {
        let _guard = test_guard!();
        // Backdate the row instead of queueing it with a one-second timeout: on a
        // busy disk such a row expires before the fixture can see it.
        let (tmp, mut ctx, request, wrapper, queue_id) = queue_resume_fixture(300).await;
        let ownership = tmp.path().join("history.ownership.json");
        let mut snapshot: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ownership).unwrap()).unwrap();
        snapshot["queued"][0]["queued_at"] =
            serde_json::json!((Utc::now() - ChronoDuration::seconds(301)).to_rfc3339());
        std::fs::write(&ownership, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        replace_test_history(
            &mut ctx,
            BuildHistory::load_from_file(&tmp.path().join("history.jsonl"), 10).unwrap(),
        );
        // Increasing daemon configuration cannot extend the persisted deadline.
        ctx.queue_timeout_secs = 600;
        let worker = ctx.pool.get(&WorkerId::new("requested")).await.unwrap();
        worker.release_slots(4).await;
        let response =
            handle_select_worker_mode(&ctx, request, true, Some(30), Some(wrapper), true)
                .await
                .unwrap();
        assert_eq!(
            response.reason,
            SelectionReason::SelectionError("queue_timeout".into())
        );
        assert!(response.worker.is_none());
        assert!(ctx.history.queued_build(queue_id).is_none());
        assert!(ctx.history.active_builds().is_empty());
        assert_eq!(worker.available_slots().await, 4);
        let restored = BuildHistory::load_from_file(&tmp.path().join("history.jsonl"), 10).unwrap();
        assert!(restored.queued_build(queue_id).is_none());
        assert!(restored.active_builds().is_empty());
    }

    #[tokio::test]
    async fn queue_resume_cancelled_owner_and_duplicate_waiter_never_select() {
        let _guard = test_guard!();
        let (_tmp, ctx, request, wrapper, queue_id) = queue_resume_fixture(300).await;
        let waiting_ctx = ctx.clone();
        let waiting_request = request.clone();
        let waiting_wrapper = wrapper.clone();
        let waiter = tokio::spawn(async move {
            handle_select_worker_mode(
                &waiting_ctx,
                waiting_request,
                true,
                Some(30),
                Some(waiting_wrapper),
                true,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while ctx.history.queued_build(queue_id).unwrap().recovered {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            handle_select_worker_mode(
                &ctx,
                request.clone(),
                true,
                Some(30),
                Some(wrapper.clone()),
                true
            )
            .await
            .is_err()
        );
        assert!(matches!(
            ctx.history.cancel_wrapper(&wrapper).unwrap(),
            crate::history::WrapperCancellation::BeforeStart
        ));
        let response = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            response.reason,
            SelectionReason::SelectionError("job_cancelled_before_start".into())
        );
        assert!(
            handle_select_worker_mode(&ctx, request, true, Some(30), Some(wrapper), true)
                .await
                .is_err()
        );
        assert!(ctx.history.active_builds().is_empty());
        assert_eq!(ctx.history.queue_depth(), 0);
        assert_eq!(
            ctx.pool
                .get(&WorkerId::new("requested"))
                .await
                .unwrap()
                .available_slots()
                .await,
            0
        );
    }

    #[test]
    fn queue_resume_route_requires_an_identified_waiter_and_never_aliases_selection() {
        let base = "GET /select-worker/resume-queued?project=p&wait=1&local_wrapper_id=rchw-owner&hook_pid=123";
        assert!(matches!(
            parse_request(base).unwrap(),
            ApiRequest::SelectWorker {
                resume_queued: true,
                ..
            }
        ));
        for line in [
            "GET /select-worker/resume-queued?project=p&local_wrapper_id=rchw-owner&hook_pid=123",
            "GET /select-worker/resume-queued?project=p&wait=1&hook_pid=123",
            "GET /select-worker/resume-queued?project=p&wait=1&local_wrapper_id=rchw-owner",
            "GET /select-worker/resume-queued-extra?project=p&wait=1&local_wrapper_id=rchw-owner&hook_pid=123",
        ] {
            assert!(parse_request(line).is_err(), "{line}");
        }
        assert!(parse_request(&format!("{base}&dry_run=1")).is_err());
    }

    #[test]
    fn verified_tools_routes_bind_requirements_to_selection_and_queue_recovery() {
        for (route, resume, budget) in [
            ("/select-verified-tools", false, 0),
            ("/select-verified-tools/resume-queued", true, 0),
            ("/select-verified-tools/disk-budget", false, 64),
            ("/select-verified-tools/resume-queued/disk-budget", true, 64),
        ] {
            let disk = if budget == 0 {
                String::new()
            } else {
                format!("&disk_headroom_gib={budget}")
            };
            let base = format!(
                "GET {route}?project=p&command=cargo%20xwin%20build&wait=1&local_wrapper_id=rchw-owner&hook_pid=123{disk}"
            );
            assert!(parse_request(&base).is_err(), "missing tools: {base}");
            let ApiRequest::SelectWorker {
                mut request,
                resume_queued,
                ..
            } = parse_request(&format!(
                "{base}&require_tool=cargo-xwin&require_tool=llvm-ar&require_tool=cargo-xwin"
            ))
            .expect("explicit verified tool requirements")
            else {
                panic!("expected selection")
            };
            assert_eq!(request.required_tools, vec!["cargo-xwin", "llvm-ar"]);
            assert_eq!(request.command.as_deref(), Some("cargo xwin build"));
            assert_eq!(request.disk_headroom_gib, budget);
            assert_eq!(resume_queued, resume);
            assert!(!request.job_mode);
            let constrained = queue_selection_digest(&request, Some(30)).unwrap();
            request.required_tools.pop();
            assert_ne!(
                constrained,
                queue_selection_digest(&request, Some(30)).unwrap()
            );
        }
        for line in [
            "GET /select-verified-tools-extra?project=p&require_tool=cargo-xwin",
            "GET /select-verified-tools?project=p&require_tool=&require_tool=%20",
            "GET /select-verified-tools?project=p&require_tool=cargo-xwin&disk_headroom_gib=64",
            "GET /select-verified-tools/disk-budget?project=p&require_tool=cargo-xwin",
            "GET /select-verified-tools/resume-queued?project=p&require_tool=cargo-xwin",
        ] {
            assert!(parse_request(line).is_err(), "accepted {line}");
        }
    }

    #[test]
    fn disk_headroom_routes_require_explicit_valid_budget_and_preserve_resume() {
        for (route, resume) in [
            ("/select-worker/disk-budget", false),
            ("/select-worker/resume-queued/disk-budget", true),
        ] {
            let line = format!(
                "GET {route}?project=p&disk_headroom_gib=64&wait=1&local_wrapper_id=rchw-owner&hook_pid=123"
            );
            let ApiRequest::SelectWorker {
                request,
                resume_queued,
                ..
            } = parse_request(&line).expect("budgeted selection")
            else {
                panic!("expected selection")
            };
            assert_eq!(request.disk_headroom_gib, 64);
            assert_eq!(resume_queued, resume);
        }
        for invalid in ["", "0", "-1", "1.5", "4294967296", "no"] {
            let line =
                format!("GET /select-worker/disk-budget?project=p&disk_headroom_gib={invalid}");
            assert!(parse_request(&line).is_err(), "accepted {line}");
        }
        for line in [
            "GET /select-worker/disk-budget?project=p",
            "GET /select-worker?project=p&disk_headroom_gib=64",
            "GET /select-worker/disk-budget?project=p&disk_headroom_gib=64&disk_headroom_gib=1",
            "GET /select-worker/disk-budget-extra?project=p&disk_headroom_gib=64",
            "GET /select-worker/resume-queued/disk-budget?project=p&disk_headroom_gib=64",
            "GET /select-worker/resume-queued?project=p&disk_headroom_gib=64&wait=1&local_wrapper_id=rchw-owner&hook_pid=123",
        ] {
            assert!(parse_request(line).is_err(), "accepted {line}");
        }
    }

    #[test]
    fn disk_headroom_is_bound_to_queue_identity_without_changing_legacy_requests() {
        let ApiRequest::SelectWorker { mut request, .. } =
            parse_request("GET /select-worker?project=p&cores=4").unwrap()
        else {
            panic!("expected selection")
        };
        let old = queue_selection_digest(&request, Some(30)).unwrap();
        assert_eq!(request.disk_headroom_gib, 0);
        let json = serde_json::to_value(&request).unwrap();
        assert!(json.get("disk_headroom_gib").is_none());
        let restored = serde_json::from_value(json).unwrap();
        assert_eq!(old, queue_selection_digest(&restored, Some(30)).unwrap());
        request.disk_headroom_gib = 64;
        let budgeted = queue_selection_digest(&request, Some(30)).unwrap();
        assert_ne!(old, budgeted);
        request.disk_headroom_gib = 63;
        assert_ne!(
            budgeted,
            queue_selection_digest(&request, Some(30)).unwrap()
        );
    }

    #[test]
    fn source_topology_preserves_legacy_queue_digest_and_binds_explicit_roots() {
        let ApiRequest::SelectWorker { mut request, .. } =
            parse_request("GET /select-worker?project=legacy&cores=1&hook_pid=123").unwrap()
        else {
            panic!("selection expected");
        };
        assert!(request.source_topology.is_none());
        // Exact pre-feature bytes: adding an omitted optional field must not
        // strand durable queued work when a daemon is upgraded and restarted.
        let mut old = Sha256::new();
        old.update(b"rch-queued-selection-v1\0");
        old.update(br#"[{"project":"legacy","command_priority":"normal","estimated_cores":1,"preferred_workers":[],"toolchain":null,"required_runtime":"none","hook_pid":123},30]"#);
        let expected: [u8; 32] = old.finalize().into();
        assert_eq!(
            queue_selection_digest(&request, Some(30)).unwrap(),
            expected
        );
        request.source_topology = Some(rch_common::SourceTopology {
            canonical_root: "/Users/dispatcher/projects".into(),
            alias_root: "/dp".into(),
        });
        let explicit = queue_selection_digest(&request, Some(30)).unwrap();
        assert_ne!(explicit, expected);
        request.source_topology.as_mut().unwrap().canonical_root = "/data/projects".into();
        assert_ne!(
            queue_selection_digest(&request, Some(30)).unwrap(),
            explicit
        );
    }

    #[test]
    fn isolated_source_selection_requires_one_explicit_root_and_binds_queue_identity() {
        let topology = rch_common::SourceTopology {
            canonical_root: "/fallback/staging".into(),
            alias_root: "/fallback/staging".into(),
        };
        let query = format!(
            "GET /select-worker?project=isolated&cores=1&source_topology={}",
            urlencoding_encode(&serde_json::to_string(&topology).unwrap()),
        );
        let ApiRequest::SelectWorker {
            request: mirror, ..
        } = parse_request(&query).unwrap()
        else {
            panic!("selection expected");
        };
        let ApiRequest::SelectWorker {
            request: isolated, ..
        } = parse_request(&format!("{query}&isolated_source=true")).unwrap()
        else {
            panic!("selection expected");
        };
        assert!(!mirror.isolated_source);
        assert!(isolated.isolated_source);
        assert_eq!(isolated.source_topology, Some(topology));
        assert_ne!(
            queue_selection_digest(&mirror, Some(30)).unwrap(),
            queue_selection_digest(&isolated, Some(30)).unwrap(),
            "a resumed owner cannot change between mirrored and isolated placement"
        );
        for suffix in [
            "isolated_source=1",
            "isolated_source=",
            "isolated_source=true&isolated_source=false",
            "isolated_source=false&isolated_source=false",
        ] {
            assert!(parse_request(&format!("{query}&{suffix}")).is_err());
        }
        assert!(parse_request("GET /select-worker?project=isolated&isolated_source=true").is_err());
        let mirrored = rch_common::SourceTopology {
            canonical_root: "/data/projects".into(),
            alias_root: "/dp".into(),
        };
        assert!(
            parse_request(&format!(
                "GET /select-worker?project=isolated&isolated_source=true&source_topology={}",
                urlencoding_encode(&serde_json::to_string(&mirrored).unwrap()),
            ))
            .is_err()
        );
    }

    #[tokio::test]
    async fn disk_headroom_api_selects_capacity_and_releases_only_owned_budget() {
        let _guard = test_guard!();
        let tmp = tempfile::tempdir().unwrap();
        let history_path = tmp.path().join("history.jsonl");
        let pool = WorkerPool::new();
        for (id, free) in [("small", 51.0), ("large", 100.0)] {
            pool.add_worker(make_test_worker(id, 8)).await;
            pool.get(&WorkerId::new(id))
                .await
                .unwrap()
                .set_capabilities(WorkerCapabilities {
                    rustc_version: Some("1.97.0-nightly".into()),
                    projects_root_ok: Some(true),
                    disk_free_gb: Some(free),
                    disk_total_gb: Some(200.0),
                    build_disk_free_gb: Some(free),
                    build_disk_total_gb: Some(200.0),
                    ..Default::default()
                })
                .await;
        }
        let mut ctx = make_test_context(pool);
        replace_test_history(
            &mut ctx,
            BuildHistory::new(100).with_persistence(history_path.clone()),
        );
        ctx.worker_selector = Arc::new(crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&ctx.history),
            None,
        ));
        let ApiRequest::SelectWorker { request, .. } = parse_request(
            "GET /select-worker/disk-budget?project=large-build&command=cargo%20test&cores=1&disk_headroom_gib=64&runtime=none"
        ).unwrap() else { panic!("expected selection") };
        let preview = handle_select_worker_dry_run(&ctx, &request).await;
        assert_eq!(
            preview.worker.as_ref().map(|worker| worker.id.as_str()),
            Some("large")
        );
        assert!(preview.build_id.is_none());
        assert_eq!(ctx.history.reserved_disk_headroom_gib("large"), 0);

        let response = handle_select_worker_with_wrapper(
            &ctx,
            request.clone(),
            false,
            None,
            Some("rchw-disk-owner".into()),
        )
        .await
        .unwrap();
        assert_eq!(response.worker.unwrap().id.as_str(), "large");
        let build_id = response.build_id.unwrap();
        assert_eq!(ctx.history.reserved_disk_headroom_gib("large"), 64);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("small"), 0);
        let restored = BuildHistory::load_from_file(&history_path, 100).unwrap();
        assert_eq!(restored.reserved_disk_headroom_gib("large"), 64);

        let mut second = request.clone();
        second.project = "another-large-build".into();
        let refused = handle_select_worker_with_wrapper(
            &ctx,
            second.clone(),
            false,
            None,
            Some("rchw-second-disk-owner".into()),
        )
        .await
        .unwrap();
        assert!(refused.worker.is_none());
        assert_eq!(refused.reason, SelectionReason::AllWorkersBusy);
        assert_eq!(ctx.history.active_builds().len(), 1);
        let worker = ctx.pool.get(&WorkerId::new("large")).await.unwrap();
        assert_eq!(worker.used_slots(), 1);

        let release = |owner: &str| ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            local_wrapper_id: Some(owner.into()),
            worker_id: WorkerId::new("large"),
            slots: 99,
            build_id: Some(build_id),
            exit_code: Some(0),
            duration_ms: None,
            bytes_transferred: None,
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        };
        assert!(
            handle_release_worker(&ctx, release("rchw-wrong-owner"))
                .await
                .is_err()
        );
        assert_eq!(ctx.history.reserved_disk_headroom_gib("large"), 64);
        assert_eq!(worker.used_slots(), 1);
        handle_release_worker(&ctx, release("rchw-disk-owner"))
            .await
            .unwrap();
        assert_eq!(ctx.history.reserved_disk_headroom_gib("large"), 0);
        assert_eq!(worker.used_slots(), 0);
        let stale = handle_select_worker_with_wrapper(
            &ctx,
            second.clone(),
            false,
            None,
            Some("rchw-second-disk-owner".into()),
        )
        .await
        .unwrap();
        assert!(stale.worker.is_none());
        assert!(stale.build_id.is_none());
        let diagnostic = stale
            .diagnostics
            .unwrap()
            .workers
            .into_iter()
            .find(|entry| entry.worker_id.as_str() == "large")
            .unwrap();
        assert!(
            diagnostic
                .reason_codes
                .iter()
                .any(|reason| reason == "disk_headroom_stale")
        );
        assert!(ctx.history.active_builds().is_empty());
        assert_eq!(worker.used_slots(), 0);
        // Only a capacity probe started after completion can fund the next
        // reservation. Keep the old positive and duplicate-release checks.
        let refreshed = worker.capabilities().await;
        worker.set_capabilities(refreshed).await;
        let next = handle_select_worker_with_wrapper(
            &ctx,
            second,
            false,
            None,
            Some("rchw-second-disk-owner".into()),
        )
        .await
        .unwrap();
        assert_eq!(next.worker.unwrap().id.as_str(), "large");
        assert_eq!(ctx.history.reserved_disk_headroom_gib("large"), 64);
        handle_release_worker(&ctx, release("rchw-disk-owner"))
            .await
            .unwrap();
        assert_eq!(
            ctx.history.reserved_disk_headroom_gib("large"),
            64,
            "duplicate completion must not release the new build's budget"
        );
        assert_eq!(worker.used_slots(), 1);
    }

    async fn disk_contention_fixture() -> (tempfile::TempDir, DaemonContext, SelectionRequest, u64)
    {
        let tmp = tempfile::tempdir().unwrap();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("disk-worker", 8)).await;
        set_test_build_disk(&pool, "disk-worker", 100.0).await;
        let mut ctx = make_test_context(pool);
        replace_test_history(
            &mut ctx,
            BuildHistory::new(100).with_persistence(tmp.path().join("history.jsonl")),
        );
        let ApiRequest::SelectWorker { mut request, .. } = parse_request(&format!(
            "GET /select-worker/disk-budget?project=disk-owner&command=cargo%20check&cores=1&disk_headroom_gib=64&runtime=none&hook_pid={}",
            crate::history::observable_test_process_id(),
        )).unwrap() else { panic!("selection request expected") };
        let response = handle_select_worker_with_wrapper(
            &ctx,
            request.clone(),
            false,
            None,
            Some("rchw-disk-owner".into()),
        )
        .await
        .unwrap();
        assert_eq!(response.worker.unwrap().id.as_str(), "disk-worker");
        request.project = "disk-waiter".into();
        (tmp, ctx, request, response.build_id.unwrap())
    }

    fn disk_contention_release(build_id: u64) -> ReleaseRequest {
        ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            local_wrapper_id: Some("rchw-disk-owner".into()),
            worker_id: WorkerId::new("disk-worker"),
            slots: 1,
            build_id: Some(build_id),
            exit_code: Some(0),
            duration_ms: None,
            bytes_transferred: None,
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        }
    }

    async fn wait_for_disk_queue(ctx: &DaemonContext) -> crate::history::QueuedBuildState {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(queued) = ctx.history.queued_builds().into_iter().next() {
                    return queued;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("disk contention must enter the durable queue")
    }

    #[tokio::test]
    async fn aged_single_slot_disk_waiter_drains_reservations_before_younger_jobs() {
        let _guard = test_guard!();
        let (tmp, mut ctx, mut request, owner_id) = disk_contention_fixture().await;
        request.job_mode = true;
        let worker = ctx.pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        let mut younger = request.clone();
        younger.project = "younger-small-job".into();
        younger.command = Some("true".into());
        younger.disk_headroom_gib = 0;

        // A cold 64 GiB request does not fit beside the current 64 GiB
        // owner, but newer small jobs do. Repeated arrivals could previously
        // consume every opening while this one-slot waiter never gained a hold.
        for attempt in 0..3 {
            let blocked = ctx
                .worker_selector
                .select_with_waiter(&ctx.pool, &request, &Default::default(), true)
                .await;
            assert_eq!(blocked.reason, SelectionReason::AllWorkersBusy);
            let wrapper = format!("rchw-younger-before-hold-{attempt}");
            let admitted = handle_select_worker_with_wrapper(
                &ctx,
                younger.clone(),
                false,
                None,
                Some(wrapper.clone()),
            )
            .await
            .unwrap();
            assert!(admitted.worker.is_some());
            let mut release = disk_contention_release(admitted.build_id.unwrap());
            release.local_wrapper_id = Some(wrapper);
            handle_release_worker(&ctx, release).await.unwrap();
            set_test_build_disk(&ctx.pool, "disk-worker", 100.0).await;
        }

        // Recover a genuinely aged durable row, avoiding a two-minute sleep
        // or a production timeout override. The normal resume handler must
        // acquire the disk hold despite this request needing only one slot.
        let wrapper = format!("rchw-{}", Uuid::new_v4());
        let timeout_secs = 3600;
        let wait_secs = Some(timeout_secs);
        let (queued, _) = ctx
            .history
            .enqueue_selection_build(
                request.project.clone(),
                request.command.clone().unwrap(),
                request.hook_pid.unwrap(),
                1,
                Some(wrapper.clone()),
                QueueSelectionContract {
                    digest: queue_selection_digest(&request, wait_secs).unwrap(),
                    timeout_secs,
                },
            )
            .unwrap();
        let path = tmp.path().join("history.jsonl");
        let ownership = path.with_extension("ownership.json");
        let mut snapshot: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ownership).unwrap()).unwrap();
        snapshot["queued"][0]["queued_at"] =
            serde_json::json!((Utc::now() - ChronoDuration::seconds(121)).to_rfc3339());
        std::fs::write(&ownership, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        replace_test_history(&mut ctx, BuildHistory::load_from_file(&path, 100).unwrap());
        let waiting_ctx = ctx.clone();
        let waiter = tokio::spawn(async move {
            handle_select_worker_mode(&waiting_ctx, request, true, wait_secs, Some(wrapper), true)
                .await
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while ctx.history.queue_hold_of(queued.id).is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("an aged single-slot disk waiter must gain a resource hold");

        let blocked = handle_select_worker_with_wrapper(
            &ctx,
            younger.clone(),
            false,
            None,
            Some("rchw-younger-during-hold".into()),
        )
        .await
        .unwrap();
        assert!(blocked.worker.is_none());
        assert_eq!(blocked.reason, SelectionReason::AllWorkersBusy);
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);

        handle_release_worker(&ctx, disk_contention_release(owner_id))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(
            !waiter.is_finished(),
            "completion is not a fresh capacity sample"
        );
        assert_eq!(
            ctx.history.queue_hold_of(queued.id).as_deref(),
            Some("disk-worker"),
            "the hold must survive the mandatory post-completion probe gap"
        );
        assert_eq!(worker.used_slots(), 0);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 0);

        set_test_build_disk(&ctx.pool, "disk-worker", 100.0).await;
        let admitted = tokio::time::timeout(Duration::from_secs(3), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(admitted.worker.unwrap().id.as_str(), "disk-worker");
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
        assert_eq!(ctx.history.queue_depth(), 0);
        assert!(ctx.history.queue_hold_of(queued.id).is_none());

        let next = handle_select_worker_with_wrapper(
            &ctx,
            younger,
            false,
            None,
            Some("rchw-younger-after-hold".into()),
        )
        .await
        .unwrap();
        assert!(
            next.worker.is_some(),
            "admission must release the temporary hold"
        );
        assert_eq!(worker.used_slots(), 2);
    }

    #[tokio::test]
    async fn disk_contention_queue_requires_a_post_completion_probe_before_admission() {
        let _guard = test_guard!();
        let (tmp, ctx, request, owner_id) = disk_contention_fixture().await;
        let worker = ctx.pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        let wrapper = format!("rchw-{}", Uuid::new_v4());
        let waiting_ctx = ctx.clone();
        let waiting_request = request.clone();
        let waiting_wrapper = wrapper.clone();
        let waiter = tokio::spawn(async move {
            handle_select_worker_with_wrapper(
                &waiting_ctx,
                waiting_request,
                true,
                Some(10),
                Some(waiting_wrapper),
            )
            .await
        });
        let queued = wait_for_disk_queue(&ctx).await;
        assert_eq!(
            worker.used_slots(),
            1,
            "disk waiting must not consume CPU slots"
        );
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
        let restored =
            BuildHistory::load_from_file(&tmp.path().join("history.jsonl"), 100).unwrap();
        assert_eq!(
            restored.queued_build(queued.id).unwrap().local_wrapper_id,
            Some(wrapper)
        );
        assert_eq!(restored.reserved_disk_headroom_gib("disk-worker"), 64);

        handle_release_worker(&ctx, disk_contention_release(owner_id))
            .await
            .unwrap();
        let empty = std::collections::HashSet::new();
        let fresh_request = ctx
            .worker_selector
            .select_with_exclusions(&ctx.pool, &request, &empty)
            .await;
        assert!(matches!(
            fresh_request.reason,
            SelectionReason::NoAdmissibleWorkers(_)
        ));
        let still_waiting = ctx
            .worker_selector
            .select_with_waiter(&ctx.pool, &request, &empty, true)
            .await;
        assert_eq!(still_waiting.reason, SelectionReason::AllWorkersBusy);
        assert!(
            still_waiting.diagnostics.unwrap().workers[0]
                .reason_codes
                .iter()
                .any(|code| code == "disk_headroom_awaiting_probe")
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(
            !waiter.is_finished(),
            "release alone must neither admit nor strand a queued request"
        );
        assert_eq!(ctx.history.queue_depth(), 1);
        assert_eq!(worker.used_slots(), 0);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 0);

        set_test_build_disk(&ctx.pool, "disk-worker", 100.0).await;
        let selected = tokio::time::timeout(Duration::from_secs(3), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(selected.worker.unwrap().id.as_str(), "disk-worker");
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(ctx.history.queue_depth(), 0);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
        handle_release_worker(&ctx, disk_contention_release(owner_id))
            .await
            .unwrap();
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
        let restored =
            BuildHistory::load_from_file(&tmp.path().join("history.jsonl"), 100).unwrap();
        assert!(restored.queued_build(queued.id).is_none());
        assert!(restored.active_build(selected.build_id.unwrap()).is_some());
    }

    struct MockCapacityProbe;

    impl MockCapacityProbe {
        fn enable(ctx: &mut DaemonContext) -> Self {
            rch_common::mock::set_thread_mock_override(Some(true));
            Arc::make_mut(&mut ctx.worker_selector).set_ssh_pool(Some(Arc::new(
                rch_common::SshPool::new(rch_common::SshOptions::default()),
            )));
            Self
        }
    }

    impl Drop for MockCapacityProbe {
        fn drop(&mut self) {
            rch_common::mock::clear_thread_mock_override();
        }
    }

    /// GH #155: an existing waiter must drive its own bounded capacity refresh,
    /// even when no later build completes and no newcomer causes a probe.
    /// Only capability transport is mocked; queue persistence, completion and
    /// final resource admission use their normal paths.
    #[tokio::test]
    async fn disk_contention_waiter_reprobes_after_completion_without_another_build() {
        let _guard = test_guard!();
        let (tmp, mut ctx, mut request, owner_id) = disk_contention_fixture().await;
        let _mock = MockCapacityProbe::enable(&mut ctx);
        request.job_mode = true;
        request.preferred_workers = vec![WorkerId::new("disk-worker")];
        let worker = ctx.pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        let wrapper = format!("rchw-{}", Uuid::new_v4());
        let waiting_ctx = ctx.clone();
        let waiting_wrapper = wrapper.clone();
        let waiter = tokio::spawn(async move {
            handle_select_worker_with_wrapper(
                &waiting_ctx,
                request,
                true,
                Some(10),
                Some(waiting_wrapper),
            )
            .await
        });
        let queued = wait_for_disk_queue(&ctx).await;
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);

        // An already-running probe can prevent this round from refreshing.
        // The same durable waiter must remain retryable when that probe ends.
        let in_flight = worker.try_capability_probe().unwrap();
        handle_release_worker(&ctx, disk_contention_release(owner_id))
            .await
            .unwrap();
        let previous_audit = ctx.worker_selector.get_last_audit_entry().await.unwrap().id;
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if ctx
                    .worker_selector
                    .get_last_audit_entry()
                    .await
                    .is_some_and(|entry| entry.id > previous_audit)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the queued request must retry while another probe is in flight");
        assert!(!waiter.is_finished());
        assert_eq!(worker.used_slots(), 0);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 0);
        assert_eq!(worker.capabilities().await.build_disk_free_gb, Some(100.0));
        let waiting = ctx.history.queued_build(queued.id).unwrap();
        assert_eq!(waiting.queued_at, queued.queued_at);
        assert_eq!(waiting.queued_at_mono, queued.queued_at_mono);
        assert_eq!(waiting.local_wrapper_id.as_deref(), Some(wrapper.as_str()));
        let contract = waiting.selection_contract.as_ref().unwrap();
        assert_eq!(contract.timeout_secs, 10);
        assert_eq!(contract.digest, queued.selection_contract.unwrap().digest);

        // No test-side publication follows completion. The next queue poll
        // must obtain and use the probe's fresh generation itself.
        drop(in_flight);
        let selected = tokio::time::timeout(Duration::from_secs(3), waiter)
            .await
            .expect("the waiter must re-probe without another build or request")
            .unwrap()
            .unwrap();
        let admitted_worker = selected.worker.unwrap();
        assert_eq!(admitted_worker.id.as_str(), "disk-worker");
        let budget = admitted_worker.disk_budget.unwrap();
        assert_eq!(
            budget.max_growth_bytes,
            64 * rch_common::BuildDiskBudget::GIB
        );
        assert_eq!(budget.min_free_bytes, 10 * rch_common::BuildDiskBudget::GIB);
        assert_eq!(worker.capabilities().await.build_disk_free_gb, Some(1024.0));
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(ctx.history.queue_depth(), 0);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
        let build_id = selected.build_id.unwrap();
        assert_ne!(build_id, owner_id);
        let restored =
            BuildHistory::load_from_file(&tmp.path().join("history.jsonl"), 100).unwrap();
        assert!(restored.queued_build(queued.id).is_none());
        let active = restored.active_build(build_id).unwrap();
        assert_eq!(active.project_id, "disk-waiter");
        assert_eq!(active.local_wrapper_id.as_deref(), Some(wrapper.as_str()));
        assert_eq!(active.disk_headroom_gib, 64);

        handle_release_worker(&ctx, disk_contention_release(owner_id))
            .await
            .unwrap();
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
    }

    #[tokio::test]
    async fn final_disk_refusal_rechecks_capacity_and_competing_reservations() {
        let _guard = test_guard!();
        for change in ["completion", "reservation", "insufficient", "unknown"] {
            let (_tmp, mut ctx, mut request, owner_id) = disk_contention_fixture().await;
            let _mock = MockCapacityProbe::enable(&mut ctx);
            let worker = ctx.pool.get(&WorkerId::new("disk-worker")).await.unwrap();
            // 24 GiB fits beside the 64 GiB owner and the 10 GiB floor.
            request.disk_headroom_gib = 24;
            // Suspend the real selection after choosing the worker and before
            // reserving its slots, as in the source-fence race regression.
            let audit = ctx.worker_selector.audit_log.write().await;
            let selecting = handle_select_worker_with_wrapper(
                &ctx,
                request,
                false,
                None,
                Some("rchw-racing-disk-selection".into()),
            );
            tokio::pin!(selecting);
            tokio::task::unconstrained(std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(selecting.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            }))
            .await;
            assert_eq!(worker.used_slots(), 1);
            assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);

            match change {
                "completion" => handle_release_worker(&ctx, disk_contention_release(owner_id))
                    .await
                    .unwrap(),
                "reservation" => {
                    assert!(worker.reserve_slots(1).await);
                    ctx.history
                        .try_start_active_build_with_waiter(
                            "disk-competitor".into(),
                            "disk-worker".into(),
                            "cargo check".into(),
                            0,
                            Some("rchw-racing-disk-owner".into()),
                            1,
                            rch_common::BuildLocation::Remote,
                            None,
                            crate::disk_pressure::DiskHeadroomAdmission {
                                requested_gib: 8,
                                floor_gib: 10,
                                capacity: worker.disk_capacity_observation().await,
                                warm_policy: None,
                            },
                            Some(worker.endpoint_snapshot().await),
                        )
                        .unwrap()
                        .unwrap();
                }
                "insufficient" => set_test_build_disk(&ctx.pool, "disk-worker", 32.0).await,
                "unknown" => {
                    let mut caps = worker.capabilities().await;
                    caps.build_disk_free_gb = None;
                    worker.set_capabilities(caps).await;
                }
                _ => unreachable!(),
            }
            drop(audit);
            let response = selecting.await.unwrap();
            if change == "completion" {
                assert_eq!(response.worker.unwrap().id.as_str(), "disk-worker");
                assert_eq!(worker.capabilities().await.build_disk_free_gb, Some(1024.0));
                assert_eq!(worker.used_slots(), 1);
                assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 24);
                continue;
            }

            assert!(response.worker.is_none(), "{change}");
            let expected_code = if change == "reservation" {
                assert_eq!(response.reason, SelectionReason::AllWorkersBusy);
                assert_eq!(worker.used_slots(), 2);
                assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 72);
                "disk_headroom_reserved"
            } else {
                assert!(matches!(
                    response.reason,
                    SelectionReason::NoAdmissibleWorkers(_)
                ));
                assert_eq!(worker.used_slots(), 1);
                assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
                if change == "unknown" {
                    "disk_headroom_unknown"
                } else {
                    "disk_headroom_insufficient"
                }
            };
            assert!(
                response.diagnostics.unwrap().workers[0]
                    .reason_codes
                    .iter()
                    .any(|code| code == expected_code),
                "{change}"
            );
        }
    }

    #[tokio::test]
    async fn disk_contention_cold_retry_queue_preserves_restart_and_cancellation_ownership() {
        let _guard = test_guard!();
        let (tmp, mut ctx, request, owner_id) = disk_contention_fixture().await;
        let worker = ctx.pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        let wrapper = format!("rchw-{}", Uuid::new_v4());
        let gib = rch_common::BuildDiskBudget::GIB;
        let mut pools = [None; 8];
        pools[0] = Some(rch_common::BuildDiskPool {
            identity: [7; 32],
            state: [9; 32],
            retained_bytes: 81 * gib,
        });
        assert!(worker.reserve_slots(1).await);
        let warm = ctx
            .history
            .try_start_active_build_with_waiter(
                request.project.clone(),
                "disk-worker".into(),
                request.command.clone().unwrap(),
                request.hook_pid.unwrap(),
                Some(wrapper.clone()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission {
                    requested_gib: 2,
                    floor_gib: 10,
                    capacity: worker.disk_capacity_observation().await,
                    warm_policy: Some(rch_common::BuildDiskWarmPolicy {
                        cold_growth_bytes: 64 * gib,
                        pools,
                    }),
                },
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        let mut release = disk_contention_release(warm.id);
        release.local_wrapper_id = Some(wrapper.clone());
        release.exit_code = Some(120);
        handle_release_worker(&ctx, release.clone()).await.unwrap();
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
        // The wrapper acknowledged its prelaunch release and now requests the
        // unconditional 64 GiB budget. A positive minimum does not replace
        // explicit cold intent; this fixture retains capability version zero.
        assert_eq!(request.disk_observation_version, 0);
        set_test_build_disk(&ctx.pool, "disk-worker", 100.0).await;
        let waiting_ctx = ctx.clone();
        let waiting_request = request.clone();
        let waiting_wrapper = wrapper.clone();
        let waiter = tokio::spawn(async move {
            handle_select_worker_with_wrapper(
                &waiting_ctx,
                waiting_request,
                true,
                Some(10),
                Some(waiting_wrapper),
            )
            .await
        });
        let queued = wait_for_disk_queue(&ctx).await;
        assert_eq!(queued.previous_attempt_id, Some(warm.id));
        handle_release_worker(&ctx, release.clone()).await.unwrap();
        assert!(
            ctx.history.queued_build(queued.id).is_some(),
            "an old release cannot remove the later waiter"
        );
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        replace_test_history(
            &mut ctx,
            BuildHistory::load_from_file(&tmp.path().join("history.jsonl"), 100).unwrap(),
        );
        let recovered = ctx.history.queued_build(queued.id).unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.previous_attempt_id, Some(warm.id));
        assert_eq!(recovered.queued_at, queued.queued_at);
        assert_eq!(
            recovered.selection_contract.as_ref().unwrap().timeout_secs,
            10
        );
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
        let resumed_ctx = ctx.clone();
        let resumed_request = request.clone();
        let resumed_wrapper = wrapper.clone();
        let resumed = tokio::spawn(async move {
            handle_select_worker_mode(
                &resumed_ctx,
                resumed_request,
                true,
                Some(10),
                Some(resumed_wrapper),
                true,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!resumed.is_finished());
        assert!(
            handle_select_worker_mode(
                &ctx,
                request.clone(),
                true,
                Some(10),
                Some(wrapper.clone()),
                true
            )
            .await
            .is_err()
        );
        let cancelled = handle_cancel_job(&ctx, &wrapper, false).await.unwrap();
        assert_eq!(cancelled["status"], "cancelled_before_start");
        assert_eq!(cancelled["slots_released"], 0);
        assert!(ctx.history.terminal_build(warm.id, &wrapper).is_some());
        handle_release_worker(&ctx, release).await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(3), resumed)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(result.reason, cancelled_selection().reason);
        assert!(result.worker.is_none());
        assert_eq!(ctx.history.queue_depth(), 0);
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("disk-worker"), 64);
        assert!(ctx.history.active_build(owner_id).is_some());
        let restored =
            BuildHistory::load_from_file(&tmp.path().join("history.jsonl"), 100).unwrap();
        assert!(restored.wrapper_cancelled(&wrapper));
        assert!(restored.queued_build(queued.id).is_none());
        assert_eq!(restored.reserved_disk_headroom_gib("disk-worker"), 64);
    }

    #[tokio::test]
    async fn warm_disk_api_preview_and_owned_admission_return_the_same_pool_condition() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("warm-worker", 8)).await;
        let ctx = make_test_context(pool);
        let gib = rch_common::BuildDiskBudget::GIB;
        let added = 300 * 1024 * 1024;
        let retained = rch_common::BuildDiskPool {
            identity: [7; 32],
            state: [9; 32],
            retained_bytes: 81 * gib - added,
        };
        let observation = rch_common::BuildDiskObservation {
            version: rch_common::BuildDiskObservation::VERSION,
            baseline_output_bytes: retained.retained_bytes,
            peak_added_output_bytes: added,
            peak_free_drop_bytes: added,
            baseline_pool: retained,
            final_pool: retained,
        };
        let ApiRequest::SelectWorker { request, .. } = parse_request(
            "GET /select-worker?project=warm-api&command=cargo%20check&cores=1&worker=warm-worker&runtime=none&disk_observation_version=1",
        ).unwrap() else {
            panic!("expected warm-capable selection");
        };
        for index in 0..3 {
            // Establish a genuine cold footprint first; subsequent matching
            // nonempty baselines qualify the separate incremental allowance.
            let measured = if index == 0 {
                crate::headroom::cold_footprint_observation(81)
            } else {
                observation
            };
            let encoded = urlencoding_encode(&serde_json::to_string(&measured).unwrap());
            set_test_build_disk(&ctx.pool, "warm-worker", 200.0).await;
            let owner = format!("warm-api-{index}");
            let mut invocation = request.clone();
            if index == 0 {
                invocation.disk_headroom_gib = 102;
            }
            let selected = handle_select_worker_with_wrapper(
                &ctx,
                invocation,
                false,
                None,
                Some(owner.clone()),
            )
            .await
            .unwrap();
            assert!(
                selected
                    .worker
                    .unwrap()
                    .disk_budget
                    .unwrap()
                    .warm_policy
                    .is_none()
            );
            let build_id = selected.build_id.unwrap();
            observe_test_execution(&ctx, build_id);
            let line = format!(
                "POST /release-worker?worker=warm-worker&build_id={build_id}&local_wrapper_id={owner}&exit_code=0&disk_peak_output_bytes={}&disk_observation={encoded}",
                81 * gib,
            );
            assert!(
                line.len() < MAX_LINE_SIZE,
                "encoded observations fit the actual socket protocol limit"
            );
            let ApiRequest::ReleaseWorker(receipt) = parse_request(&line).unwrap() else {
                panic!("expected measured completion");
            };
            assert_eq!(receipt.disk_observation, Some(measured));
            assert!(parse_request(&format!("{line}&disk_observation={encoded}")).is_err());
            handle_release_worker(&ctx, *receipt).await.unwrap();
        }
        // The measured cold build requires 102 + 10 GiB. A matched warm proof
        // permits 3 + 10 GiB on this fresh low-capacity observation instead.
        set_test_build_disk(&ctx.pool, "warm-worker", 40.0).await;
        let preview = handle_select_worker_dry_run(&ctx, &request).await;
        let budget = preview.worker.unwrap().disk_budget.unwrap();
        assert_eq!(budget.max_growth_bytes, 3 * gib);
        assert_eq!(budget.warm_policy.unwrap().cold_growth_bytes, 102 * gib);
        assert_eq!(budget.warm_policy.unwrap().pools[0], Some(retained));
        assert!(ctx.history.active_builds().is_empty());
        let mut old_client = request.clone();
        old_client.disk_observation_version = 0;
        assert!(
            handle_select_worker_dry_run(&ctx, &old_client)
                .await
                .worker
                .is_none()
        );

        let response = handle_select_worker_with_wrapper(
            &ctx,
            request,
            false,
            None,
            Some("warm-api-active".into()),
        )
        .await
        .unwrap();
        assert_eq!(response.worker.unwrap().disk_budget, Some(budget));
        let state = ctx
            .history
            .active_build(response.build_id.unwrap())
            .unwrap();
        assert_eq!(state.disk_warm_policy, budget.warm_policy);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("warm-worker"), 3);
    }

    #[test]
    fn warm_disk_protocol_capability_is_bound_to_queued_identity() {
        let ApiRequest::SelectWorker { mut request, .. } =
            parse_request("GET /select-worker?project=p&cores=1").unwrap()
        else {
            panic!("expected selection");
        };
        assert_eq!(request.disk_observation_version, 0);
        assert!(
            serde_json::to_value(&request)
                .unwrap()
                .get("disk_observation_version")
                .is_none()
        );
        let legacy = queue_selection_digest(&request, Some(30)).unwrap();
        request.disk_observation_version = rch_common::BuildDiskObservation::VERSION;
        assert_ne!(queue_selection_digest(&request, Some(30)).unwrap(), legacy);
        for line in [
            "GET /select-worker?project=p&disk_observation_version=-1",
            "GET /select-worker?project=p&disk_observation_version=1&disk_observation_version=1",
            "POST /release-worker?worker=w&disk_observation=%7B%7D",
        ] {
            assert!(parse_request(line).is_err(), "accepted {line}");
        }
    }

    #[tokio::test]
    async fn failed_disk_growth_api_preserves_owner_and_attributed_cold_bounds() {
        let _guard = test_guard!();
        let directory = tempfile::tempdir().unwrap().keep();
        let history_path = directory.join("history.jsonl");
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("growth-worker", 8)).await;
        set_test_build_disk(&pool, "growth-worker", 200.0).await;
        let mut ctx = make_test_context(pool);
        replace_test_history(
            &mut ctx,
            BuildHistory::new(100).with_persistence(history_path.clone()),
        );
        let gib = rch_common::BuildDiskBudget::GIB;
        // The cold prior and its budget come from the shared policy, not
        // literals: ffc66148 gave explicit single-package Cargo tests a smaller
        // prior and this test kept asserting the old class (bd-ul5g5).
        let cold_gib = rch_common::BuildDiskBudget::cold_growth_gib("cargo test -p core").unwrap();
        let cold_budget_gib = rch_common::BuildDiskBudget::growth_budget_gib(f64::from(cold_gib));
        assert_eq!(
            rch_common::BuildDiskBudget::cold_growth_gib("cargo test -p cli"),
            Some(cold_gib),
            "the sibling shares the family's cold class"
        );
        let ApiRequest::SelectWorker { request, .. } = parse_request(
            "GET /select-worker?project=failed-growth&command=cargo%20test%20-p%20core&cores=1&worker=growth-worker&runtime=none",
        ).unwrap() else {
            panic!("expected selection");
        };
        let selected = handle_select_worker_with_wrapper(
            &ctx,
            request.clone(),
            false,
            None,
            Some("growth-owner".into()),
        )
        .await
        .unwrap();
        let build_id = selected.build_id.unwrap();
        let budget = selected.worker.unwrap().disk_budget.unwrap();
        assert_eq!(budget.max_growth_bytes, u64::from(cold_budget_gib) * gib);
        observe_test_execution(&ctx, build_id);
        let line = format!(
            "POST /release-worker?worker=growth-worker&build_id={build_id}&local_wrapper_id=growth-owner&exit_code=137&worker_fault=1&disk_peak_output_bytes={}&disk_peak_growth_bytes={}",
            82 * gib,
            2 * gib,
        );
        let ApiRequest::ReleaseWorker(receipt) = parse_request(&line).unwrap() else {
            panic!("expected failed disk release");
        };
        for case in ["owner", "cold-bound", "successful"] {
            let mut invalid = receipt.clone();
            match case {
                "owner" => invalid.local_wrapper_id = Some("different-owner".into()),
                // The wire ceiling allows doubled warm accounting, but this
                // exact admitted operation had no warm pool condition.
                "cold-bound" => invalid.disk_peak_growth_bytes = Some(83 * gib),
                _ => invalid.exit_code = Some(0),
            }
            assert!(
                handle_release_worker(&ctx, *invalid).await.is_err(),
                "{case}"
            );
            assert!(ctx.history.active_build(build_id).is_some(), "{case}");
            assert_eq!(
                ctx.history.reserved_disk_headroom_gib("growth-worker"),
                u64::from(cold_budget_gib)
            );
            assert_eq!(
                ctx.history
                    .learned_footprint_gib("failed-growth", "cargo test -p core"),
                None,
                "{case}: rejected evidence must not teach a footprint"
            );
        }
        handle_release_worker(&ctx, *receipt.clone()).await.unwrap();
        assert_eq!(ctx.history.reserved_disk_headroom_gib("growth-worker"), 0);
        // A repeated terminal request cannot revise its original measurement.
        let mut repeated = *receipt;
        repeated.disk_peak_growth_bytes = Some(80 * gib);
        handle_release_worker(&ctx, repeated).await.unwrap();
        replace_test_history(
            &mut ctx,
            BuildHistory::load_from_file(&history_path, 100).unwrap(),
        );
        assert_eq!(
            ctx.history
                .learned_footprint_gib("failed-growth", "cargo test -p core"),
            Some(f64::from(cold_gib)),
            "partial allocation preserves the cold prior without charging the retained pool"
        );
        assert_eq!(
            ctx.history
                .learned_footprint_gib("failed-growth", "cargo test -p cli"),
            Some(f64::from(cold_gib)),
            "the family lower bound cannot replace its cold minimum with 2 GiB"
        );
        set_test_build_disk(&ctx.pool, "growth-worker", 50.0).await;
        let preview = handle_select_worker_dry_run(&ctx, &request).await;
        let repeated = preview
            .worker
            .expect("the same command must not relearn the retained pool as its own allocation");
        let repeated_budget = repeated.disk_budget.unwrap();
        assert_eq!(
            repeated_budget.max_growth_bytes,
            u64::from(cold_budget_gib) * gib
        );
        assert_eq!(repeated_budget.min_free_bytes, 10 * gib);
        assert!(repeated_budget.warm_policy.is_none());
        let mut sibling = request.clone();
        sibling.command = Some("cargo test -p cli".into());
        let preview = handle_select_worker_dry_run(&ctx, &sibling).await;
        let next = preview.worker.expect("the sibling fits its cold allowance");
        assert_eq!(
            next.disk_budget.unwrap().max_growth_bytes,
            u64::from(cold_budget_gib) * gib
        );
        // One GiB short of the cold allowance plus the 10 GiB protected floor.
        set_test_build_disk(&ctx.pool, "growth-worker", f64::from(cold_budget_gib + 9)).await;
        assert!(
            handle_select_worker_dry_run(&ctx, &request)
                .await
                .worker
                .is_none(),
            "failed growth cannot bypass the cold allowance and protected free-space floor"
        );
        assert!(ctx.history.active_builds().is_empty());
    }

    #[tokio::test]
    async fn automatic_disk_budget_api_relocates_reported_21_gib_test_and_admits_small_control() {
        let _guard = test_guard!();
        let directory = tempfile::tempdir().unwrap().keep();
        let history_path = directory.join("history.jsonl");
        let pool = WorkerPool::new();
        for (id, free_gib) in [("hz3", 33.0), ("spare", 100.0)] {
            pool.add_worker(make_test_worker(id, 8)).await;
            set_test_build_disk(&pool, id, free_gib).await;
        }
        let mut ctx = make_test_context(pool);
        replace_test_history(
            &mut ctx,
            BuildHistory::new(100).with_persistence(history_path.clone()),
        );
        let gib = rch_common::BuildDiskBudget::GIB;

        // Feed attributed measurements through admitted, owner-checked API
        // completions. The reported failed 21 GiB build stays a lower bound;
        // it must never be treated as evidence of a successful small build.
        for (project, peak_gib, exit_code) in [("frankennumpy", 21, 101), ("small-control", 2, 0)] {
            set_test_build_disk(&ctx.pool, "spare", 100.0).await;
            let ApiRequest::SelectWorker { request, .. } = parse_request(&format!(
                "GET /select-worker?project={project}&command=cargo%20test%20--workspace&cores=1&worker=spare&runtime=none",
            ))
            .unwrap() else {
                panic!("expected ordinary selection request")
            };
            assert_eq!(request.disk_headroom_gib, 0);
            let owner = format!("rchw-measured-{project}");
            let response =
                handle_select_worker_with_wrapper(&ctx, request, false, None, Some(owner.clone()))
                    .await
                    .unwrap();
            let selected = response.worker.expect("cold build fits the spare worker");
            assert_eq!(selected.id.as_str(), "spare");
            let budget = selected.disk_budget.expect("automatic command budget");
            assert_eq!(budget.max_growth_bytes, 40 * gib);
            let build_id = response.build_id.unwrap();
            assert_eq!(ctx.history.reserved_disk_headroom_gib("spare"), 40);
            let heartbeat = handle_build_heartbeat(
                &ctx,
                BuildHeartbeatRequest {
                    build_id,
                    worker_id: WorkerId::new("spare"),
                    hook_pid: None,
                    local_wrapper_id: Some(owner.clone()),
                    remote_pgid_file: None,
                    phase: rch_common::BuildHeartbeatPhase::Execute,
                    detail: None,
                    progress_counter: Some(1),
                    progress_percent: None,
                },
            )
            .await;
            assert_eq!(heartbeat.status, "ok");

            let observation = crate::headroom::cold_footprint_observation(peak_gib);
            let encoded = urlencoding_encode(&serde_json::to_string(&observation).unwrap());
            let ApiRequest::ReleaseWorker(receipt) = parse_request(&format!(
                "POST /release-worker?worker=spare&build_id={build_id}&local_wrapper_id={owner}&exit_code={exit_code}&disk_peak_output_bytes={}&disk_observation={encoded}",
                peak_gib * gib,
            ))
            .unwrap() else {
                panic!("expected measured release receipt")
            };
            let mut wrong_owner = receipt.clone();
            wrong_owner.local_wrapper_id = Some("rchw-other-owner".into());
            assert!(handle_release_worker(&ctx, *wrong_owner).await.is_err());
            assert_eq!(
                ctx.history
                    .learned_footprint_gib(project, "cargo test --workspace"),
                None,
            );
            assert_eq!(ctx.history.reserved_disk_headroom_gib("spare"), 40);
            handle_release_worker(&ctx, *receipt).await.unwrap();
            assert_eq!(ctx.history.reserved_disk_headroom_gib("spare"), 0);
            assert_eq!(
                ctx.history
                    .terminal_build(build_id, &owner)
                    .unwrap()
                    .exit_code,
                exit_code,
            );
        }

        // Startup must bind placement and admission to the same persisted
        // measurements, including the failed build's conservative cold floor.
        replace_test_history(
            &mut ctx,
            BuildHistory::load_from_file(&history_path, 100).unwrap(),
        );
        assert_eq!(
            ctx.history
                .learned_footprint_gib("frankennumpy", "cargo test --workspace"),
            Some(32.0),
        );
        assert_eq!(
            ctx.history
                .learned_footprint_gib("small-control", "cargo test --workspace"),
            Some(2.0),
        );
        for (id, free_gib) in [("hz3", 33.0), ("spare", 100.0)] {
            set_test_build_disk(&ctx.pool, id, free_gib).await;
        }
        let ApiRequest::SelectWorker { request, .. } = parse_request(
            "GET /select-worker?project=frankennumpy&command=cargo%20test%20--workspace&cores=1&runtime=none",
        )
        .unwrap() else {
            panic!("expected automatic admission request")
        };
        let preview = handle_select_worker_dry_run(&ctx, &request).await;
        let preview_worker = preview.worker.expect("preview finds the safe spare");
        assert_eq!(preview_worker.id.as_str(), "spare");
        let expected_budget = preview_worker.disk_budget.unwrap();
        assert_eq!(expected_budget.max_growth_bytes, 40 * gib);
        assert_eq!(expected_budget.min_free_bytes, 10 * gib);
        assert!(preview.build_id.is_none());
        assert!(ctx.history.active_builds().is_empty());

        let mut forced = request.clone();
        forced.preferred_workers = vec![WorkerId::new("hz3")];
        let refused = handle_select_worker_with_wrapper(
            &ctx,
            forced,
            false,
            None,
            Some("rchw-forced-incident-retry".into()),
        )
        .await
        .unwrap();
        assert!(refused.worker.is_none());
        assert!(refused.build_id.is_none());
        assert!(refused.diagnostics.unwrap().workers.iter().any(|worker| {
            worker.worker_id.as_str() == "hz3"
                && worker
                    .reason_codes
                    .iter()
                    .any(|code| code.starts_with("disk_headroom"))
        }),);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("hz3"), 0);

        let relocated = handle_select_worker_with_wrapper(
            &ctx,
            request.clone(),
            false,
            None,
            Some("rchw-safe-incident-retry".into()),
        )
        .await
        .unwrap();
        let selected = relocated.worker.unwrap();
        assert_eq!(selected.id.as_str(), "spare");
        assert_eq!(selected.disk_budget, Some(expected_budget));
        let active = ctx
            .history
            .active_build(relocated.build_id.unwrap())
            .unwrap();
        assert_eq!(active.disk_headroom_gib, 40);
        assert_eq!(active.disk_floor_gib, 10);

        let mut small = request;
        small.project = "small-control".into();
        small.preferred_workers = vec![WorkerId::new("hz3")];
        let admitted = handle_select_worker_with_wrapper(
            &ctx,
            small,
            false,
            None,
            Some("rchw-small-control".into()),
        )
        .await
        .unwrap();
        let selected = admitted.worker.expect("measured small build fits hz3");
        assert_eq!(selected.id.as_str(), "hz3");
        assert_eq!(selected.disk_budget.unwrap().max_growth_bytes, 4 * gib);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("hz3"), 4);
        assert_eq!(ctx.history.reserved_disk_headroom_gib("spare"), 40);
        assert_eq!(ctx.history.active_builds().len(), 2);
    }

    #[test]
    fn test_parse_request_basic() {
        let _guard = test_guard!();
        let req = parse_request("GET /select-worker?project=myproject&cores=4").unwrap();
        assert!(matches!(req, ApiRequest::SelectWorker { .. }));
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            return;
        };
        assert_eq!(req.project, "myproject");
        assert_eq!(req.estimated_cores, 4);
    }

    #[test]
    fn test_parse_request_project_only() {
        let _guard = test_guard!();
        let req = parse_request("GET /select-worker?project=test").unwrap();
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            assert!(false, "expected select-worker request");
            return;
        };
        assert_eq!(req.project, "test");
        assert_eq!(req.estimated_cores, 1); // Default
    }

    #[test]
    fn test_parse_request_dry_run_flag() {
        let _guard = test_guard!();
        for (line, expected) in [
            ("GET /select-worker?project=p&cores=2&dry_run=1", true),
            ("GET /select-worker?project=p&cores=2&dry_run=true", true),
            ("GET /select-worker?project=p&cores=2&dry_run=0", false),
            ("GET /select-worker?project=p&cores=2", false),
        ] {
            let ApiRequest::SelectWorker { dry_run, .. } = parse_request(line).unwrap() else {
                panic!("expected select-worker request for {line}");
            };
            assert_eq!(dry_run, expected, "{line}");
        }
    }

    /// `rch diagnose` must be able to ask which worker a build would get
    /// without reserving slots or opening a durable build it cannot release.
    #[tokio::test]
    async fn test_dry_run_selection_reserves_nothing() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("dry-worker", 8)).await;
        set_test_build_disk(&pool, "dry-worker", 100.0).await;
        let worker = pool.get(&WorkerId::new("dry-worker")).await.unwrap();
        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "dry-run-project".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: None,
        };
        let response = handle_select_worker_dry_run(&ctx, &request).await;
        let selected = response.worker.expect("dry run should report a worker");
        assert_eq!(selected.id.as_str(), "dry-worker");
        assert_eq!(selected.slots_available, 8);
        assert_eq!(selected.reserved_slots, None);
        assert!(response.build_id.is_none());
        assert_eq!(worker.used_slots(), 0);
        assert!(
            ctx.history
                .active_workers_for_project("dry-run-project")
                .is_empty()
        );
    }

    /// GH #125: the dry run behind `rch diagnose` reports every configured
    /// worker's decision even when it selects one, names a project
    /// exclusion's actual cause, and marks workers outside a requested set.
    #[tokio::test]
    async fn dry_run_selection_inventories_every_worker_with_its_reason() {
        use rch_common::WorkerSelectionDiagnosticDecision as Decision;
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        for id in ["chosen", "busy", "fenced"] {
            pool.add_worker(make_test_worker(id, 8)).await;
            set_test_build_disk(&pool, id, 100.0).await;
        }
        let busy = pool.get(&WorkerId::new("busy")).await.unwrap();
        assert!(busy.reserve_slots(6).await);
        let ctx = make_test_context(pool);
        ctx.history
            .fence_live_checkout("inventory-project", "fenced");
        let mut request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "inventory-project".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: None,
        };
        let entry = |response: &SelectionResponse, id: &str| {
            response
                .diagnostics
                .as_ref()
                .expect("a dry run always reports per-worker diagnostics")
                .workers
                .iter()
                .find(|worker| worker.worker_id.as_str() == id)
                .unwrap_or_else(|| panic!("no diagnostic for {id}"))
                .clone()
        };

        let response = handle_select_worker_dry_run(&ctx, &request).await;
        assert_eq!(response.worker.as_ref().unwrap().id.as_str(), "chosen");
        assert_eq!(response.diagnostics.as_ref().unwrap().workers.len(), 3);
        let chosen = entry(&response, "chosen");
        assert_eq!(chosen.final_decision, Decision::Allow, "{chosen:?}");
        let busy_entry = entry(&response, "busy");
        assert_eq!(busy_entry.final_decision, Decision::Deny);
        assert_eq!(busy_entry.reason_codes, vec!["slots.insufficient"]);
        let fenced = entry(&response, "fenced");
        assert_eq!(fenced.final_decision, Decision::Deny);
        assert!(fenced.active_project_excluded);
        assert_eq!(
            fenced.reason_codes,
            vec!["active_project_exclusion", "project.live_checkout_fenced"]
        );
        assert_eq!(fenced.final_reason, ProjectExclusion::LiveCheckout.reason());
        // A preview reserves nothing, and the plain preview other callers use
        // still attaches diagnostics only to a failed selection.
        assert_eq!(busy.used_slots(), 6);
        assert!(ctx.history.active_builds().is_empty());
        let plain = ctx
            .worker_selector
            .preview_with_exclusions(&ctx.pool, &request, &std::collections::HashSet::new())
            .await;
        assert!(plain.worker.is_some() && plain.diagnostics.is_none());

        request.preferred_workers = vec![WorkerId::new("chosen")];
        let response = handle_select_worker_dry_run(&ctx, &request).await;
        assert_eq!(response.worker.as_ref().unwrap().id.as_str(), "chosen");
        assert_eq!(entry(&response, "chosen").final_decision, Decision::Allow);
        for id in ["busy", "fenced"] {
            let other = entry(&response, id);
            assert_eq!(other.final_decision, Decision::Deny, "{id}");
            assert_eq!(other.reason_codes, vec!["selection.not_requested"], "{id}");
            assert_eq!(
                other.final_reason, "not in the requested worker set",
                "{id}"
            );
        }
    }

    #[tokio::test]
    async fn dry_run_preview_exclude_worker_is_preview_only_and_steers_selection() {
        let _guard = test_guard!();
        // Real (non-dry-run) selections must reject exclude_worker.
        assert!(
            parse_request("GET /select-worker?project=p&cores=2&exclude_worker=ts1").is_err(),
            "exclude_worker must be rejected when dry_run is false"
        );
        let ApiRequest::SelectWorker {
            dry_run,
            preview_excluded_workers,
            ..
        } = parse_request(
            "GET /select-worker?project=p&cores=2&dry_run=1&exclude_worker=ts1&exclude_worker=ovh-a",
        )
        .unwrap()
        else {
            panic!("expected SelectWorker");
        };
        assert!(dry_run);
        assert_eq!(
            preview_excluded_workers,
            vec![WorkerId::new("ts1"), WorkerId::new("ovh-a")]
        );

        let pool = WorkerPool::new();
        for id in ["ts1", "ovh-a", "vmi1"] {
            pool.add_worker(make_test_worker(id, 8)).await;
            set_test_build_disk(&pool, id, 100.0).await;
        }
        let ctx = make_test_context(pool);
        // Existing live-checkout fence on ovh-a should retain its stronger cause.
        ctx.history.fence_live_checkout("sbh", "ovh-a");
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "sbh".to_string(),
            command: Some("cargo clippy".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: None,
        };
        let response = handle_select_worker_dry_run_with_options(
            &ctx,
            &request,
            None,
            &[WorkerId::new("ts1"), WorkerId::new("ovh-a")],
        )
        .await;
        assert_eq!(response.worker.as_ref().unwrap().id.as_str(), "vmi1");
        let diag = response.diagnostics.as_ref().unwrap();
        let ts1 = diag
            .workers
            .iter()
            .find(|w| w.worker_id.as_str() == "ts1")
            .unwrap();
        assert_eq!(
            ts1.reason_codes,
            vec!["active_project_exclusion", "project.preview_excluded"]
        );
        let ovh = diag
            .workers
            .iter()
            .find(|w| w.worker_id.as_str() == "ovh-a")
            .unwrap();
        assert_eq!(
            ovh.reason_codes,
            vec!["active_project_exclusion", "project.live_checkout_fenced"]
        );
    }

    #[test]
    fn test_parse_request_zero_cores_defaults_to_one() {
        let _guard = test_guard!();
        let req = parse_request("GET /select-worker?project=test&cores=0").unwrap();
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            assert!(false, "expected select-worker request");
            return;
        };
        assert_eq!(req.estimated_cores, 1);
    }

    #[test]
    fn test_parse_request_with_spaces() {
        let _guard = test_guard!();
        let req = parse_request("GET /select-worker?project=my%20project&cores=2").unwrap();
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            assert!(false, "expected select-worker request");
            return;
        };
        assert_eq!(req.project, "my project");
        assert_eq!(req.estimated_cores, 2);
    }

    #[test]
    fn test_parse_request_carries_valid_local_wrapper_id_separately_from_command() {
        let _guard = test_guard!();
        let request = parse_request(
            "GET /select-worker?project=test&command=cargo%20build&local_wrapper_id=rchw-lease-1",
        )
        .unwrap();
        let ApiRequest::SelectWorker {
            request,
            local_wrapper_id,
            ..
        } = request
        else {
            panic!("expected select-worker request");
        };
        assert_eq!(request.command.as_deref(), Some("cargo build"));
        assert_eq!(local_wrapper_id.as_deref(), Some("rchw-lease-1"));
    }

    #[test]
    fn test_parse_request_with_priority_hint() {
        let _guard = test_guard!();
        let req = parse_request("GET /select-worker?project=test&cores=2&priority=high").unwrap();
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            assert!(false, "expected select-worker request");
            return;
        };
        assert_eq!(req.command_priority, rch_common::CommandPriority::High);
    }

    #[test]
    fn test_parse_request_with_preferred_workers() {
        let _guard = test_guard!();
        let req = parse_request(
            "GET /select-worker?project=test&worker=ts2&workers=vmi1%2Cvmi2&preferred=fast",
        )
        .unwrap();
        assert!(matches!(req, ApiRequest::SelectWorker { .. }));
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            return;
        };
        let ids: Vec<&str> = req
            .preferred_workers
            .iter()
            .map(|worker| worker.as_str())
            .collect();
        assert_eq!(ids, vec!["ts2", "vmi1", "vmi2", "fast"]);
    }

    #[test]
    fn test_parse_request_invalid_priority_defaults_to_normal() {
        let _guard = test_guard!();
        let req = parse_request("GET /select-worker?project=test&cores=2&priority=urgent").unwrap();
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            assert!(false, "expected select-worker request");
            return;
        };
        assert_eq!(req.command_priority, rch_common::CommandPriority::Normal);
    }

    #[test]
    fn test_parse_request_status() {
        let _guard = test_guard!();
        let req = parse_request("GET /status").unwrap();
        assert!(matches!(req, ApiRequest::Status), "expected status request");
    }

    #[test]
    fn test_parse_request_test_run() {
        let _guard = test_guard!();
        let req = parse_request("POST /test-run").unwrap();
        assert!(
            matches!(req, ApiRequest::TestRun),
            "expected test run request"
        );
    }

    #[test]
    fn test_parse_request_build_heartbeat() {
        let _guard = test_guard!();
        let req = parse_request("POST /build-heartbeat").unwrap();
        assert!(
            matches!(req, ApiRequest::BuildHeartbeat),
            "expected build-heartbeat request"
        );
    }

    #[test]
    fn test_parse_request_speedscore() {
        let _guard = test_guard!();
        let req = parse_request("GET /speedscore/css").unwrap();
        match req {
            ApiRequest::SpeedScore { worker_id } => {
                assert_eq!(worker_id.as_str(), "css");
            }
            _ => assert!(false, "expected speedscore request"),
        }
    }

    #[test]
    fn test_parse_request_speedscore_history() {
        let _guard = test_guard!();
        let req = parse_request("GET /speedscore/css/history?days=7&limit=25&offset=5").unwrap();
        match req {
            ApiRequest::SpeedScoreHistory {
                worker_id,
                days,
                limit,
                offset,
            } => {
                assert_eq!(worker_id.as_str(), "css");
                assert_eq!(days, 7);
                assert_eq!(limit, 25);
                assert_eq!(offset, 5);
            }
            _ => assert!(false, "expected speedscore history request"),
        }
    }

    #[test]
    fn test_parse_request_speedscores() {
        let _guard = test_guard!();
        let req = parse_request("GET /speedscores").unwrap();
        assert!(
            matches!(req, ApiRequest::SpeedScores),
            "expected speedscores request"
        );
    }

    #[test]
    fn test_parse_request_workers_capabilities() {
        let _guard = test_guard!();
        let req = parse_request("GET /workers/capabilities").unwrap();
        match req {
            ApiRequest::WorkersCapabilities { refresh, worker_id } => {
                assert!(!refresh);
                assert!(worker_id.is_none());
            }
            _ => assert!(false, "expected workers capabilities request"),
        }

        let req = parse_request("GET /workers/capabilities?refresh=true").unwrap();
        match req {
            ApiRequest::WorkersCapabilities { refresh, worker_id } => {
                assert!(refresh);
                assert!(worker_id.is_none());
            }
            _ => assert!(false, "expected workers capabilities request"),
        }

        let req =
            parse_request("GET /workers/capabilities?worker=worker%2D1&refresh=true").unwrap();
        match req {
            ApiRequest::WorkersCapabilities { refresh, worker_id } => {
                assert!(refresh);
                assert_eq!(worker_id, Some(WorkerId::new("worker-1")));
            }
            _ => panic!("expected targeted worker capabilities request"),
        }
        for invalid in [
            "GET /workers/capabilities?refresh=true&worker=",
            "GET /workers/capabilities?worker=worker1&worker=worker2",
        ] {
            assert!(parse_request(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn test_parse_request_benchmark_trigger() {
        let _guard = test_guard!();
        let req = parse_request("POST /benchmark/trigger/css").unwrap();
        match req {
            ApiRequest::BenchmarkTrigger { worker_id } => {
                assert_eq!(worker_id.as_str(), "css");
            }
            _ => assert!(false, "expected benchmark trigger request"),
        }

        let req = parse_request("POST /benchmark/trigger?worker=css").unwrap();
        match req {
            ApiRequest::BenchmarkTrigger { worker_id } => {
                assert_eq!(worker_id.as_str(), "css");
            }
            _ => assert!(false, "expected benchmark trigger query request"),
        }
    }

    #[test]
    fn test_parse_request_events() {
        let _guard = test_guard!();
        let req = parse_request("GET /events").unwrap();
        assert!(matches!(req, ApiRequest::Events), "expected events request");
    }

    #[test]
    fn footprint_routes_require_explicit_unambiguous_selections() {
        for (request, project, command, forget) in [
            ("GET /footprints?project=engine", "engine", None, false),
            (
                "GET /footprints?project=engine HTTP/1.1",
                "engine",
                None,
                false,
            ),
            (
                "POST /footprints/forget?project=engine%2B%26%CE%B1&command=%20cargo+test%20",
                "engine+&α",
                Some("cargo test"),
                true,
            ),
            (
                "GET /footprints?project=%20engine%20&command=cargo%20test%20--filter%3Dx%26y",
                " engine ",
                Some("cargo test --filter=x&y"),
                false,
            ),
        ] {
            let ApiRequest::Footprints {
                project: actual_project,
                command: actual_command,
                forget: actual_forget,
            } = parse_request(request).unwrap()
            else {
                panic!("expected footprint route: {request}");
            };
            assert_eq!(actual_project, project);
            assert_eq!(actual_command.as_deref(), command);
            assert_eq!(actual_forget, forget);
        }
        for request in [
            "GET /footprints",
            "GET /footprints?project=",
            "GET /footprints?project=+",
            "GET /footprints?project=engine&command=",
            "GET /footprints?project=engine&command=%20",
            "GET /footprints?project=engine&project=other",
            "GET /footprints?project=engine&command=a&command=b",
            "GET /footprints?project=engine&all=true",
            "GET /footprints?project=engine&",
            "GET /footprints?project=engine&command",
            "GET /footprints?command=cargo+test",
            "GET /footprints?project=%",
            "GET /footprints?project=%0",
            "GET /footprints?project=%GG",
            "GET /footprints?project=%FF",
            "GET /footprints?project=%C3%28",
            "GET /footprints?project=engine%0A",
            "GET /footprints?project=engine&command=cargo%00test",
            "GET /footprints?%70roject=engine",
            "POST /footprints?project=engine",
            "GET /footprints/forget?project=engine",
            "POST /footprints/forget/extra?project=engine",
            "POST /footprints/forget-extra?project=engine",
            "POST /footprints-extra?project=engine",
            "DELETE /footprints/forget?project=engine",
            "POST /footprints/forget?project=engine &command=cargo+test",
            "POST /footprints/forget?project=engine\t&command=cargo+test",
            "POST /footprints/forget?project=engine HTTP/1.0 &command=cargo+test",
            "POST /footprints/forget?project=engine /other-target",
            "GET /footprints?project=engine HTTP/2.0",
        ] {
            assert!(parse_request(request).is_err(), "must reject {request}");
        }
        assert!(parse_request(&format!("GET /footprints?project={}", "x".repeat(4097))).is_err());
    }

    #[tokio::test]
    async fn footprint_socket_show_and_scoped_forget_survive_reload() {
        use crate::headroom::{FootprintBook, family_footprint_key, footprint_key};

        let _guard = test_guard!();
        let root = tempfile::TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let project = "engine+&α";
        let command = "cargo test -p core";
        let other_project = "engine+&α-extra";
        let now = Utc::now().timestamp();
        let mut book = FootprintBook::default();
        book.record(&footprint_key(project, command), 72.0, now, true);
        book.record(&family_footprint_key(project, command), 50.0, now, false);
        book.record(&footprint_key(project, "cargo check"), 11.0, now, true);
        book.record(&footprint_key(other_project, command), 9.0, now, true);
        book.persist(&path.with_extension("footprints.json"))
            .unwrap();
        let mut ctx = make_test_context(WorkerPool::new());
        replace_test_history(&mut ctx, BuildHistory::load_from_file(&path, 20).unwrap());

        async fn request(ctx: &DaemonContext, line: &str) -> serde_json::Value {
            let (mut client, server) = UnixStream::pair().unwrap();
            let (shutdown_tx, _) = tokio::sync::mpsc::channel(1);
            let task = tokio::spawn(handle_connection(server, ctx.clone(), shutdown_tx));
            client.write_all(line.as_bytes()).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut response))
                .await
                .expect("footprint response deadline")
                .unwrap();
            task.await.unwrap().unwrap();
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
        }

        let shown = request(
            &ctx,
            "GET /footprints?project=engine%2B%26%CE%B1&command=cargo+test+-p+core\n",
        )
        .await;
        assert_eq!(shown["success"], true);
        assert_eq!(shown["command"], "footprints show");
        let snapshot: rch_common::footprints::FootprintSnapshot =
            serde_json::from_value(shown["data"].clone()).unwrap();
        assert_eq!(snapshot.project, project);
        assert_eq!(snapshot.learned_gib, Some(72.0));
        assert_eq!(snapshot.records.len(), 2);

        let forgotten = request(
            &ctx,
            "POST /footprints/forget?project=engine%2B%26%CE%B1&command=cargo+test+-p+core\n",
        )
        .await;
        assert_eq!(forgotten["success"], true);
        assert_eq!(forgotten["command"], "footprints forget");
        assert_eq!(forgotten["data"]["removed_entries"], 1);
        assert_eq!(forgotten["data"]["persisted"], true);
        let reloaded = BuildHistory::load_from_file(&path, 20).unwrap();
        assert_eq!(reloaded.learned_footprint_gib(project, command), Some(50.0));
        assert_eq!(
            reloaded.learned_footprint_gib(project, "cargo check"),
            Some(11.0)
        );
        assert_eq!(
            reloaded.learned_footprint_gib(other_project, command),
            Some(9.0)
        );
        assert!(ctx.history.active_builds().is_empty());
        assert_eq!(ctx.history.queue_depth(), 0);

        let forgotten = request(&ctx, "POST /footprints/forget?project=engine%2B%26%CE%B1\n").await;
        assert_eq!(forgotten["success"], true);
        assert_eq!(forgotten["data"]["removed_entries"], 2);
        let reloaded = BuildHistory::load_from_file(&path, 20).unwrap();
        assert!(
            reloaded
                .footprint_snapshot(project, None)
                .records
                .is_empty()
        );
        assert_eq!(
            reloaded.learned_footprint_gib(other_project, command),
            Some(9.0)
        );

        // A failed durable reset must be an explicit wire error and leave the
        // live evidence intact. Block only the temporary fixture's destination.
        let footprint_path = path.with_extension("footprints.json");
        std::fs::rename(&footprint_path, root.path().join("saved-footprints.json")).unwrap();
        std::fs::create_dir(&footprint_path).unwrap();
        let refused = request(
            &ctx,
            "POST /footprints/forget?project=engine%2B%26%CE%B1-extra\n",
        )
        .await;
        assert_eq!(refused["success"], false);
        assert_eq!(refused["command"], "footprints forget");
        assert!(
            refused["error"]["details"]
                .as_str()
                .unwrap()
                .contains("failed")
        );
        assert_eq!(
            ctx.history.learned_footprint_gib(other_project, command),
            Some(9.0)
        );
    }

    #[tokio::test]
    async fn socket_request_duration_records_real_responses_and_errors() {
        use prometheus::Encoder;

        let _guard = test_guard!();
        let registry = prometheus::Registry::new();
        let observations = rch_telemetry::metrics::Metrics::new().expect("metrics");
        observations.register(&registry).expect("register metrics");
        let histogram = observations
            .request_duration_seconds
            .with_label_values(&["rchd_api"]);

        for request in ["GET /health\n", "GET /unknown-endpoint\n"] {
            let (mut client, server) = UnixStream::pair().expect("socket pair");
            let (shutdown_tx, _shutdown_rx) = tokio::sync::mpsc::channel(1);
            let task = tokio::spawn(handle_connection_with_metrics(
                server,
                make_test_context(WorkerPool::new()),
                shutdown_tx,
                Some(observations.clone()),
            ));
            client.write_all(request.as_bytes()).await.expect("request");
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_string(&mut response))
                .await
                .expect("response deadline")
                .expect("response bytes");
            let result = task.await.expect("join handler");
            if request.contains("/health") {
                result.expect("write health response");
                assert!(response.starts_with("HTTP/1.0"), "{response}");
                let body = response.split_once("\r\n\r\n").expect("HTTP body").1;
                let body: serde_json::Value = serde_json::from_str(body).expect("JSON response");
                assert!(body.get("status").is_some(), "{body}");
            } else {
                let error = result.expect_err("unknown route returns early");
                assert!(error.to_string().contains("Unknown endpoint"), "{error}");
                assert!(response.is_empty(), "no response was written: {response}");
            }
        }
        assert_eq!(histogram.get_sample_count(), 2);
        let mut text = Vec::new();
        prometheus::TextEncoder::new()
            .encode(&registry.gather(), &mut text)
            .expect("encode registered collector");
        assert!(
            String::from_utf8(text)
                .unwrap()
                .contains("rch_request_duration_seconds_count{entrypoint=\"rchd_api\"} 2\n")
        );
    }

    #[tokio::test]
    async fn socket_request_duration_observes_cancellation_but_excludes_event_streams() {
        let _guard = test_guard!();
        let observations = rch_telemetry::metrics::Metrics::new().expect("metrics");
        let histogram = observations
            .request_duration_seconds
            .with_label_values(&["rchd_api"]);
        let (mut client, server) = UnixStream::pair().expect("socket pair");
        let (shutdown_tx, _shutdown_rx) = tokio::sync::mpsc::channel(1);
        client
            .write_all(b"POST /build-heartbeat\n")
            .await
            .expect("request without body");
        let request = handle_connection_with_metrics(
            server,
            make_test_context(WorkerPool::new()),
            shutdown_tx,
            Some(observations.clone()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), request)
                .await
                .is_err(),
            "cancel the handler while it waits for the heartbeat body"
        );
        assert_eq!(histogram.get_sample_count(), 1, "cancelled finite request");

        let (mut client, server) = UnixStream::pair().expect("socket pair");
        let (shutdown_tx, _shutdown_rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(handle_connection_with_metrics(
            server,
            make_test_context(WorkerPool::new()),
            shutdown_tx,
            Some(observations),
        ));
        client.write_all(b"GET /events\n").await.expect("subscribe");
        let mut reader = BufReader::new(client);
        let mut header = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut header))
            .await
            .expect("stream header deadline")
            .expect("stream header");
        assert_eq!(header, "HTTP/1.0 200 OK\r\n");
        task.abort();
        assert!(task.await.expect_err("stream cancelled").is_cancelled());
        assert_eq!(histogram.get_sample_count(), 1, "stream lifetime excluded");
    }

    /// Regression for bd-xqg58: the socket `reload` must read the file the
    /// daemon was launched with (`--workers-config`), not whatever the
    /// default config-dir resolution picks at reload time. On macOS those
    /// can be two different files, and edits to the running one were
    /// silently ignored.
    #[tokio::test]
    async fn test_reload_uses_launch_time_workers_config_path() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let workers_path = dir.path().join("launch-workers.toml");
        std::fs::write(
            &workers_path,
            "[[workers]]\nid = \"reload-launch-path-w1\"\nhost = \"127.0.0.1\"\ntotal_slots = 2\n",
        )
        .expect("write workers.toml");

        let pool = WorkerPool::new();
        let mut ctx = make_test_context(pool.clone());
        ctx.workers_config_path = Some(workers_path);

        let (client, server) = tokio::net::UnixStream::pair().expect("socket pair");
        let (shutdown_tx, _shutdown_rx) = tokio::sync::mpsc::channel(1);
        let server_task = tokio::spawn(handle_connection(server, ctx, shutdown_tx));

        let (mut reader, mut writer) = client.into_split();
        writer
            .write_all(b"POST /reload\n")
            .await
            .expect("send reload");
        let mut raw = String::new();
        reader
            .read_to_string(&mut raw)
            .await
            .expect("read response");
        server_task.await.expect("join").expect("handle_connection");

        // Replies are framed as HTTP/1.0: status line, headers, blank line, body.
        let body = raw
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or(&raw);
        let response: serde_json::Value =
            serde_json::from_str(body.trim()).expect("reload response body is JSON");
        assert_eq!(response["success"], true, "response: {response}");
        assert_eq!(response["added"], 1, "response: {response}");
        assert!(
            pool.get(&WorkerId::new("reload-launch-path-w1"))
                .await
                .is_some(),
            "worker from the launch-time workers.toml must be in the pool"
        );
    }

    #[test]
    fn test_parse_request_reload() {
        let _guard = test_guard!();
        let req = parse_request("POST /reload").unwrap();
        assert!(matches!(req, ApiRequest::Reload), "expected reload request");
    }

    #[test]
    fn test_parse_request_reload_get_fails() {
        let _guard = test_guard!();
        // GET method should not work for reload
        let result = parse_request("GET /reload");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_request_telemetry_poll() {
        let _guard = test_guard!();
        let req = parse_request("POST /telemetry/poll?worker=css").unwrap();
        match req {
            ApiRequest::TelemetryPoll { worker_id } => {
                assert_eq!(worker_id.as_str(), "css");
            }
            _ => assert!(false, "expected telemetry poll request"),
        }
    }

    #[test]
    fn test_parse_request_self_test_status() {
        let _guard = test_guard!();
        let req = parse_request("GET /self-test/status").unwrap();
        assert!(
            matches!(req, ApiRequest::SelfTestStatus),
            "expected self-test status request"
        );
    }

    #[test]
    fn test_parse_request_self_test_history() {
        let _guard = test_guard!();
        let req = parse_request("GET /self-test/history?limit=5").unwrap();
        match req {
            ApiRequest::SelfTestHistory { limit } => assert_eq!(limit, 5),
            _ => assert!(false, "expected self-test history request"),
        }
    }

    #[test]
    fn test_parse_request_self_test_run() {
        let _guard = test_guard!();
        let req =
            parse_request("POST /self-test/run?worker=css&timeout=120&debug=1&scheduled=false")
                .unwrap();
        let ApiRequest::SelfTestRun(req) = req else {
            assert!(false, "expected self-test run request");
            return;
        };
        assert_eq!(req.worker_ids, vec!["css".to_string()]);
        assert_eq!(req.timeout_secs, Some(120));
        assert!(!req.release_mode);
        assert!(!req.scheduled);
    }

    #[test]
    fn test_parse_request_with_toolchain() {
        let _guard = test_guard!();
        // Create a toolchain JSON and URL encode it
        let toolchain_json = r###"{"channel":"nightly","date":"2024-01-01","full_version":"rustc 1.76.0-nightly"}"###;
        let encoded = urlencoding_encode(toolchain_json);
        let query = format!(
            "GET /select-worker?project=test&cores=4&toolchain={}",
            encoded
        );

        let req = parse_request(&query).unwrap();
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            assert!(false, "expected select-worker request");
            return;
        };

        assert_eq!(req.project, "test");
        assert_eq!(req.estimated_cores, 4);
        assert!(req.toolchain.is_some());

        let tc = req.toolchain.unwrap();
        assert_eq!(tc.channel, "nightly");
        assert_eq!(tc.date, Some("2024-01-01".to_string()));
    }

    #[test]
    fn test_parse_request_with_runtime() {
        let _guard = test_guard!();
        let query = "GET /select-worker?project=test&runtime=bun";
        let req = parse_request(query).unwrap();
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            assert!(false, "expected select-worker request");
            return;
        };
        assert_eq!(req.required_runtime, RequiredRuntime::Bun);

        let query = "GET /select-worker?project=test&runtime=rust";
        let req = parse_request(query).unwrap();
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            assert!(false, "expected select-worker request");
            return;
        };
        assert_eq!(req.required_runtime, RequiredRuntime::Rust);

        // Invalid runtime should default to None
        let query = "GET /select-worker?project=test&runtime=invalid";
        let req = parse_request(query).unwrap();
        let ApiRequest::SelectWorker { request: req, .. } = req else {
            assert!(false, "expected select-worker request");
            return;
        };
        assert_eq!(req.required_runtime, RequiredRuntime::None);
    }

    #[test]
    fn test_parse_request_missing_project() {
        let _guard = test_guard!();
        let result = parse_request("GET /select-worker?cores=4");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_request_invalid_method() {
        let _guard = test_guard!();
        let result = parse_request("PUT /select-worker?project=test");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_request_unknown_endpoint() {
        let _guard = test_guard!();
        let result = parse_request("GET /unknown?project=test");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_request_rejects_route_prefix_typos() {
        let _guard = test_guard!();
        let cases = [
            "POST /benchmark/trigger-extra?worker=css",
            "GET /self-test/history-extra?limit=5",
            "POST /self-test/run-extra?worker=css",
            "POST /release-worker-extra?worker=css&slots=4",
            "POST /record-build-extra?worker=css&project=myproject",
            "POST /build-heartbeat-extra",
            "POST /test-run-extra",
            "GET /select-worker-extra?project=test",
        ];

        for request in cases {
            assert!(
                parse_request(request).is_err(),
                "route typo should be rejected: {request}"
            );
        }
    }

    #[test]
    fn test_percent_unescape_query_value_basic() {
        let _guard = test_guard!();
        assert_eq!(percent_unescape_query_value("hello%20world"), "hello world");
        assert_eq!(
            percent_unescape_query_value("path%2Fto%2Ffile"),
            "path/to/file"
        );
        assert_eq!(percent_unescape_query_value("foo%3Abar"), "foo:bar");
    }

    #[test]
    fn test_percent_unescape_query_value_special_chars() {
        let _guard = test_guard!();
        assert_eq!(percent_unescape_query_value("a%26b%3Dc"), "a&b=c");
        assert_eq!(percent_unescape_query_value("100%25"), "100%");
        assert_eq!(percent_unescape_query_value("hello%2Bworld"), "hello+world");
    }

    #[test]
    fn test_percent_unescape_query_value_plus_as_space() {
        let _guard = test_guard!();
        assert_eq!(percent_unescape_query_value("hello+world"), "hello world");
    }

    #[test]
    fn test_percent_unescape_query_value_no_escapes() {
        let _guard = test_guard!();
        assert_eq!(percent_unescape_query_value("simple"), "simple");
        assert_eq!(
            percent_unescape_query_value("with-dash_underscore"),
            "with-dash_underscore"
        );
    }

    #[test]
    fn test_percent_unescape_query_value_invalid() {
        let _guard = test_guard!();
        // Invalid hex should be preserved
        assert_eq!(percent_unescape_query_value("foo%GGbar"), "foo%GGbar");
        // Incomplete sequence at end
        assert_eq!(percent_unescape_query_value("foo%"), "foo%");
    }

    #[test]
    fn test_percent_unescape_query_value_utf8() {
        let _guard = test_guard!();
        // "é" is %C3%A9 in UTF-8
        assert_eq!(percent_unescape_query_value("%C3%A9"), "é");
        // "こんにちは" (Konnichiwa)
        // こ: %E3%81%93
        // ん: %E3%82%93
        // に: %E3%81%AB
        // ち: %E3%81%A1
        // は: %E3%81%AF
        assert_eq!(
            percent_unescape_query_value("%E3%81%93%E3%82%93%E3%81%AB%E3%81%A1%E3%81%AF"),
            "こんにちは"
        );
        // Mixed
        assert_eq!(
            percent_unescape_query_value("hello%20%F0%9F%8C%8D"),
            "hello 🌍"
        );
    }

    // Helper for test_parse_request_with_toolchain
    fn urlencoding_encode(s: &str) -> String {
        let mut result = String::with_capacity(s.len() * 3);
        for c in s.chars() {
            match c {
                'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => result.push(c),
                _ => {
                    for byte in c.to_string().as_bytes() {
                        result.push('%');
                        result.push_str(&format!("{:02X}", byte));
                    }
                }
            }
        }
        result
    }

    // =========================================================================
    // Selection response tests - reason field scenarios
    // =========================================================================

    use rch_common::{CommandPriority, RequiredRuntime, WorkerConfig, WorkerId, WorkerStatus};

    fn make_test_worker(id: &str, total_slots: u32) -> WorkerConfig {
        WorkerConfig {
            id: WorkerId::new(id),
            host: "localhost".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        }
    }

    #[tokio::test]
    async fn test_handle_select_worker_no_workers_configured() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        assert!(response.worker.is_none());
        assert_eq!(response.reason, SelectionReason::NoWorkersConfigured);
    }

    #[tokio::test]
    async fn test_handle_select_worker_all_unreachable() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        pool.add_worker(make_test_worker("worker2", 8)).await;

        // Mark all workers as unreachable
        pool.set_status(&WorkerId::new("worker1"), WorkerStatus::Unreachable)
            .await;
        pool.set_status(&WorkerId::new("worker2"), WorkerStatus::Unreachable)
            .await;

        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        assert!(response.worker.is_none());
        assert_eq!(response.reason, SelectionReason::AllWorkersUnreachable);
    }

    #[tokio::test]
    async fn test_handle_select_worker_all_busy() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 4)).await;

        // Reserve all slots
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        worker.reserve_slots(4).await;

        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        assert!(response.worker.is_none());
        assert_eq!(response.reason, SelectionReason::AllWorkersBusy);
    }

    #[tokio::test]
    async fn test_handle_select_worker_requested_busy_does_not_use_available_alternate() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("requested", 4)).await;
        pool.add_worker(make_test_worker("alternate", 8)).await;

        let requested = pool.get(&WorkerId::new("requested")).await.unwrap();
        assert!(requested.reserve_slots(4).await);

        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("requested")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        assert!(response.worker.is_none());
        assert_eq!(response.reason, SelectionReason::AllWorkersBusy);
        assert!(response.diagnostics.is_some());
    }

    #[tokio::test]
    async fn queued_job_cancellation_reaches_waiter_without_reserving_slots() {
        let _guard = test_guard!();
        for by_queue_id in [false, true] {
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("requested", 4)).await;
            set_test_build_disk(&pool, "requested", 100.0).await;
            let worker = pool.get(&WorkerId::new("requested")).await.unwrap();
            assert!(worker.reserve_slots(4).await);
            let tmp = tempfile::TempDir::new().unwrap();
            let path = tmp.path().join("history.jsonl");
            let mut ctx = make_test_context(pool);
            replace_test_history(
                &mut ctx,
                BuildHistory::new(10).with_persistence(path.clone()),
            );
            let wrapper = format!("rchw-{}", Uuid::new_v4());
            let request = SelectionRequest {
                source_topology: None,
                isolated_source: false,
                disk_observation_version: 0,
                job_mode: false,
                project: "cancel-queued".into(),
                command: Some("cargo build".into()),
                command_priority: CommandPriority::Normal,
                estimated_cores: 2,
                disk_headroom_gib: 0,
                preferred_workers: vec![WorkerId::new("requested")],
                toolchain: None,
                required_runtime: RequiredRuntime::default(),
                classification_duration_us: None,
                hook_pid: Some(std::process::id()),
                required_tools: Vec::new(),
            };
            let waiting_ctx = ctx.clone();
            let waiting_request = request.clone();
            let waiting_wrapper = wrapper.clone();
            let waiter = tokio::spawn(async move {
                handle_select_worker_with_wrapper(
                    &waiting_ctx,
                    waiting_request,
                    true,
                    Some(5),
                    Some(waiting_wrapper),
                )
                .await
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                while ctx.history.queue_depth() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            let queue_id = ctx.history.queued_builds()[0].id;
            let route = if by_queue_id {
                format!("POST /builds/{queue_id}/cancel\n")
            } else {
                format!("POST /jobs/{wrapper}/cancel\n")
            };
            let (mut client, server) = UnixStream::pair().unwrap();
            let (shutdown_tx, _shutdown_rx) = tokio::sync::mpsc::channel(1);
            let cancellation = tokio::spawn(handle_connection(server, ctx.clone(), shutdown_tx));
            client.write_all(route.as_bytes()).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_string(&mut response))
                .await
                .unwrap()
                .unwrap();
            cancellation.await.unwrap().unwrap();
            let body: serde_json::Value =
                serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(
                body["status"],
                if by_queue_id {
                    "cancelled"
                } else {
                    "cancelled_before_start"
                }
            );
            assert_eq!(body["local_wrapper_id"], wrapper);
            assert_eq!(body["slots_released"], 0);
            worker.release_slots(4).await;
            let response = tokio::time::timeout(Duration::from_secs(3), waiter)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(response.reason, cancelled_selection().reason);
            assert!(response.worker.is_none());
            assert!(response.build_id.is_none());
            assert!(ctx.history.active_builds().is_empty());
            assert_eq!(ctx.history.queue_depth(), 0);
            assert_eq!(worker.available_slots().await, 4);

            replace_test_history(&mut ctx, BuildHistory::load_from_file(&path, 10).unwrap());
            let retry = handle_select_worker_with_wrapper(
                &ctx,
                request,
                false,
                None,
                Some(wrapper.clone()),
            )
            .await
            .unwrap();
            assert_eq!(retry.reason, cancelled_selection().reason);
            assert_eq!(worker.available_slots().await, 4);
            assert_eq!(
                handle_cancel_job(&ctx, &wrapper, false).await.unwrap()["status"],
                "cancelled_before_start"
            );
            assert_eq!(
                handle_cancel_job(&ctx, "unknown-wrapper", false)
                    .await
                    .unwrap()["status"],
                "not_queued"
            );
        }
    }

    #[test]
    fn queued_job_cancel_route_requires_complete_wrapper_identity() {
        let wrapper = format!("rchw-{}", Uuid::new_v4());
        assert!(
            matches!(parse_request(&format!("POST /jobs/{wrapper}/cancel")).unwrap(), ApiRequest::CancelJob { local_wrapper_id } if local_wrapper_id == wrapper)
        );
        for route in [
            "POST /jobs/rchw-invalid/cancel",
            "POST /jobs/1/cancel",
            "POST /jobs/../cancel",
        ] {
            assert!(parse_request(route).is_err());
        }
    }

    #[tokio::test]
    async fn test_handle_select_worker_requested_busy_queue_waits_for_requested_worker() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("requested", 4)).await;
        pool.add_worker(make_test_worker("alternate", 8)).await;

        let requested = pool.get(&WorkerId::new("requested")).await.unwrap();
        assert!(requested.reserve_slots(4).await);
        let release_target = requested.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            release_target.release_slots(4).await;
        });

        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("requested")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let response = handle_select_worker(&ctx, request, true, Some(2))
            .await
            .unwrap();
        let selected = response
            .worker
            .expect("requested worker should become available");
        assert_eq!(selected.id.as_str(), "requested");
    }

    /// bd-7lyue: exercise the socket, durable queue and real reservation path.
    /// A fleet smaller than the estimate must wait while full, then reserve
    /// just the capacity that actually becomes free without changing owners
    /// of the remaining slots.
    #[tokio::test]
    async fn undersized_full_pool_socket_queue_promotes_a_released_slot() {
        let _guard = test_guard!();
        for job_mode in [false, true] {
            let pool = WorkerPool::new();
            for (id, slots) in [("small-a", 2), ("small-b", 3)] {
                pool.add_worker(make_test_worker(id, slots)).await;
                set_test_build_disk(&pool, id, 100.0).await;
                assert!(
                    pool.get(&WorkerId::new(id))
                        .await
                        .unwrap()
                        .reserve_slots(slots)
                        .await
                );
            }
            let tmp = tempfile::TempDir::new().unwrap();
            let path = tmp.path().join("history.jsonl");
            let mut ctx = make_test_context(pool);
            replace_test_history(
                &mut ctx,
                BuildHistory::new(10).with_persistence(path.clone()),
            );
            let wrapper = format!("rchw-{}", Uuid::new_v4());
            let (mut client, server) = UnixStream::pair().unwrap();
            let (shutdown_tx, _) = tokio::sync::mpsc::channel(1);
            let connection = tokio::spawn(handle_connection(server, ctx.clone(), shutdown_tx));
            client
                .write_all(
                    format!(
                        "GET /select-worker?project=undersized-queue&command=cargo%20check&cores=4&runtime=none&job_mode={}&hook_pid={}&local_wrapper_id={wrapper}&wait=1&wait_timeout_secs=5\n",
                        u8::from(job_mode),
                        crate::history::observable_test_process_id(),
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let queued = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Some(queued) = ctx.history.queued_builds().into_iter().next() {
                        break queued;
                    }
                    assert!(
                        !connection.is_finished(),
                        "the all-undersized busy request returned without queueing"
                    );
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the full undersized fleet must enter the durable queue");
            assert_eq!(queued.slots_needed, 4);
            assert_eq!(queued.local_wrapper_id.as_deref(), Some(wrapper.as_str()));
            assert!(ctx.history.active_builds().is_empty());
            assert!(
                BuildHistory::load_from_file(&path, 10)
                    .unwrap()
                    .queued_build(queued.id)
                    .is_some(),
                "the waiting request must survive a daemon restart"
            );

            let small_a = ctx.pool.get(&WorkerId::new("small-a")).await.unwrap();
            let small_b = ctx.pool.get(&WorkerId::new("small-b")).await.unwrap();
            assert_eq!(small_a.used_slots(), 2);
            assert_eq!(small_b.used_slots(), 3);
            small_b.release_slots(1).await;
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(3), client.read_to_string(&mut response))
                .await
                .unwrap()
                .unwrap();
            connection.await.unwrap().unwrap();
            assert!(response.starts_with("HTTP/1.0 200"), "{response}");
            let response: SelectionResponse =
                serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
            let selected = response
                .worker
                .expect("a released slot must promote the waiter");
            assert_eq!(selected.id.as_str(), "small-b");
            assert_eq!(selected.reserved_slots, Some(1));
            assert_eq!(small_a.used_slots(), 2);
            assert_eq!(small_b.used_slots(), 3);
            assert_eq!(ctx.history.queue_depth(), 0);
            let build_id = response.build_id.unwrap();
            let restored = BuildHistory::load_from_file(&path, 10).unwrap();
            assert!(restored.queued_build(queued.id).is_none());
            let active = restored.active_build(build_id).unwrap();
            assert_eq!(active.slots, 1);
            assert_eq!(active.local_wrapper_id.as_deref(), Some(wrapper.as_str()));

            let ApiRequest::ReleaseWorker(release) = parse_request(&format!(
                "POST /release-worker?worker=small-b&build_id={build_id}&local_wrapper_id={wrapper}&exit_code=0"
            ))
            .unwrap() else {
                panic!("release expected")
            };
            handle_release_worker(&ctx, *release).await.unwrap();
            assert_eq!(small_a.used_slots(), 2);
            assert_eq!(
                small_b.used_slots(),
                2,
                "only the new owner's slot is released"
            );
        }
    }

    #[tokio::test]
    async fn test_handle_select_worker_impossible_requested_capacity_never_queues() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("requested", 1)).await;
        pool.add_worker(make_test_worker("alternate", 8)).await;
        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("requested")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let response = tokio::time::timeout(
            Duration::from_millis(200),
            handle_select_worker(&ctx, request, true, Some(2)),
        )
        .await
        .expect("impossible capacity must return without entering the queue")
        .unwrap();
        assert!(response.worker.is_none());
        assert!(matches!(
            response.reason,
            SelectionReason::NoAdmissibleWorkers(ref summary)
                if summary.contains("insufficient_total_slots=1")
        ));
    }

    async fn select_over_socket(ctx: &DaemonContext, query: &str) -> SelectionResponse {
        let (mut client, server) = UnixStream::pair().unwrap();
        let (shutdown_tx, _) = tokio::sync::mpsc::channel(1);
        let connection = tokio::spawn(handle_connection(server, ctx.clone(), shutdown_tx));
        client
            .write_all(format!("GET /select-worker?{query}\n").as_bytes())
            .await
            .unwrap();
        let mut response = String::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            client.read_to_string(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        connection.await.unwrap().unwrap();
        assert!(response.starts_with("HTTP/1.0 200"), "{response}");
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    /// bd-8csrs (2.1.39 canary, fmd): with the default `build_slots = 4`,
    /// `rch exec --job --worker hz4 -- sh -c '...'` was refused because hz4
    /// has 3 slots ("estimated at 4 core(s); pass -j 3"), and so was every
    /// other worker in fmd's pool. A job whose estimate is only that default
    /// (`cores_default=1`) now reserves the whole smaller worker it pinned. A
    /// job without the marker (a stated count, or a client that predates it)
    /// and a compilation keep the refusal.
    #[tokio::test]
    async fn pinned_job_with_a_default_estimate_reserves_the_whole_smaller_worker() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("small", 3)).await;
        pool.add_worker(make_test_worker("big", 8)).await;
        // A job carries a disk budget, so admission needs measured build disk.
        set_test_build_disk(&pool, "small", 190.0).await;
        set_test_build_disk(&pool, "big", 190.0).await;
        let ctx = make_test_context(pool);
        let small = ctx.pool.get(&WorkerId::new("small")).await.unwrap();
        let job = "command=sh%20-c%20gate&cores=4&worker=small&runtime=none&job_mode=1";

        for refused in [
            format!("project=stated&{job}"),
            "project=compile&command=cargo%20build&cores=4&worker=small&runtime=none&cores_default=1"
                .to_string(),
        ] {
            let response = select_over_socket(&ctx, &refused).await;
            assert!(response.worker.is_none(), "{refused}");
            assert!(
                matches!(
                    response.reason,
                    SelectionReason::NoAdmissibleWorkers(ref summary)
                        if summary.contains("insufficient_total_slots=1")
                ),
                "{refused}: {:?}",
                response.reason
            );
            let diagnostics = response.diagnostics.expect("refusal diagnostics");
            assert_eq!(diagnostics.estimated_cores, 4, "{refused}");
        }

        let preview = select_over_socket(
            &ctx,
            &format!("project=preview&{job}&cores_default=1&dry_run=1"),
        )
        .await;
        assert_eq!(preview.worker.expect("fitted preview").id.as_str(), "small");
        assert_eq!(small.available_slots().await, 3);

        let admitted =
            select_over_socket(&ctx, &format!("project=defaulted&{job}&cores_default=1")).await;
        let worker = admitted
            .worker
            .expect("defaulted job fits the pinned worker");
        assert_eq!(worker.id.as_str(), "small");
        assert_eq!(worker.reserved_slots, Some(3));
        assert!(admitted.build_id.is_some());
        assert_eq!(small.available_slots().await, 0);

        // The fitted pin is now merely busy: it queues for the same worker
        // instead of being refused as too small.
        let busy = select_over_socket(&ctx, &format!("project=busy&{job}&cores_default=1")).await;
        assert!(busy.worker.is_none());
        assert_eq!(busy.reason, SelectionReason::AllWorkersBusy);
        let release = small.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            release.release_slots(3).await;
        });
        let queued = select_over_socket(
            &ctx,
            &format!("project=queued&{job}&cores_default=1&wait=1&wait_timeout_secs=5"),
        )
        .await;
        let worker = queued.worker.expect("queued fitted job gets its worker");
        assert_eq!(worker.id.as_str(), "small");
        assert_eq!(worker.reserved_slots, Some(3));
    }

    #[tokio::test]
    async fn test_handle_select_worker_success() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;

        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        assert!(response.worker.is_some());
        assert_eq!(response.reason, SelectionReason::Success);

        let worker = response.worker.unwrap();
        assert_eq!(worker.id.as_str(), "worker1");
        // Should have reserved 2 slots
        assert_eq!(worker.slots_available, 6);
    }

    #[tokio::test]
    async fn test_admission_barrier_refuses_new_worker_selection() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);
        ctx.admission_barrier.write().await.begin_shutdown();
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "restart-guard".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(1234),
        };

        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .expect("barrier returns a structured refusal");

        assert!(response.worker.is_none());
        assert_eq!(
            response.reason,
            SelectionReason::SelectionError("restart_admission_barrier_active".to_string())
        );
        assert!(ctx.history.active_builds().is_empty());
    }

    fn make_test_lease(heartbeat_unix_ms: u64, wrapper_pid: u32) -> DurableJobLease {
        let mut identity = rch_common::job_identity::JobIdentity::new_local();
        identity.admit(42);
        let mut lease = DurableJobLease::new(
            identity,
            wrapper_pid,
            None,
            None,
            heartbeat_unix_ms,
            false,
            true,
            "blake3:test".to_string(),
        );
        lease.admit(42, "worker1".to_string(), heartbeat_unix_ms);
        lease
    }

    fn write_private_test_journal(path: &std::path::Path, bytes: &[u8]) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
    }

    #[tokio::test]
    async fn shared_lease_directory_does_not_gate_or_reap_another_daemons_jobs() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let mut first = make_test_context(WorkerPool::new());
        let mut second = make_test_context(WorkerPool::new());
        first.client_lease_dir = directory.path().to_owned();
        second.client_lease_dir = directory.path().to_owned();
        first.socket_path = directory.path().join("first.sock").to_str().unwrap().into();
        second.socket_path = directory
            .path()
            .join("second.sock")
            .to_str()
            .unwrap()
            .into();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut live_ids = Vec::new();
        let mut terminal_paths = Vec::new();
        for owner in [Some(&first.socket_path), Some(&second.socket_path), None] {
            let mut active = make_test_lease(now, std::process::id());
            if let Some(socket) = owner {
                active.schema_version = rch_common::job_identity::DURABLE_JOB_LEASE_SCHEMA_VERSION;
                active.daemon_socket_path = Some(
                    rch_common::job_identity::normalize_daemon_socket_path(std::path::Path::new(
                        socket,
                    ))
                    .unwrap(),
                );
            }
            let active_path = directory
                .path()
                .join(format!("{}.json", active.identity.local_wrapper_id));
            write_private_test_journal(&active_path, &serde_json::to_vec(&active).unwrap());
            live_ids.push(active.identity.local_wrapper_id.clone());

            let mut terminal = make_test_lease(stale, 1);
            if let Some(socket) = owner {
                terminal.schema_version =
                    rch_common::job_identity::DURABLE_JOB_LEASE_SCHEMA_VERSION;
                terminal.daemon_socket_path = Some(
                    rch_common::job_identity::normalize_daemon_socket_path(std::path::Path::new(
                        socket,
                    ))
                    .unwrap(),
                );
            }
            terminal.acknowledge_terminal(stale);
            let path = directory
                .path()
                .join(format!("{}.json", terminal.identity.local_wrapper_id));
            let bytes = serde_json::to_vec(&terminal).unwrap();
            write_private_test_journal(&path, &bytes);
            terminal_paths.push((path, bytes));
        }
        for (context, owned) in [(&first, 0), (&second, 1)] {
            let mut expected = vec![live_ids[owned].clone(), live_ids[2].clone()];
            expected.sort();
            assert_eq!(bounded_client_lease_scan(context).await.unwrap(), expected);
        }
        bounded_client_lease_maintenance(
            &first,
            Arc::new(ClientLeaseMaintenance::default()),
            |_| Ok(()),
        )
        .await
        .unwrap();
        assert!(!terminal_paths[0].0.exists());
        assert!(!terminal_paths[2].0.exists());
        assert_eq!(
            std::fs::read(&terminal_paths[1].0).unwrap(),
            terminal_paths[1].1,
            "maintenance must leave another daemon's terminal evidence untouched"
        );
    }

    #[tokio::test]
    async fn unverifiable_daemon_ownership_cannot_authorize_restart_or_cleanup() {
        let ctx = make_test_context(WorkerPool::new());
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        for owner in [None, Some(PathBuf::from("relative-owner.sock"))] {
            let mut lease = make_test_lease(stale, 1);
            lease.schema_version = rch_common::job_identity::DURABLE_JOB_LEASE_SCHEMA_VERSION;
            lease.daemon_socket_path = owner;
            lease.acknowledge_terminal(stale);
            let path = ctx
                .client_lease_dir
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            let bytes = serde_json::to_vec(&lease).unwrap();
            write_private_test_journal(&path, &bytes);
            assert!(
                bounded_client_lease_scan(&ctx)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("cannot verify daemon ownership")
            );
            bounded_client_lease_maintenance(
                &ctx,
                Arc::new(ClientLeaseMaintenance::default()),
                |_| Ok(()),
            )
            .await
            .unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn restart_lease_census_is_read_only_even_for_reclaimable_history() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut finished = make_test_lease(stale, std::process::id());
        finished.acknowledge_terminal(stale);
        let path = directory
            .path()
            .join(format!("{}.json", finished.identity.local_wrapper_id));
        let bytes = serde_json::to_vec(&finished).unwrap();
        write_private_test_journal(&path, &bytes);
        let active = make_test_lease(now, std::process::id());
        let active_path = directory
            .path()
            .join(format!("{}.json", active.identity.local_wrapper_id));
        write_private_test_journal(&active_path, &serde_json::to_vec(&active).unwrap());
        let progress = ClientLeaseScanProgress::default();

        let blocked = inspect_client_leases(
            directory.path(),
            std::path::Path::new("/tmp/test.sock"),
            ClientLeaseScanMode::Admission,
            &ClientLeaseCensus::default(),
            &progress,
            |_| panic!("restart readiness must never attempt optional cleanup"),
        )
        .unwrap();

        assert_eq!(blocked, vec![active.identity.local_wrapper_id]);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(!path.with_extension("recovery.lock").exists());
        assert!(active_path.exists());
        assert_eq!(progress.entries.load(Ordering::Relaxed), 2);
        assert_eq!(progress.inspected.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn lease_maintenance_bounds_all_cleanup_and_retains_unmodeled_history() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut candidates = Vec::new();
        for _ in 0..CLIENT_LEASE_CLEANUP_JOBS + 3 {
            let mut lease = make_test_lease(stale, std::process::id());
            lease.acknowledge_terminal(stale);
            let path = directory
                .path()
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(&lease).unwrap());
            candidates.push(path);
        }
        let mut retained = Vec::new();
        for nested in [false, true] {
            let mut lease = make_test_lease(stale, std::process::id());
            lease.acknowledge_terminal(stale);
            let mut value = serde_json::to_value(&lease).unwrap();
            if nested {
                value["identity"]["future_custody"] = serde_json::json!("retain");
            } else {
                value["future_custody"] = serde_json::json!("retain");
            }
            let bytes = serde_json::to_vec(&value).unwrap();
            let path = directory
                .path()
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&path, &bytes);
            retained.push((path, bytes));
        }
        let active = make_test_lease(now, std::process::id());
        let active_path = directory
            .path()
            .join(format!("{}.json", active.identity.local_wrapper_id));
        write_private_test_journal(&active_path, &serde_json::to_vec(&active).unwrap());
        let mut attempts = 0;
        let blocked = reap_client_leases_with(directory.path(), |_| {
            attempts += 1;
            Ok(())
        })
        .unwrap();

        assert_eq!(blocked, vec![active.identity.local_wrapper_id.clone()]);
        assert_eq!(attempts, CLIENT_LEASE_CLEANUP_JOBS);
        assert_eq!(candidates.iter().filter(|path| path.exists()).count(), 3);
        // The next maintenance tick drains the remaining eligible history,
        // while unknown fields and the live blocker remain untouched.
        assert_eq!(
            reap_client_leases(directory.path()).unwrap(),
            vec![active.identity.local_wrapper_id]
        );
        assert!(candidates.iter().all(|path| !path.exists()));
        for (path, bytes) in retained {
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert!(!path.with_extension("recovery.lock").exists());
        }
        assert!(active_path.exists());
    }

    #[test]
    fn lease_maintenance_accounts_for_journal_and_payload_byte_budget() {
        use rch_common::job_identity::{JobLeaseCustodyRelease, JobLeasePayload};

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut paths = Vec::new();
        for _ in 0..3 {
            let mut lease = make_test_lease(stale, std::process::id());
            lease.acknowledge_terminal(stale);
            lease.exit_code = Some(0);
            let recipe = serde_json::json!({"completed-hook-proof": true});
            lease.custody_release = Some(JobLeaseCustodyRelease {
                version: 1,
                recovery_blake3: blake3::hash(&serde_json::to_vec(&recipe).unwrap())
                    .to_hex()
                    .to_string(),
                // Missing payloads model an interrupted cleanup retry. Even
                // those receipts must reserve the full declared byte budget.
                payloads: vec![JobLeasePayload {
                    name: format!(
                        "{}.cargo-stdout-{}",
                        lease.identity.local_wrapper_id,
                        Uuid::new_v4()
                    ),
                    bytes: rch_common::job_identity::JOB_CUSTODY_RELEASE_MAX_BYTES / 2,
                    blake3: blake3::hash(b"previously removed payload")
                        .to_hex()
                        .to_string(),
                }],
            });
            lease.recovery = Some(recipe);
            let path = directory
                .path()
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(&lease).unwrap());
            paths.push(path);
        }

        assert!(reap_client_leases(directory.path()).unwrap().is_empty());
        assert_eq!(paths.iter().filter(|path| path.exists()).count(), 1);
        assert!(reap_client_leases(directory.path()).unwrap().is_empty());
        assert!(paths.iter().all(|path| !path.exists()));
    }

    #[test]
    fn lease_maintenance_rotates_past_a_full_budget_of_busy_or_invalid_gates() {
        use std::os::unix::fs::PermissionsExt;

        for busy in [true, false] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
            let stale = now - LEASE_REAP_RETENTION_MS - 1;
            let mut held_gates = Vec::new();
            let mut retained = Vec::new();
            let mut healthy = None;
            for index in 0..=CLIENT_LEASE_CLEANUP_JOBS {
                let mut lease = make_test_lease(stale, std::process::id());
                lease.identity.local_wrapper_id =
                    format!("rchw-{}", Uuid::from_u128(index as u128 + 1));
                lease.acknowledge_terminal(stale);
                let path = directory
                    .path()
                    .join(format!("{}.json", lease.identity.local_wrapper_id));
                let bytes = serde_json::to_vec(&lease).unwrap();
                write_private_test_journal(&path, &bytes);
                if index < CLIENT_LEASE_CLEANUP_JOBS {
                    if busy {
                        held_gates.push(JobJournalGate::try_acquire(&path).unwrap().unwrap());
                    } else {
                        let gate_path = path.with_extension("recovery.lock");
                        write_private_test_journal(&gate_path, b"retain unsafe gate");
                        std::fs::set_permissions(gate_path, std::fs::Permissions::from_mode(0o644))
                            .unwrap();
                    }
                    retained.push((path, bytes));
                } else {
                    healthy = Some(path);
                }
            }
            let healthy = healthy.unwrap();
            let mut active = make_test_lease(now, std::process::id());
            active.identity.local_wrapper_id = format!(
                "rchw-{}",
                Uuid::from_u128(CLIENT_LEASE_CLEANUP_JOBS as u128 + 2)
            );
            let active_path = directory
                .path()
                .join(format!("{}.json", active.identity.local_wrapper_id));
            write_private_test_journal(&active_path, &serde_json::to_vec(&active).unwrap());
            let maintenance = Arc::new(ClientLeaseMaintenance::default());

            for pass in 0..2 {
                let mut attempts = 0;
                let progress = ClientLeaseScanProgress::default();
                let blocked = inspect_client_leases(
                    directory.path(),
                    std::path::Path::new("/tmp/test.sock"),
                    ClientLeaseScanMode::Maintenance(maintenance.clone()),
                    &ClientLeaseCensus::default(),
                    &progress,
                    |_| {
                        attempts += 1;
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(blocked, vec![active.identity.local_wrapper_id.clone()]);
                assert_eq!(attempts, CLIENT_LEASE_CLEANUP_JOBS);
                assert_eq!(
                    progress.inspected.load(Ordering::Relaxed),
                    CLIENT_LEASE_CLEANUP_JOBS + 2
                );
                assert_eq!(healthy.exists(), pass == 0);
            }
            for (path, bytes) in retained {
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
                let gate_path = path.with_extension("recovery.lock");
                assert!(gate_path.is_file());
                if !busy {
                    assert_eq!(std::fs::read(gate_path).unwrap(), b"retain unsafe gate");
                }
            }
            assert!(active_path.is_file());
            assert!(healthy.with_extension("recovery.lock").is_file());
            drop(held_gates);
        }
    }

    #[test]
    fn lease_maintenance_retains_unreadable_neighbors_and_continues_cleanup() {
        use rch_common::job_identity::MAX_JOB_LEASE_JOURNAL_BYTES;

        for invalid in ["malformed", "symlink", "oversized"] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let bad_path = directory
                .path()
                .join(format!("rchw-{}.json", Uuid::from_u128(1)));
            let output_path = directory.path().join("caller-output");
            match invalid {
                "malformed" => write_private_test_journal(&bad_path, b"{"),
                "symlink" => {
                    write_private_test_journal(&output_path, b"caller output must remain");
                    std::os::unix::fs::symlink(&output_path, &bad_path).unwrap();
                }
                "oversized" => {
                    write_private_test_journal(&bad_path, b"");
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&bad_path)
                        .unwrap()
                        .set_len(MAX_JOB_LEASE_JOURNAL_BYTES + 1)
                        .unwrap();
                }
                _ => unreachable!(),
            }
            let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
            let stale = now - LEASE_REAP_RETENTION_MS - 1;
            let mut lease = make_test_lease(stale, std::process::id());
            lease.identity.local_wrapper_id = format!("rchw-{}", Uuid::from_u128(2));
            lease.acknowledge_terminal(stale);
            let healthy_path = directory
                .path()
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&healthy_path, &serde_json::to_vec(&lease).unwrap());
            let mut active = make_test_lease(now, std::process::id());
            active.identity.local_wrapper_id = format!("rchw-{}", Uuid::from_u128(3));
            let active_path = directory
                .path()
                .join(format!("{}.json", active.identity.local_wrapper_id));
            write_private_test_journal(&active_path, &serde_json::to_vec(&active).unwrap());

            let error = scan_client_leases(directory.path()).unwrap_err();
            if invalid == "oversized" {
                assert!(
                    error.to_string().contains(&format!(
                        "exceeding the {MAX_JOB_LEASE_JOURNAL_BYTES}-byte limit"
                    )),
                    "the admission diagnostic must retain the byte limit: {error}"
                );
            }
            assert!(healthy_path.is_file());
            assert_eq!(
                reap_client_leases(directory.path()).unwrap(),
                vec![active.identity.local_wrapper_id]
            );
            assert!(!healthy_path.exists());
            assert!(active_path.is_file());
            assert!(!bad_path.with_extension("recovery.lock").exists());
            match invalid {
                "malformed" => assert_eq!(std::fs::read(&bad_path).unwrap(), b"{"),
                "symlink" => {
                    assert!(std::fs::symlink_metadata(&bad_path).unwrap().is_symlink());
                    assert_eq!(
                        std::fs::read(&output_path).unwrap(),
                        b"caller output must remain"
                    );
                }
                "oversized" => assert_eq!(
                    std::fs::metadata(&bad_path).unwrap().len(),
                    MAX_JOB_LEASE_JOURNAL_BYTES + 1
                ),
                _ => unreachable!(),
            }
            assert!(scan_client_leases(directory.path()).is_err());
        }
    }

    #[test]
    fn lease_maintenance_reclaims_a_maximum_size_released_payload() {
        use rch_common::job_identity::{
            JOB_CUSTODY_RELEASE_MAX_BYTES, JobLeaseCustodyRelease, JobLeasePayload,
        };

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut lease = make_test_lease(stale, std::process::id());
        lease.acknowledge_terminal(stale);
        lease.exit_code = Some(0);
        let recipe = serde_json::json!({"completed-hook-proof": true});
        let payload_name = format!(
            "{}.cargo-stdout-{}",
            lease.identity.local_wrapper_id,
            Uuid::new_v4()
        );
        let payload_path = directory.path().join(&payload_name);
        write_private_test_journal(&payload_path, b"");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&payload_path)
            .unwrap()
            .set_len(JOB_CUSTODY_RELEASE_MAX_BYTES)
            .unwrap();
        let zeros = [0_u8; 64 * 1024];
        let mut hasher = blake3::Hasher::new();
        for _ in 0..JOB_CUSTODY_RELEASE_MAX_BYTES / zeros.len() as u64 {
            hasher.update(&zeros);
        }
        lease.custody_release = Some(JobLeaseCustodyRelease {
            version: 1,
            recovery_blake3: blake3::hash(&serde_json::to_vec(&recipe).unwrap())
                .to_hex()
                .to_string(),
            payloads: vec![JobLeasePayload {
                name: payload_name,
                bytes: JOB_CUSTODY_RELEASE_MAX_BYTES,
                blake3: hasher.finalize().to_hex().to_string(),
            }],
        });
        lease.recovery = Some(recipe);
        let path = directory
            .path()
            .join(format!("{}.json", lease.identity.local_wrapper_id));
        write_private_test_journal(&path, &serde_json::to_vec(&lease).unwrap());

        assert!(reap_client_leases(directory.path()).unwrap().is_empty());
        assert!(!payload_path.exists());
        assert!(!path.exists());
        assert!(path.with_extension("recovery.lock").is_file());
    }

    #[test]
    fn lease_maintenance_reserves_the_next_pass_for_a_receipt_that_did_not_fit() {
        use rch_common::job_identity::{
            JOB_CUSTODY_RELEASE_MAX_BYTES, JobLeaseCustodyRelease, JobLeasePayload,
        };

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut paths = Vec::new();
        let mut gates = Vec::new();
        for index in 1..=3 {
            let mut lease = make_test_lease(stale, std::process::id());
            lease.identity.local_wrapper_id = format!("rchw-{}", Uuid::from_u128(index));
            lease.acknowledge_terminal(stale);
            lease.exit_code = Some(0);
            let recipe = serde_json::json!({"completed-hook-proof": true});
            lease.custody_release = Some(JobLeaseCustodyRelease {
                version: 1,
                recovery_blake3: blake3::hash(&serde_json::to_vec(&recipe).unwrap())
                    .to_hex()
                    .to_string(),
                // A prior interrupted cleanup may already have removed the
                // payload. Its receipt still charges the full declared quota.
                payloads: vec![JobLeasePayload {
                    name: format!(
                        "{}.cargo-stdout-{}",
                        lease.identity.local_wrapper_id,
                        Uuid::new_v4()
                    ),
                    bytes: if index == 2 {
                        JOB_CUSTODY_RELEASE_MAX_BYTES
                    } else {
                        1
                    },
                    blake3: blake3::hash(b"previously removed payload")
                        .to_hex()
                        .to_string(),
                }],
            });
            lease.recovery = Some(recipe);
            let path = directory
                .path()
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(&lease).unwrap());
            if index != 2 {
                gates.push(JobJournalGate::try_acquire(&path).unwrap().unwrap());
            }
            paths.push(path);
        }
        let maintenance = Arc::new(ClientLeaseMaintenance::default());
        for pass in 0..2 {
            let mut attempts = 0;
            assert!(
                inspect_client_leases(
                    directory.path(),
                    std::path::Path::new("/tmp/test.sock"),
                    ClientLeaseScanMode::Maintenance(maintenance.clone()),
                    &ClientLeaseCensus::default(),
                    &ClientLeaseScanProgress::default(),
                    |_| {
                        attempts += 1;
                        Ok(())
                    },
                )
                .unwrap()
                .is_empty()
            );
            assert_eq!(attempts, 1);
            assert!(paths[0].is_file());
            assert_eq!(paths[1].exists(), pass == 0);
            assert!(paths[2].is_file());
        }
        drop(gates);
    }

    #[tokio::test]
    async fn restart_lease_census_counts_large_mixed_directory_and_preserves_history() {
        const ENTRIES: usize = 65_546;
        const JOURNALS: usize = 27_529;
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut history = make_test_lease(stale, std::process::id());
        history.acknowledge_terminal(stale);
        // Older successful recipes retain evidence without a final custody
        // receipt. Their presence must not make the census mutate history.
        history.recovery = Some(serde_json::json!({"retired": true}));
        for index in 0..JOURNALS - 1 {
            history.identity.local_wrapper_id = format!("rchw-{}", Uuid::from_u128(index as u128));
            let path = directory
                .path()
                .join(format!("{}.json", history.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(&history).unwrap());
        }
        for index in 0..ENTRIES - JOURNALS {
            let suffix = match index % 3 {
                0 => "recovery.lock",
                1 => "recovery-retained.before",
                _ => "cargo-stdout-retained",
            };
            write_private_test_journal(
                &directory.path().join(format!("sidecar-{index}.{suffix}")),
                b"retained evidence",
            );
        }
        let active = make_test_lease(now, std::process::id());
        let active_path = directory
            .path()
            .join(format!("{}.json", active.identity.local_wrapper_id));
        write_private_test_journal(&active_path, &serde_json::to_vec(&active).unwrap());
        let scans = Arc::new(tokio::sync::Semaphore::new(1));
        for completed in [false, true] {
            if completed {
                let mut terminal = active.clone();
                terminal.acknowledge_terminal(now);
                std::fs::write(&active_path, serde_json::to_vec(&terminal).unwrap()).unwrap();
            }
            let lease_dir = directory.path().to_owned();
            let started = Instant::now();
            let blocked = run_bounded_client_lease_scan(
                scans.clone(),
                Duration::from_secs(3),
                move |progress| {
                    let blocked = inspect_client_leases(
                        &lease_dir,
                        std::path::Path::new("/tmp/test.sock"),
                        ClientLeaseScanMode::Admission,
                        &ClientLeaseCensus::default(),
                        progress,
                        |_| panic!("large read-only censuses must not attempt cleanup"),
                    )?;
                    assert_eq!(progress.entries.load(Ordering::Relaxed), ENTRIES);
                    assert_eq!(progress.journals.load(Ordering::Relaxed), JOURNALS);
                    assert_eq!(progress.inspected.load(Ordering::Relaxed), JOURNALS);
                    assert!(progress.enumeration_complete.load(Ordering::Acquire));
                    Ok(blocked)
                },
            )
            .await
            .expect("the complete historical census must fit the production restart budget");
            eprintln!(
                "lease census: {ENTRIES} entries, {JOURNALS} journals, completed={completed}, elapsed={:?}",
                started.elapsed()
            );
            if completed {
                assert!(blocked.is_empty());
            } else {
                assert_eq!(blocked, vec![active.identity.local_wrapper_id.clone()]);
            }
            assert_eq!(
                std::fs::read_dir(directory.path()).unwrap().count(),
                ENTRIES
            );
            assert!(active_path.exists());
        }
    }

    /// Every rch writer publishes a journal by renaming a complete private
    /// temporary over its name, so each publication is a new inode.
    fn publish_test_journal(path: &std::path::Path, bytes: &[u8]) {
        let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
        write_private_test_journal(&temporary, bytes);
        std::fs::rename(&temporary, path).unwrap();
    }

    /// Poll readiness the way `rch daemon restart --drain` does: a census that
    /// times out or is still running means "not idle yet", so poll again.
    async fn drain_poll(ctx: &DaemonContext) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            match bounded_client_lease_scan(ctx).await {
                Ok(blocked) => return blocked,
                Err(error)
                    if Instant::now() < deadline
                        && (error.to_string().contains("timed out")
                            || error.to_string().contains("already in progress")) =>
                {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => panic!("drain poll failed: {error:#}"),
            }
        }
    }

    /// bd-rjxo0: every drain poll reread and reparsed the dispatcher's whole
    /// journal history. With 55,385 journals that took 22 s or more, past the
    /// 3 s census bound, so `rch daemon restart --drain` could never finish.
    #[tokio::test]
    async fn drain_polls_reuse_settled_history_and_still_track_live_leases() {
        const SETTLED: usize = 20_000;
        let ctx = make_test_context(WorkerPool::new());
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut history = make_test_lease(stale, std::process::id());
        history.acknowledge_terminal(stale);
        // Successful builds before receipts kept their spent recipe, so this
        // history is never reclaimed; it only ever grows.
        history.recovery = Some(serde_json::json!({"retired": true}));
        let mut settled = Vec::new();
        for index in 0..SETTLED {
            history.identity.local_wrapper_id = format!("rchw-{}", Uuid::from_u128(index as u128));
            let path = ctx
                .client_lease_dir
                .join(format!("{}.json", history.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(&history).unwrap());
            settled.push((path, history.clone()));
        }
        let mut live = make_test_lease(now, std::process::id());
        let live_path = ctx
            .client_lease_dir
            .join(format!("{}.json", live.identity.local_wrapper_id));
        write_private_test_journal(&live_path, &serde_json::to_vec(&live).unwrap());
        let live_id = vec![live.identity.local_wrapper_id.clone()];

        assert_eq!(drain_poll(&ctx).await, live_id);

        // Garble a settled journal in place, keeping its inode (no rch writer
        // does this). A poll that reread history would now fail closed on
        // it; a poll that trusts the settled verdict of an unchanged inode
        // does not open the journal at all.
        let (garbled, garbled_lease) = &settled[0];
        std::fs::write(garbled, b"{").unwrap();
        let started = Instant::now();
        let warm = bounded_client_lease_scan(&ctx)
            .await
            .expect("a warm drain poll must not reread settled history");
        assert_eq!(warm, live_id);
        assert!(started.elapsed() < Duration::from_secs(3));

        // A republished journal is a new inode and is read again: the same
        // garbled bytes now fail the census closed, and a valid
        // republication settles it again.
        publish_test_journal(garbled, b"{");
        let error = bounded_client_lease_scan(&ctx).await.unwrap_err();
        assert!(error.to_string().contains("cannot parse"), "{error:#}");
        publish_test_journal(garbled, &serde_json::to_vec(garbled_lease).unwrap());
        assert_eq!(drain_poll(&ctx).await, live_id);

        // A settled name that is republished as live blocks the next poll.
        let (revived, revived_lease) = &settled[1];
        let mut running = revived_lease.clone();
        running.state = rch_common::job_identity::JobLifecycleState::Running;
        running.terminal_acknowledged = false;
        running.heartbeat_unix_ms = now;
        publish_test_journal(revived, &serde_json::to_vec(&running).unwrap());
        let mut both = vec![
            live.identity.local_wrapper_id.clone(),
            running.identity.local_wrapper_id.clone(),
        ];
        both.sort();
        assert_eq!(drain_poll(&ctx).await, both);
        publish_test_journal(revived, &serde_json::to_vec(revived_lease).unwrap());

        // A closed barrier waits for the live build, then reaches quiescence.
        let _fence = acquire_test_maintenance(&ctx).await;
        let draining = restart_admission_snapshot(&ctx, true).await;
        assert!(draining.client_lease_scan_error.is_none());
        assert_eq!(draining.client_lease_ids, live_id);
        assert!(!draining.restart_permitted);
        live.acknowledge_terminal(now);
        publish_test_journal(&live_path, &serde_json::to_vec(&live).unwrap());
        assert!(drain_poll(&ctx).await.is_empty());
        let idle = restart_admission_snapshot(&ctx, true).await;
        assert!(idle.client_lease_scan_error.is_none());
        assert!(idle.client_lease_ids.is_empty());
        assert!(idle.restart_permitted);
    }

    #[test]
    fn settled_lease_verdicts_skip_only_unchanged_inodes_of_this_directory() {
        use rch_common::process_identity::{ProcessIdentity, ProcessStart};

        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let directory = root.path().join("jobs");
        std::fs::create_dir(&directory).unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        // No process can have this PID, so these owners are absent.
        let gone = i32::MAX.unsigned_abs();
        let write = |lease: &DurableJobLease| {
            let path = directory.join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(lease).unwrap());
            path
        };
        let mut finished = make_test_lease(stale, std::process::id());
        finished.acknowledge_terminal(stale);
        finished.recovery = Some(serde_json::json!({"retired": true}));
        let finished_path = write(&finished);
        // A recorded identity from another boot is provably gone for good.
        let mut abandoned = make_test_lease(stale, gone);
        abandoned.process_birth = Some(ProcessIdentity {
            boot_id: "6a5a0649-d23a-4d74-b542-85f5e69de721".into(),
            start: ProcessStart::Linux { ticks: 10 },
        });
        write(&abandoned);
        // A heartbeat from a future clock becomes fresh again later: reread.
        let mut skewed = abandoned.clone();
        skewed.identity.local_wrapper_id = rch_common::job_identity::new_local_wrapper_id();
        skewed.heartbeat_unix_ms = now + LEASE_REAP_RETENTION_MS;
        write(&skewed);
        // Without an identity, a later process can take the PID: reread.
        let anonymous = make_test_lease(stale, gone);
        write(&anonymous);
        let live = make_test_lease(now, std::process::id());
        write(&live);
        let mut waiting = make_test_lease(now, std::process::id());
        waiting.state = rch_common::job_identity::JobLifecycleState::Queued;
        waiting.identity.remote_build_id = None;
        waiting.worker_id = None;
        waiting.phase = "restart_admission_wait".into();
        write(&waiting);

        let census = ClientLeaseCensus::default();
        let scan = |census: &ClientLeaseCensus, directory: &std::path::Path| {
            let progress = ClientLeaseScanProgress::default();
            let blocked = inspect_client_leases(
                directory,
                std::path::Path::new("/tmp/test.sock"),
                ClientLeaseScanMode::Admission,
                census,
                &progress,
                |_| panic!("restart readiness must never attempt optional cleanup"),
            )
            .unwrap();
            assert_eq!(blocked, vec![live.identity.local_wrapper_id.clone()]);
            assert_eq!(progress.inspected.load(Ordering::Relaxed), 6);
            progress.reused.load(Ordering::Relaxed)
        };
        assert_eq!(scan(&census, &directory), 0);
        // Only the finished and the abandoned verdicts are settled.
        assert_eq!(scan(&census, &directory), 2);
        publish_test_journal(&finished_path, &serde_json::to_vec(&finished).unwrap());
        assert_eq!(scan(&census, &directory), 1);
        assert_eq!(scan(&census, &directory), 2);
        // A new daemon starts from nothing.
        assert_eq!(scan(&ClientLeaseCensus::default(), &directory), 0);

        // A replacement directory never inherits verdicts, even for names
        // whose inodes it shares.
        let replacement = root.path().join("replacement");
        std::fs::create_dir(&replacement).unwrap();
        for entry in std::fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            std::fs::hard_link(entry.path(), replacement.join(entry.file_name())).unwrap();
        }
        std::fs::rename(&directory, root.path().join("previous")).unwrap();
        std::fs::rename(&replacement, &directory).unwrap();
        assert_eq!(scan(&census, &directory), 0);
        assert_eq!(scan(&census, &directory), 2);
    }

    #[test]
    fn lease_maintenance_skips_settled_history_and_removes_orphaned_gates() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let write = |lease: &DurableJobLease| {
            let path = directory
                .path()
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(lease).unwrap());
            path
        };
        let mut retained = make_test_lease(stale, std::process::id());
        retained.acknowledge_terminal(stale);
        retained.recovery = Some(serde_json::json!({"retired": true}));
        let retained_path = write(&retained);
        drop(
            JobJournalGate::try_acquire(&retained_path)
                .unwrap()
                .unwrap(),
        );
        let mut expired = make_test_lease(stale, std::process::id());
        expired.acknowledge_terminal(stale);
        let expired_path = write(&expired);
        // Reclaimable once old enough, so maintenance keeps reading it.
        let mut recent = make_test_lease(now, std::process::id());
        recent.acknowledge_terminal(now);
        let recent_path = write(&recent);
        let gate = |name: String| directory.path().join(format!("{name}.recovery.lock"));
        let orphan = gate(rch_common::job_identity::new_local_wrapper_id());
        write_private_test_journal(&orphan, b"");
        let nonempty = gate(rch_common::job_identity::new_local_wrapper_id());
        write_private_test_journal(&nonempty, b"not a gate");
        let foreign = gate("sidecar".into());
        write_private_test_journal(&foreign, b"");
        let busy_wrapper = rch_common::job_identity::new_local_wrapper_id();
        let busy =
            JobJournalGate::try_acquire(&directory.path().join(format!("{busy_wrapper}.json")))
                .unwrap()
                .unwrap();

        let census = ClientLeaseCensus::default();
        let maintenance = Arc::new(ClientLeaseMaintenance {
            orphaned_gate_retention: Duration::ZERO,
            ..ClientLeaseMaintenance::default()
        });
        let pass = || {
            let progress = ClientLeaseScanProgress::default();
            assert!(
                inspect_client_leases(
                    directory.path(),
                    std::path::Path::new("/tmp/test.sock"),
                    ClientLeaseScanMode::Maintenance(maintenance.clone()),
                    &census,
                    &progress,
                    |_| Ok(()),
                )
                .unwrap()
                .is_empty()
            );
            progress.reused.load(Ordering::Relaxed)
        };
        assert_eq!(pass(), 0);
        assert!(!expired_path.exists());
        assert!(expired_path.with_extension("recovery.lock").is_file());
        assert!(!orphan.exists());
        for kept in [
            &nonempty,
            &foreign,
            &retained_path.with_extension("recovery.lock"),
        ] {
            assert!(kept.is_file(), "removed {}", kept.display());
        }
        assert!(gate(busy_wrapper.clone()).is_file());
        // The retained history is settled for good; the recent journal may
        // still become reclaimable, so maintenance keeps reading it. The
        // reaped journal's gate is now an orphan.
        assert_eq!(pass(), 1);
        assert!(!expired_path.with_extension("recovery.lock").exists());
        assert!(retained_path.is_file() && recent_path.is_file());
        drop(busy);
        // A sibling test that forks keeps a dropped lock until its child
        // execs, so the released gate may stay busy for a moment.
        let released = Instant::now();
        while gate(busy_wrapper.clone()).exists() {
            assert!(
                released.elapsed() < Duration::from_secs(10),
                "a released orphaned gate must be removed"
            );
            pass();
            std::thread::sleep(Duration::from_millis(10));
        }

        // In production a gate must first outlive the journal reap delay.
        let young = gate(rch_common::job_identity::new_local_wrapper_id());
        write_private_test_journal(&young, b"");
        reap_client_leases(directory.path()).unwrap();
        assert!(young.is_file());
    }

    #[tokio::test]
    async fn refused_admission_census_reports_the_running_census_progress() {
        let scans = Arc::new(tokio::sync::Semaphore::new(1));
        let census = Arc::new(ClientLeaseCensus::default());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let running = tokio::spawn(run_reported_client_lease_scan(
            scans.clone(),
            Some(census.clone()),
            Duration::from_secs(60),
            move |progress| {
                progress.journals.store(7, Ordering::Relaxed);
                progress.inspected.store(3, Ordering::Relaxed);
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                Ok(Vec::new())
            },
        ));
        started_rx.await.unwrap();
        let refused = run_reported_client_lease_scan(
            scans.clone(),
            Some(census.clone()),
            Duration::from_secs(5),
            |_| panic!("a running census must not start another"),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            refused.contains("already in progress: inspected 3 of 7 lease journals"),
            "{refused}"
        );
        release_tx.send(()).unwrap();
        assert!(running.await.unwrap().unwrap().is_empty());
        assert!(census.in_flight().is_none());
    }

    #[test]
    fn lease_census_allows_missing_children_but_rejects_replaced_directory() {
        for replace_directory in [false, true] {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let directory = root.path().join("jobs");
            std::fs::create_dir(&directory).unwrap();
            let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
            let stale = now - LEASE_REAP_RETENTION_MS - 1;
            let mut paths = Vec::new();
            for _ in 0..2 {
                let mut lease = make_test_lease(stale, std::process::id());
                lease.acknowledge_terminal(stale);
                let path = directory.join(format!("{}.json", lease.identity.local_wrapper_id));
                write_private_test_journal(&path, &serde_json::to_vec(&lease).unwrap());
                paths.push(path);
            }
            let preserved = root.path().join("preserved");
            let mut changed = false;
            let result = reap_client_leases_with(&directory, |candidate| {
                if !changed {
                    changed = true;
                    if replace_directory {
                        std::fs::rename(&directory, &preserved)?;
                        std::fs::create_dir(&directory)?;
                    } else {
                        let other = paths.iter().find(|path| *path != candidate).unwrap();
                        std::fs::rename(other, &preserved)?;
                    }
                }
                Ok(())
            });

            assert!(changed);
            if replace_directory {
                assert!(
                    result.is_err(),
                    "a moved live namespace cannot prove quiescence"
                );
                assert_eq!(std::fs::read_dir(&preserved).unwrap().count(), 2);
                assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
            } else {
                assert!(result.unwrap().is_empty());
                assert!(preserved.is_file());
                assert!(paths.iter().all(|path| !path.exists()));
            }
        }
    }

    #[test]
    fn scan_reaps_only_nonblocking_stale_leases_and_reports_blockers() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let dir = directory.path();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let write = |lease: &DurableJobLease| {
            let path = dir.join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(lease).unwrap());
            path
        };

        // Blocking: fresh heartbeat — must be reported, never reaped.
        let fresh = make_test_lease(now, 1);
        let fresh_path = write(&fresh);
        // Non-blocking and past retention: terminal + acknowledged, ancient
        // heartbeat — must be reaped.
        let mut done = make_test_lease(now - LEASE_REAP_RETENTION_MS - 1, 1);
        done.acknowledge_terminal(now - LEASE_REAP_RETENTION_MS - 1);
        let done_path = write(&done);
        // Non-blocking but INSIDE retention: terminal + acknowledged, recent
        // heartbeat — kept for post-mortem, not reaped, not reported.
        let mut recent = make_test_lease(now - 1000, 1);
        recent.acknowledge_terminal(now - 1000);
        let recent_path = write(&recent);
        // Not a lease: never touched.
        std::fs::write(dir.join("README.txt"), b"not a lease").unwrap();

        let blocked = reap_client_leases(dir).unwrap();
        assert_eq!(blocked, vec![fresh.identity.local_wrapper_id]);
        assert!(!done_path.exists(), "stale non-blocker reaped");
        assert!(recent_path.exists(), "recent non-blocker kept");
        assert!(fresh_path.exists(), "blocker kept");
        assert!(dir.join("README.txt").exists(), "non-json untouched");
    }

    #[test]
    fn scan_reaps_explicitly_released_payloads_before_their_index() {
        use rch_common::job_identity::{JobLeaseCustodyRelease, JobLeasePayload};

        for case in [
            "released",
            "partial-retry",
            "recent",
            "changed-payload",
            "wrong-recipe",
            "unknown-receipt-field",
            "busy",
        ] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let dir = directory.path();
            let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
            let age = if case == "recent" {
                1000
            } else {
                LEASE_REAP_RETENTION_MS + 1
            };
            let mut lease = make_test_lease(now - age, std::process::id());
            lease.acknowledge_terminal(now - age);
            lease.exit_code = Some(0);
            // The hook integration tests prove issuance. Here the daemon
            // consumes the recipe as opaque bytes, as it must in production.
            lease.recovery = Some(serde_json::json!({"completed-hook-proof": true}));
            let payloads = [
                (
                    format!(
                        "{}.cargo-stdout-{}",
                        lease.identity.local_wrapper_id,
                        Uuid::new_v4()
                    ),
                    b"original stdout".as_slice(),
                ),
                (
                    format!(".rch-publication-{}.journal", Uuid::new_v4().simple()),
                    b"sealed publication bytes".as_slice(),
                ),
            ];
            for (index, (name, bytes)) in payloads.iter().enumerate() {
                if !(case == "partial-retry" && index == 0) {
                    write_private_test_journal(&dir.join(name), bytes);
                }
            }
            lease.custody_release = Some(JobLeaseCustodyRelease {
                version: 1,
                recovery_blake3: blake3::hash(
                    &serde_json::to_vec(lease.recovery.as_ref().unwrap()).unwrap(),
                )
                .to_hex()
                .to_string(),
                payloads: payloads
                    .iter()
                    .map(|(name, bytes)| JobLeasePayload {
                        name: name.clone(),
                        bytes: bytes.len() as u64,
                        blake3: blake3::hash(bytes).to_hex().to_string(),
                    })
                    .collect(),
            });
            if case == "wrong-recipe" {
                lease.recovery = Some(serde_json::json!({"new-custody": "must survive"}));
            }
            let path = dir.join(format!("{}.json", lease.identity.local_wrapper_id));
            let mut journal_value = serde_json::to_value(&lease).unwrap();
            if case == "unknown-receipt-field" {
                journal_value["custody_release"]["future_evidence"] =
                    serde_json::json!("retain without blocking admission");
            }
            let journal = serde_json::to_vec(&journal_value).unwrap();
            write_private_test_journal(&path, &journal);
            if case == "changed-payload" {
                std::fs::write(dir.join(&payloads[1].0), b"replacement evidence").unwrap();
            }
            let _gate = if case == "busy" {
                JobJournalGate::try_acquire(&path).unwrap()
            } else {
                None
            };
            let fresh = make_test_lease(now, std::process::id());
            let fresh_path = dir.join(format!("{}.json", fresh.identity.local_wrapper_id));
            write_private_test_journal(&fresh_path, &serde_json::to_vec(&fresh).unwrap());
            let unrelated = dir.join("caller-output");
            std::fs::write(&unrelated, b"caller-owned output").unwrap();

            assert_eq!(
                reap_client_leases(dir).unwrap(),
                vec![fresh.identity.local_wrapper_id]
            );
            let removed = matches!(case, "released" | "partial-retry");
            assert_eq!(!path.exists(), removed, "{case}");
            if !removed {
                assert_eq!(std::fs::read(&path).unwrap(), journal, "{case}");
                assert_eq!(
                    std::fs::read(dir.join(&payloads[0].0)).unwrap(),
                    payloads[0].1
                );
            } else {
                assert!(payloads.iter().all(|(name, _)| !dir.join(name).exists()));
                assert!(path.with_extension("recovery.lock").is_file());
            }
            assert_eq!(std::fs::read(unrelated).unwrap(), b"caller-owned output");
            assert!(fresh_path.is_file(), "{case}: cleanup lost a live blocker");
        }
    }

    #[tokio::test]
    async fn background_lease_maintenance_reaps_released_evidence_without_api_requests() {
        use rch_common::job_identity::{JobLeaseCustodyRelease, JobLeasePayload};

        let ctx = make_test_context(WorkerPool::new());
        let unrelated_ctx = make_test_context(WorkerPool::new());
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut released = make_test_lease(stale, std::process::id());
        released.acknowledge_terminal(stale);
        released.exit_code = Some(0);
        released.recovery = Some(serde_json::json!({"completed-hook-proof": true}));
        let payload_name = format!(
            "{}.cargo-stdout-{}",
            released.identity.local_wrapper_id,
            Uuid::new_v4()
        );
        let payload_bytes = b"successful compiler output";
        let payload_path = ctx.client_lease_dir.join(&payload_name);
        write_private_test_journal(&payload_path, payload_bytes);
        released.custody_release = Some(JobLeaseCustodyRelease {
            version: 1,
            recovery_blake3: blake3::hash(
                &serde_json::to_vec(released.recovery.as_ref().unwrap()).unwrap(),
            )
            .to_hex()
            .to_string(),
            payloads: vec![JobLeasePayload {
                name: payload_name,
                bytes: payload_bytes.len() as u64,
                blake3: blake3::hash(payload_bytes).to_hex().to_string(),
            }],
        });
        let write = |dir: &std::path::Path, lease: &DurableJobLease| {
            let path = dir.join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(lease).unwrap());
            path
        };
        let released_path = write(&ctx.client_lease_dir, &released);
        let foreign_path = write(&unrelated_ctx.client_lease_dir, &released);
        let active = make_test_lease(now, std::process::id());
        let active_path = write(&ctx.client_lease_dir, &active);
        let mut recent = make_test_lease(now, std::process::id());
        recent.acknowledge_terminal(now);
        let recent_path = write(&ctx.client_lease_dir, &recent);
        let mut retained = make_test_lease(stale, std::process::id());
        retained.acknowledge_terminal(stale);
        retained.recovery = Some(serde_json::json!({"retired": true}));
        let retained_path = write(&ctx.client_lease_dir, &retained);

        let maintenance = Arc::new(ClientLeaseMaintenance::default());
        let task = tokio::spawn(maintain_client_leases(
            ctx.clone(),
            Duration::from_secs(60),
            maintenance.clone(),
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            while released_path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the background task must reap without a restart/status request");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        // Joining the async owner stops new scans. Its maintenance permit also
        // fences any already-running blocking scan through its completion.
        let _completed = maintenance.scans.acquire().await.unwrap();

        assert!(!payload_path.exists());
        assert!(released_path.with_extension("recovery.lock").is_file());
        for path in [active_path, recent_path, retained_path, foreign_path] {
            assert!(path.is_file(), "maintenance removed {}", path.display());
        }
        assert!(!ctx.admission_barrier.read().await.is_closed());
        assert!(ctx.history.active_builds().is_empty());
    }

    #[tokio::test]
    async fn background_lease_maintenance_keeps_its_own_budget_and_stops_on_shutdown() {
        let ctx = make_test_context(WorkerPool::new());
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let write = || {
            let mut lease = make_test_lease(stale, std::process::id());
            lease.acknowledge_terminal(stale);
            let path = ctx
                .client_lease_dir
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            write_private_test_journal(&path, &serde_json::to_vec(&lease).unwrap());
            path
        };
        let first = write();
        let maintenance = Arc::new(ClientLeaseMaintenance::default());
        let permit = maintenance.scans.clone().try_acquire_owned().unwrap();
        let task = tokio::spawn(maintain_client_leases(
            ctx.clone(),
            Duration::from_millis(10),
            maintenance.clone(),
        ));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            first.exists(),
            "an existing cleanup must retain its maintenance budget"
        );
        assert!(bounded_client_lease_scan(&ctx).await.unwrap().is_empty());
        assert_eq!(ctx.client_lease_scans.available_permits(), 1);
        drop(permit);
        tokio::time::timeout(Duration::from_secs(5), async {
            while first.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a later maintenance tick must retry the skipped census");
        let completed = maintenance.scans.acquire().await.unwrap();
        ctx.admission_barrier.write().await.begin_shutdown();
        let retained = write();
        drop(completed);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            retained.exists(),
            "shutdown must stop new maintenance scans"
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(maintenance.scans.available_permits(), 1);
        assert!(retained.exists());
    }

    #[tokio::test]
    async fn stalled_lease_maintenance_keeps_restart_census_available_after_timeout() {
        let ctx = make_test_context(WorkerPool::new());
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut finished = make_test_lease(stale, std::process::id());
        finished.acknowledge_terminal(stale);
        let finished_path = ctx
            .client_lease_dir
            .join(format!("{}.json", finished.identity.local_wrapper_id));
        write_private_test_journal(&finished_path, &serde_json::to_vec(&finished).unwrap());
        let mut active = make_test_lease(now, std::process::id());
        let active_path = ctx
            .client_lease_dir
            .join(format!("{}.json", active.identity.local_wrapper_id));
        write_private_test_journal(&active_path, &serde_json::to_vec(&active).unwrap());
        let maintenance = Arc::new(ClientLeaseMaintenance::default());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let task_ctx = ctx.clone();
        let task_maintenance = maintenance.clone();
        let caller = tokio::spawn(async move {
            let mut started_tx = Some(started_tx);
            bounded_client_lease_maintenance(&task_ctx, task_maintenance, move |_| {
                if let Some(started_tx) = started_tx.take() {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                }
                Ok(())
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .unwrap()
            .unwrap();
        let _fence = acquire_test_maintenance(&ctx).await;

        // Exercise the real readiness and maintenance entry points with the
        // same daemon context. Cleanup already running when the barrier closes
        // must not reserve admission's census permit.
        let blocked = restart_admission_snapshot(&ctx, true).await;
        assert!(blocked.client_lease_scan_error.is_none());
        assert_eq!(
            blocked.client_lease_ids,
            vec![active.identity.local_wrapper_id.clone()]
        );
        assert!(!blocked.restart_permitted);
        active.acknowledge_terminal(now);
        std::fs::write(&active_path, serde_json::to_vec(&active).unwrap()).unwrap();
        let idle = restart_admission_snapshot(&ctx, true).await;
        assert!(idle.client_lease_scan_error.is_none());
        assert!(idle.client_lease_ids.is_empty());
        assert!(idle.restart_permitted);

        let error = caller.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert_eq!(maintenance.scans.available_permits(), 0);
        assert_eq!(ctx.client_lease_scans.available_permits(), 1);
        let retry = bounded_client_lease_maintenance(&ctx, maintenance.clone(), |_| {
            panic!("a timed-out blocking cleanup must retain its own permit")
        })
        .await
        .unwrap_err();
        assert!(retry.to_string().contains("already in progress"));
        let idle_after_timeout = restart_admission_snapshot(&ctx, true).await;
        assert!(idle_after_timeout.client_lease_scan_error.is_none());
        assert!(idle_after_timeout.restart_permitted);
        release_tx.send(()).unwrap();
        let completed = tokio::time::timeout(Duration::from_secs(5), maintenance.scans.acquire())
            .await
            .unwrap()
            .unwrap();
        assert!(!finished_path.exists());
        assert!(finished_path.with_extension("recovery.lock").is_file());
        assert!(active_path.is_file());
        drop(completed);
    }

    #[test]
    fn scan_passes_an_old_empty_lease_but_not_a_fresh_or_garbled_one() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let dir = directory.path();
        let private = |path: &std::path::Path, bytes: &[u8]| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
            file
        };
        let old = std::time::SystemTime::now()
            - std::time::Duration::from_millis(DEAD_WRAPPER_HEARTBEAT_STALE_MS + 60_000);

        // A writer may still be filling a fresh empty journal.
        let torn = dir.join("rchw-6f1d1c55-3c1f-4b0e-9d43-2f7c2a0e1b01.json");
        let torn_file = private(&torn, b"");
        let error = scan_client_leases(dir).unwrap_err();
        assert!(error.to_string().contains("cannot parse"), "{error}");

        // Once it is old, it is passed over and the other leases still count.
        torn_file.set_modified(old).unwrap();
        drop(torn_file);
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let fresh = make_test_lease(now, 1);
        let fresh_path = dir.join(format!("{}.json", fresh.identity.local_wrapper_id));
        drop(private(&fresh_path, &serde_json::to_vec(&fresh).unwrap()));
        assert_eq!(
            scan_client_leases(dir).unwrap(),
            vec![fresh.identity.local_wrapper_id.clone()]
        );
        assert!(torn.exists(), "an empty journal is left on disk");

        // Only an empty file is passed over: old garbled bytes stay unreadable evidence.
        let garbled = dir.join("rchw-6f1d1c55-3c1f-4b0e-9d43-2f7c2a0e1b02.json");
        let garbled_file = private(&garbled, b"{");
        garbled_file.set_modified(old).unwrap();
        drop(garbled_file);
        assert!(scan_client_leases(dir).is_err());
    }

    #[test]
    fn scan_retains_current_recovery_after_worker_source_is_released() {
        let dir = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        // A PID beyond pid_max: provably dead.
        let dead_pid = 4_194_304 * 2;
        let write = |pid: u32, recipe: serde_json::Value| {
            let mut lease = make_test_lease(stale, pid);
            lease.recovery = Some(recipe);
            let path = dir
                .path()
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            std::fs::write(&path, serde_json::to_vec(&lease).unwrap()).unwrap();
            path
        };
        let owning = |retired: bool| serde_json::json!({ "source_roots": ["/p"], "pair": null, "retire_root": null, "retired": retired });
        let owns_source = write(dead_pid, owning(false));
        let retired = write(dead_pid, owning(true));
        let owns_nothing = write(
            dead_pid,
            serde_json::json!({ "source_roots": [], "pair": null, "retire_root": null, "retired": false }),
        );

        let blocked = reap_client_leases(dir.path()).unwrap();

        assert!(blocked.is_empty(), "{blocked:?}");
        assert!(
            owns_source.exists(),
            "the only authority able to release a worker claim was reaped"
        );
        assert!(
            retired.exists(),
            "source release does not release recovery evidence custody"
        );
        assert!(
            owns_nothing.exists(),
            "worker ownership is not a complete index of recovery evidence"
        );
    }

    #[test]
    fn scan_retains_opaque_recovery_and_unknown_schema_without_blocking_restart() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let recipes = [
            serde_json::json!({"version": 2, "retired": true, "retained_root": "/retained", "exit_code": 0, "returned": 0, "phases": [{"complete": true}]}),
            serde_json::json!({"version": 2, "retired": true, "exit_code": 7, "returned": 102, "phases": [{"complete": false, "pending": ["report", "hash"]}]}),
            serde_json::json!({"version": 2, "retired": true, "caller_json_policy": "/caller", "caller_delivery": {"path": "/delivery"}}),
            serde_json::json!({"version": 2, "retired": true, "phases": [{"complete": true}]}),
            serde_json::json!({"version": 999, "retired": true}),
            serde_json::json!("unrecognized recovery custody"),
            serde_json::json!([]),
        ];
        let mut retained = Vec::new();
        for recipe in recipes {
            let mut lease = make_test_lease(stale, 1);
            lease.acknowledge_terminal(stale);
            lease.recovery = Some(recipe);
            let path = directory
                .path()
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            let bytes = serde_json::to_vec(&lease).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            retained.push((path, bytes));
        }
        let mut future = make_test_lease(stale, 1);
        future.acknowledge_terminal(stale);
        future.schema_version = rch_common::job_identity::DURABLE_JOB_LEASE_SCHEMA_VERSION + 1;
        let path = directory
            .path()
            .join(format!("{}.json", future.identity.local_wrapper_id));
        let bytes = serde_json::to_vec(&future).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        retained.push((path, bytes));
        let stage = directory.path().join("retrieval/identity/0");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("source.c"), b"private retained collector input").unwrap();
        let sidecar = directory.path().join("original.cargo-delivery-receipt");
        std::fs::write(&sidecar, b"original caller delivery").unwrap();

        assert!(reap_client_leases(directory.path()).unwrap().is_empty());
        for (path, bytes) in retained {
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
        assert_eq!(
            std::fs::read(stage.join("source.c")).unwrap(),
            b"private retained collector input"
        );
        assert_eq!(std::fs::read(sidecar).unwrap(), b"original caller delivery");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scan_keeps_unacknowledged_no_recipe_for_background_settlement() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        // Background recovery needs this same no-recipe journal after 24h.
        // Neither the one-hour history TTL nor a dead wrapper settles it.
        for age in [LEASE_REAP_RETENTION_MS + 1, 25 * 60 * 60 * 1000] {
            let lease = make_test_lease(now - age, 4_194_304 * 2);
            let path = directory
                .path()
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            let bytes = serde_json::to_vec(&lease).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            assert!(reap_client_leases(directory.path()).unwrap().is_empty());
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
    }

    #[test]
    fn scan_retains_journals_that_do_not_match_the_canonical_writer_identity() {
        for case in ["alias", "mismatched", "malformed", "noncanonical"] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
            let stale = now - LEASE_REAP_RETENTION_MS - 1;
            let mut lease = make_test_lease(stale, 1);
            lease.acknowledge_terminal(stale);
            match case {
                "malformed" => lease.identity.local_wrapper_id = "rchw-not-a-uuid".to_string(),
                "noncanonical" => {
                    lease.identity.local_wrapper_id =
                        "rchw-AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA".to_string();
                }
                _ => {}
            }
            let stem = match case {
                "alias" => "archived-copy".to_string(),
                "mismatched" => rch_common::job_identity::JobIdentity::new_local().local_wrapper_id,
                _ => lease.identity.local_wrapper_id.clone(),
            };
            let path = directory.path().join(format!("{stem}.json"));
            let bytes = serde_json::to_vec(&lease).unwrap();
            write_private_test_journal(&path, &bytes);
            let mut ordinary = make_test_lease(stale, 1);
            ordinary.acknowledge_terminal(stale);
            let ordinary_path = directory
                .path()
                .join(format!("{}.json", ordinary.identity.local_wrapper_id));
            write_private_test_journal(&ordinary_path, &serde_json::to_vec(&ordinary).unwrap());

            assert!(reap_client_leases(directory.path()).unwrap().is_empty());
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{case}");
            assert!(
                !path.with_extension("recovery.lock").exists(),
                "must not select an alias gate for {case}"
            );
            assert!(
                !ordinary_path.exists(),
                "canonical acknowledged history still reaps"
            );
        }
    }

    #[test]
    fn scan_reloads_changed_evidence_under_gate_and_reports_new_blockers() {
        for change in ["recovery", "running", "heartbeat"] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
            let stale = now - LEASE_REAP_RETENTION_MS - 1;
            let mut initial = make_test_lease(stale, 1);
            initial.acknowledge_terminal(stale);
            let path = directory
                .path()
                .join(format!("{}.json", initial.identity.local_wrapper_id));
            std::fs::write(&path, serde_json::to_vec(&initial).unwrap()).unwrap();
            let mut current = initial.clone();
            match change {
                "recovery" => {
                    current.recovery =
                        Some(serde_json::json!({"retired": true, "retained_root": "/new-custody"}))
                }
                "running" => {
                    current.state = rch_common::job_identity::JobLifecycleState::Running;
                    current.terminal_acknowledged = false;
                    current.heartbeat("retrieving", now);
                }
                "heartbeat" => current.heartbeat("finished", now),
                _ => unreachable!(),
            }
            let expected = serde_json::to_vec(&current).unwrap();
            let mut observed = false;
            let blocked = reap_client_leases_with(directory.path(), |candidate| {
                assert_eq!(candidate, path);
                assert!(!observed);
                observed = true;
                // A real cooperating writer wins the gate after the scan's
                // first read and atomically installs its new journal epoch.
                let gate = JobJournalGate::try_acquire(candidate)?.unwrap();
                let temporary = directory.path().join("updated-journal");
                std::fs::write(&temporary, &expected)?;
                std::fs::rename(temporary, candidate)?;
                gate.verify()?;
                Ok(())
            })
            .unwrap();
            assert!(observed);
            assert_eq!(std::fs::read(&path).unwrap(), expected);
            if change == "running" {
                assert_eq!(blocked, vec![current.identity.local_wrapper_id]);
            } else {
                assert!(blocked.is_empty());
            }
            assert!(path.with_extension("recovery.lock").is_file());
        }
    }

    #[test]
    fn scan_does_not_reap_a_journal_held_by_the_shared_writer_gate() {
        use std::os::unix::fs::MetadataExt;
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let stale = now - LEASE_REAP_RETENTION_MS - 1;
        let mut lease = make_test_lease(stale, 1);
        lease.acknowledge_terminal(stale);
        let bytes = serde_json::to_vec(&lease).unwrap();
        let path = directory
            .path()
            .join(format!("{}.json", lease.identity.local_wrapper_id));
        write_private_test_journal(&path, &bytes);
        let gate = JobJournalGate::try_acquire(&path).unwrap().unwrap();
        let inode = gate.lock_metadata().unwrap().ino();
        assert!(reap_client_leases(directory.path()).unwrap().is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        drop(gate);
        assert!(reap_client_leases(directory.path()).unwrap().is_empty());
        assert!(!path.exists(), "acknowledged no-recipe history still reaps");
        assert_eq!(
            std::fs::metadata(path.with_extension("recovery.lock"))
                .unwrap()
                .ino(),
            inode
        );
    }

    #[test]
    fn is_process_alive_uses_the_syscall_truthfully() {
        // This transient liveness helper remains useful to queue waiters;
        // durable restart leases separately require process birth identity.
        assert!(is_process_alive(std::process::id()));
        assert!(!is_process_alive(0));
    }

    #[test]
    fn test_lease_blocks_restart_acknowledged_terminal_never_blocks() {
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let mut lease = make_test_lease(1, 1);
        lease.acknowledge_terminal(now);
        assert!(!lease_blocks_restart(&lease, now, || unreachable!(
            "terminal+acknowledged must not probe liveness"
        )));
    }

    #[test]
    fn test_lease_blocks_restart_refused_before_admission_never_blocks() {
        // A wrapper refused before admission keeps running the command
        // locally under the same PID; its retired lease must not hold a drain.
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let mut lease = DurableJobLease::new(
            rch_common::job_identity::JobIdentity::new_local(),
            1,
            None,
            None,
            now,
            false,
            true,
            "blake3:test".to_string(),
        );
        lease.state = rch_common::job_identity::JobLifecycleState::FailedBeforeAdmission;
        lease.heartbeat("failed_before_admission", now);
        lease.terminal_acknowledged = true;
        assert!(!lease_blocks_restart(&lease, now, || unreachable!(
            "a retired refusal must not probe liveness"
        )));
    }

    #[test]
    fn test_lease_blocks_restart_fresh_heartbeat_blocks_without_liveness_probe() {
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let lease = make_test_lease(now - DEAD_WRAPPER_HEARTBEAT_STALE_MS + 1, 1);
        assert!(lease_blocks_restart(&lease, now, || unreachable!(
            "a fresh heartbeat must not probe liveness"
        )));
    }

    #[test]
    fn restart_admission_waiter_only_stops_blocking_without_execution_ownership() {
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let mut waiting = make_test_lease(now, std::process::id());
        waiting.state = rch_common::job_identity::JobLifecycleState::Queued;
        waiting.identity.remote_build_id = None;
        waiting.worker_id = None;
        waiting.phase = "restart_admission_wait".into();
        assert!(!lease_blocks_restart(&waiting, now, || unreachable!()));
        let mut admitted = waiting.clone();
        admitted.identity.remote_build_id = Some(42);
        assert!(lease_blocks_restart(&admitted, now, || unreachable!()));
        let mut worker = waiting.clone();
        worker.worker_id = Some("worker-a".into());
        assert!(lease_blocks_restart(&worker, now, || unreachable!()));
        let mut source_owner = waiting.clone();
        source_owner.recovery = Some(serde_json::json!({"source_roots":["/source"]}));
        assert!(lease_blocks_restart(&source_owner, now, || unreachable!()));
        let mut running = waiting;
        running.state = rch_common::job_identity::JobLifecycleState::Running;
        assert!(lease_blocks_restart(&running, now, || unreachable!()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restart_admission_scan_retains_live_waiting_journal_even_with_stale_heartbeat() {
        let directory = tempfile::tempdir().unwrap();
        let mut waiting = make_test_lease(1, std::process::id());
        waiting.process_birth = rch_common::process_identity::current_process_identity();
        waiting.state = rch_common::job_identity::JobLifecycleState::Queued;
        waiting.identity.remote_build_id = None;
        waiting.worker_id = None;
        waiting.phase = "restart_admission_wait".into();
        let path = directory.path().join("waiting.json");
        std::fs::write(&path, serde_json::to_vec(&waiting).unwrap()).unwrap();
        assert!(scan_client_leases(directory.path()).unwrap().is_empty());
        assert!(path.exists(), "live waiting lease must remain observable");
    }

    #[test]
    fn test_lease_blocks_restart_stale_heartbeat_alive_pid_blocks() {
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let lease = make_test_lease(now - DEAD_WRAPPER_HEARTBEAT_STALE_MS, 1);
        assert!(lease_blocks_restart(&lease, now, || OwnerPresence::Live));
    }

    #[test]
    fn test_lease_blocks_restart_stale_heartbeat_dead_pid_unblocks() {
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let lease = make_test_lease(now - DEAD_WRAPPER_HEARTBEAT_STALE_MS, 1);
        assert!(!lease_blocks_restart(&lease, now, || OwnerPresence::Absent));
    }

    #[test]
    fn test_lease_blocks_restart_zero_pid_stays_blocking_even_when_stale() {
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let lease = make_test_lease(1, 0);
        assert!(lease_blocks_restart(&lease, now, || {
            owner_presence(lease.wrapper_pid, lease.owner_identity().as_ref())
        }));
    }

    #[test]
    fn test_lease_blocks_restart_stale_unknown_ownership_stays_blocking() {
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let lease = make_test_lease(1, 4242);
        assert!(lease_blocks_restart(&lease, now, || OwnerPresence::Unknown));
    }

    #[test]
    fn test_lease_blocks_restart_future_heartbeat_requires_owner_evidence() {
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let lease = make_test_lease(u64::MAX, 4242);
        assert!(!lease_blocks_restart(&lease, now, || OwnerPresence::Absent));
        assert!(lease_blocks_restart(&lease, now, || OwnerPresence::Live));
        assert!(lease_blocks_restart(&lease, now, || OwnerPresence::Unknown));
    }

    #[test]
    fn test_lease_blocks_restart_recycled_pid_and_old_boot_do_not_block() {
        use rch_common::process_identity::{ProcessIdentity, ProcessObservation, ProcessStart};
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let mut lease = make_test_lease(1, 4242);
        let original = ProcessIdentity {
            boot_id: "6a5a0649-d23a-4d74-b542-85f5e69de721".into(),
            start: ProcessStart::Linux { ticks: 10 },
        };
        lease.process_birth = Some(original.clone());
        for replacement in [
            ProcessIdentity {
                start: ProcessStart::Linux { ticks: 11 },
                ..original.clone()
            },
            ProcessIdentity {
                boot_id: "0e9306b2-57d4-42c2-85b7-ec00aa52fe86".into(),
                ..original.clone()
            },
        ] {
            assert!(!lease_blocks_restart(&lease, now, || {
                lease
                    .owner_identity()
                    .unwrap()
                    .presence(&ProcessObservation::Present(replacement))
            }));
        }
        assert!(lease_blocks_restart(&lease, now, || {
            original.presence(&ProcessObservation::Unknown)
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_lease_blocks_restart_linux_live_identity_and_recycled_start() {
        use rch_common::process_identity::{ProcessStart, current_process_identity};
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let mut lease = make_test_lease(1, std::process::id());
        lease.process_birth = Some(current_process_identity().expect("Linux process identity"));
        assert!(lease_blocks_restart(&lease, now, || {
            owner_presence(lease.wrapper_pid, lease.owner_identity().as_ref())
        }));
        let ProcessStart::Linux { ticks } = &mut lease.process_birth.as_mut().unwrap().start else {
            panic!("Linux birth marker expected");
        };
        *ticks = ticks.saturating_add(1);
        assert!(!lease_blocks_restart(&lease, now, || {
            owner_presence(lease.wrapper_pid, lease.owner_identity().as_ref())
        }));
    }

    #[test]
    fn test_lease_blocks_restart_unacknowledged_terminal_dead_wrapper_unblocks() {
        // A wrapper that died after reaching a terminal state but before the
        // daemon acknowledged it: same dead-wrapper evidence rule applies.
        let now = 10 * DEAD_WRAPPER_HEARTBEAT_STALE_MS;
        let mut lease = make_test_lease(1, 1);
        lease.state = rch_common::job_identity::JobLifecycleState::Finished;
        assert!(!lease.terminal_acknowledged);
        assert!(!lease_blocks_restart(&lease, now, || OwnerPresence::Absent));
        assert!(lease_blocks_restart(&lease, now, || OwnerPresence::Live));
    }

    #[tokio::test]
    async fn restart_admission_scans_only_the_contexts_client_lease_directory() {
        let first = make_test_context(WorkerPool::new());
        let second = make_test_context(WorkerPool::new());
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let lease = make_test_lease(now, std::process::id());
        let path = first
            .client_lease_dir
            .join(format!("{}.json", lease.identity.local_wrapper_id));
        write_private_test_journal(&path, &serde_json::to_vec(&lease).unwrap());
        let held = first
            .client_lease_scans
            .clone()
            .try_acquire_owned()
            .unwrap();
        assert!(
            restart_admission_snapshot(&first.clone(), true)
                .await
                .client_lease_scan_error
                .is_some_and(|error| error.contains("already in progress"))
        );
        assert!(
            restart_admission_snapshot(&second, true)
                .await
                .client_lease_scan_error
                .is_none()
        );
        drop(held);
        assert_eq!(
            restart_admission_snapshot(&first, true)
                .await
                .client_lease_ids,
            vec![lease.identity.local_wrapper_id.clone()]
        );
        let isolated = restart_admission_snapshot(&second, true).await;
        assert!(isolated.client_lease_ids.is_empty());
        assert!(isolated.client_lease_scan_error.is_none());

        write_private_test_journal(&first.client_lease_dir.join("broken.json"), b"{");
        assert!(
            restart_admission_snapshot(&first, true)
                .await
                .client_lease_scan_error
                .is_some()
        );
        assert!(
            restart_admission_snapshot(&second, true)
                .await
                .client_lease_scan_error
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_restart_admission_reports_active_build_and_keeps_barrier_closed() {
        let ctx = make_test_context(WorkerPool::new());
        let active = ctx.history.start_active_build(
            "restart-proof".to_string(),
            "worker-a".to_string(),
            "cargo test -p rchd".to_string(),
            4242,
            1,
            rch_common::BuildLocation::Remote,
        );

        let fence = MaintenanceFence {
            daemon_incarnation: restart_admission_snapshot(&ctx, false)
                .await
                .daemon_incarnation,
            token: Uuid::new_v4().to_string(),
        };
        let response = handle_restart_admission(
            &ctx,
            &fence,
            MaintenanceAction::Acquire {
                purpose: "restart".into(),
                owner_identity: rch_common::process_identity::current_process_identity().unwrap(),
            },
            MaintenancePeer::capture(i32::try_from(std::process::id()).ok()).as_ref(),
        )
        .await;

        assert!(!response.restart_permitted);
        assert_eq!(response.active_build_ids, vec![active.id]);
        assert!(response.queued_build_ids.is_empty());
        assert!(ctx.admission_barrier.read().await.is_closed());
    }

    async fn acquire_test_maintenance(ctx: &DaemonContext) -> MaintenanceFence {
        let fence = MaintenanceFence {
            daemon_incarnation: restart_admission_snapshot(ctx, false)
                .await
                .daemon_incarnation,
            token: Uuid::new_v4().to_string(),
        };
        let peer = MaintenancePeer::capture(i32::try_from(std::process::id()).ok())
            .expect("the test process must have a durable kernel identity");
        ctx.admission_barrier
            .write()
            .await
            .acquire(
                &fence,
                Some(&peer),
                "test-maintenance".into(),
                Instant::now(),
                maintenance_wall_ms(),
            )
            .unwrap();
        fence
    }

    #[tokio::test]
    async fn restart_admission_scan_timeout_and_cancellation_retain_scan_budget() {
        for cancel in [false, true] {
            let scans = Arc::new(tokio::sync::Semaphore::new(1));
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let timeout = if cancel {
                Duration::from_secs(60)
            } else {
                Duration::ZERO
            };
            let caller = tokio::spawn(run_bounded_client_lease_scan(
                scans.clone(),
                timeout,
                move |_| {
                    let _ = started_tx.send(());
                    // The sender is owned by this test, so unwinding also
                    // releases this simulated stuck filesystem operation.
                    let _ = release_rx.recv();
                    Ok(Vec::new())
                },
            ));
            tokio::time::timeout(Duration::from_secs(5), started_rx)
                .await
                .expect("blocking scanner started")
                .unwrap();
            if cancel {
                caller.abort();
                assert!(caller.await.unwrap_err().is_cancelled());
            } else {
                let error = caller.await.unwrap().unwrap_err();
                assert!(error.to_string().contains("quiescence is unknown"));
                assert!(error.to_string().contains("lease journals among"));
                assert!(error.to_string().contains("directory entries"));
                assert!(error.to_string().contains("rch jobs prune --older-than 1h"));
            }
            assert_eq!(scans.available_permits(), 0);
            let refused =
                run_bounded_client_lease_scan(scans.clone(), Duration::from_secs(5), |_| {
                    panic!("a pending scan must not start another blocking task")
                })
                .await
                .unwrap_err();
            assert!(refused.to_string().contains("already in progress"));

            release_tx.send(()).unwrap();
            let permit = tokio::time::timeout(Duration::from_secs(5), scans.acquire())
                .await
                .expect("completed scanner returns its budget")
                .unwrap();
            drop(permit);
            assert_eq!(
                run_bounded_client_lease_scan(scans, Duration::from_secs(5), |_| {
                    Ok(vec!["live-wrapper".into()])
                })
                .await
                .unwrap(),
                vec!["live-wrapper"]
            );
        }
    }

    #[tokio::test]
    async fn open_restart_barrier_allows_concurrent_worker_admission() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("ready", 4)).await;
        set_test_build_disk(&pool, "ready", 100.0).await;
        let ctx = make_test_context(pool);
        let ApiRequest::SelectWorker { request, .. } = parse_request(
            "GET /select-worker?project=next&command=cargo%20check&cores=1&worker=ready&runtime=none",
        ).unwrap() else {
            panic!("expected selection");
        };

        // Stand in for another selector holding its read guard over a slow
        // capability probe. Admission on a ready worker must still complete.
        let probing = ctx.admission_barrier.read().await;
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            handle_select_worker(&ctx, request, false, None),
        )
        .await
        .expect("an idle maintenance barrier blocked a second selection")
        .unwrap();
        assert_eq!(response.worker.unwrap().id.as_str(), "ready");
        assert!(
            ctx.history
                .active_build(response.build_id.unwrap())
                .is_some()
        );
        drop(probing);
    }

    #[tokio::test]
    async fn restart_admission_lifecycle_logging_releases_lock_before_output() {
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::prelude::*;

        // Other daemon tests install subscribers while exercising the same
        // callsites. Isolate their process-global interest-cache changes from
        // this test's exact event counts, while retaining the real log sink and
        // its assertion that lifecycle output never holds the admission lock.
        const CHILD_ROOT: &str = "RCH_RESTART_ADMISSION_LOG_TEST_ROOT";
        const TEST: &str =
            "api::tests::restart_admission_lifecycle_logging_releases_lock_before_output";
        let child_root = if let Some(root) = std::env::var_os(CHILD_ROOT) {
            std::path::PathBuf::from(root)
        } else {
            let root = tempfile::tempdir().unwrap();
            let output = tokio::time::timeout(
                Duration::from_secs(30),
                tokio::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                    .env(CHILD_ROOT, root.path())
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("isolated admission lifecycle logging test timed out")
            .unwrap();
            assert!(
                output.status.success(),
                "isolated admission lifecycle logging failed: {output:?}"
            );
            assert!(
                root.path().join("completed").is_file(),
                "isolated admission lifecycle logging did not run all assertions: {output:?}"
            );
            return;
        };

        struct CheckUnlocked {
            admission: Arc<tokio::sync::RwLock<RestartAdmissionState>>,
            events: Arc<std::sync::Mutex<Vec<String>>>,
        }

        #[derive(Default)]
        struct Message(String);

        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CheckUnlocked {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _context: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if event
                    .metadata()
                    .fields()
                    .field("daemon_incarnation")
                    .is_some()
                {
                    assert!(
                        self.admission.try_write().is_ok(),
                        "a blocked lifecycle log sink must not hold the admission lock"
                    );
                    let mut message = Message::default();
                    event.record(&mut message);
                    self.events.lock().unwrap().push(message.0);
                }
            }
        }

        let ctx = make_test_context(WorkerPool::new());
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(CheckUnlocked {
            admission: ctx.admission_barrier.clone(),
            events: events.clone(),
        });
        let assert_events = |count, stage| {
            let observed = events.lock().unwrap();
            assert_eq!(observed.len(), count, "{stage}: {observed:?}");
        };
        async {
            let first = acquire_test_maintenance(&ctx).await;
            // A cancelled request may leave an acquired event for the independent
            // recovery task; emitting it must also happen after releasing the lock.
            recover_restart_admission(&ctx).await;
            assert_events(1, "first acquisition");
            let peer_pid = i32::try_from(std::process::id()).ok();
            let peer = MaintenancePeer::capture(peer_pid).unwrap();
            let released =
                handle_restart_admission(&ctx, &first, MaintenanceAction::Release, Some(&peer))
                    .await;
            assert!(released.success);
            assert_events(2, "explicit release");

            let expired = MaintenanceFence {
                token: Uuid::new_v4().to_string(),
                ..first
            };
            ctx.admission_barrier
                .write()
                .await
                .acquire(
                    &expired,
                    Some(&peer),
                    "expired request".into(),
                    Instant::now() - crate::restart_admission::MAINTENANCE_TTL,
                    maintenance_wall_ms(),
                )
                .unwrap();
            recover_restart_admission(&ctx).await;
            assert_events(4, "expired acquisition and recovery");
            assert!(
                !restart_admission_snapshot(&ctx, false)
                    .await
                    .admission_closed
            );

            let shutting_down = acquire_test_maintenance(&ctx).await;
            recover_restart_admission(&ctx).await;
            assert_events(5, "shutdown acquisition");
            let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
            let committed = handle_shutdown(&ctx, &shutting_down, true, Some(&peer), &sender).await;
            assert!(committed.success && committed.shutdown_committed);
            receiver.try_recv().unwrap();
        }
        .with_subscriber(subscriber)
        .await;
        assert_events(6, "committed shutdown");
        std::fs::write(
            child_root.join("completed"),
            "six lifecycle events checked\n",
        )
        .unwrap();
    }

    #[tokio::test]
    async fn restart_admission_api_unknown_peer_cannot_close_admission() {
        let ctx = make_test_context(WorkerPool::new());
        let fence = MaintenanceFence {
            daemon_incarnation: restart_admission_snapshot(&ctx, false)
                .await
                .daemon_incarnation,
            token: Uuid::new_v4().to_string(),
        };
        let response = handle_restart_admission(
            &ctx,
            &fence,
            MaintenanceAction::Acquire {
                purpose: "restart".into(),
                owner_identity: rch_common::process_identity::current_process_identity().unwrap(),
            },
            None,
        )
        .await;
        assert!(!response.success);
        assert_eq!(response.status, "maintenance_peer_identity_unknown");
        assert!(!response.admission_closed);
        assert!(response.maintenance_owner.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn restart_admission_recycled_connection_identity_cannot_mutate_barrier() {
        use rch_common::process_identity::ProcessStart;

        let ctx = make_test_context(WorkerPool::new());
        let mut recycled =
            MaintenancePeer::capture(i32::try_from(std::process::id()).ok()).unwrap();
        let ProcessStart::Linux { ticks } = &mut recycled.identity.start else {
            panic!("Linux birth marker expected");
        };
        *ticks = ticks.saturating_add(1);
        let candidate = MaintenanceFence {
            daemon_incarnation: restart_admission_snapshot(&ctx, false)
                .await
                .daemon_incarnation,
            token: Uuid::new_v4().to_string(),
        };
        let refused = handle_restart_admission(
            &ctx,
            &candidate,
            MaintenanceAction::Acquire {
                purpose: "delayed connection".into(),
                owner_identity: recycled.identity.clone(),
            },
            Some(&recycled),
        )
        .await;
        assert!(!refused.success && !refused.admission_closed);
        assert_eq!(refused.status, "maintenance_peer_identity_unknown");

        // A socket may already have waited in the accept backlog when the
        // original PID was recycled. Even a currently live peer observation
        // cannot replace the caller's pre-connect birth witness.
        let live_peer = MaintenancePeer::capture(i32::try_from(std::process::id()).ok()).unwrap();
        for (owner_identity, reason) in [
            (
                recycled.identity.clone(),
                "maintenance_owner_identity_mismatch",
            ),
            (
                ProcessIdentity {
                    boot_id: "0e9306b2-57d4-42c2-85b7-ec00aa52fe86".into(),
                    ..live_peer.identity.clone()
                },
                "maintenance_owner_identity_mismatch",
            ),
            (
                ProcessIdentity {
                    boot_id: String::new(),
                    ..live_peer.identity.clone()
                },
                "maintenance_owner_identity_unknown",
            ),
        ] {
            let refused = handle_restart_admission(
                &ctx,
                &candidate,
                MaintenanceAction::Acquire {
                    purpose: "backlogged connection".into(),
                    owner_identity,
                },
                Some(&live_peer),
            )
            .await;
            assert!(!refused.success && !refused.admission_closed, "{refused:?}");
            assert_eq!(refused.status, reason);
        }

        let owner = acquire_test_maintenance(&ctx).await;
        for action in [MaintenanceAction::Renew, MaintenanceAction::Release] {
            let refused = handle_restart_admission(&ctx, &owner, action, Some(&recycled)).await;
            assert!(!refused.success && refused.admission_closed);
            assert_eq!(refused.status, "maintenance_peer_identity_unknown");
            assert_eq!(refused.maintenance_owner.unwrap().token, owner.token);
        }
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let refused = handle_shutdown(&ctx, &owner, true, Some(&recycled), &sender).await;
        assert!(!refused.success && !refused.shutdown_committed);
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn restart_admission_api_concurrent_release_and_recovery_leave_live_owner_closed() {
        let ctx = make_test_context(WorkerPool::new());
        let first = acquire_test_maintenance(&ctx).await;
        let second = MaintenanceFence {
            token: Uuid::new_v4().to_string(),
            ..first.clone()
        };
        let peer = MaintenancePeer::capture(i32::try_from(std::process::id()).ok());
        for (fence, action) in [
            (&second, MaintenanceAction::Release),
            (&second, MaintenanceAction::Renew),
            (&first, MaintenanceAction::Recover),
        ] {
            let refused = handle_restart_admission(&ctx, fence, action, peer.as_ref()).await;
            assert!(!refused.success);
            assert!(refused.admission_closed);
            assert_eq!(refused.maintenance_owner.unwrap().token, first.token);
        }
        let released =
            handle_restart_admission(&ctx, &first, MaintenanceAction::Release, peer.as_ref()).await;
        assert!(released.success && !released.admission_closed);
        let verified = restart_admission_snapshot(&ctx, false).await;
        assert!(!verified.admission_closed && verified.maintenance_owner.is_none());
    }

    #[tokio::test]
    async fn restart_admission_shutdown_delivery_error_can_be_released_and_verified() {
        let ctx = make_test_context(WorkerPool::new());
        let fence = acquire_test_maintenance(&ctx).await;
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        drop(receiver);
        let peer = MaintenancePeer::capture(i32::try_from(std::process::id()).ok());
        let failed = handle_shutdown(&ctx, &fence, true, peer.as_ref(), &sender).await;
        assert!(!failed.success);
        assert_eq!(failed.status, "shutdown_delivery_failed");
        assert!(failed.admission_closed && !failed.shutdown_committed);
        let released =
            handle_restart_admission(&ctx, &fence, MaintenanceAction::Release, peer.as_ref()).await;
        assert!(released.success && !released.admission_closed);
        assert!(
            !restart_admission_snapshot(&ctx, false)
                .await
                .admission_closed
        );
    }

    #[tokio::test]
    async fn restart_admission_shutdown_commits_before_notify_and_rejects_late_release() {
        let ctx = make_test_context(WorkerPool::new());
        let fence = acquire_test_maintenance(&ctx).await;
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let peer = MaintenancePeer::capture(i32::try_from(std::process::id()).ok());
        let committed = handle_shutdown(&ctx, &fence, true, peer.as_ref(), &sender).await;
        assert!(committed.success && committed.shutdown_committed && committed.admission_closed);
        assert_eq!(committed.status, "shutting_down");
        receiver
            .try_recv()
            .expect("shutdown notification was delivered");
        let refused =
            handle_restart_admission(&ctx, &fence, MaintenanceAction::Release, peer.as_ref()).await;
        assert!(!refused.success);
        assert_eq!(refused.status, "shutdown_committed");
        assert!(refused.admission_closed && refused.shutdown_committed);
    }

    #[tokio::test]
    async fn restart_admission_release_does_not_report_open_after_history_write_failure() {
        let directory = tempfile::tempdir().unwrap();
        let non_directory = directory.path().join("not-a-directory");
        std::fs::write(&non_directory, "a regular file").unwrap();
        let mut ctx = make_test_context(WorkerPool::new());
        replace_test_history(
            &mut ctx,
            BuildHistory::new(10).with_persistence(non_directory.join("history.jsonl")),
        );
        let failure = ctx
            .history
            .try_start_active_build_with_wrapper(
                "test-project".into(),
                "test-worker".into(),
                "cargo test".into(),
                std::process::id(),
                Some("rchw-test".into()),
                1,
                rch_common::BuildLocation::Remote,
            )
            .unwrap_err();
        let fence = acquire_test_maintenance(&ctx).await;
        let response = handle_restart_admission(
            &ctx,
            &fence,
            MaintenanceAction::Release,
            MaintenancePeer::capture(i32::try_from(std::process::id()).ok()).as_ref(),
        )
        .await;
        assert!(!response.success && response.admission_closed && response.ownership_failed);
        assert_eq!(response.status, "ownership_failed");
        assert!(!response.maintenance_closed && response.maintenance_owner.is_none());
        assert_eq!(
            response.ownership_error.as_deref(),
            Some(failure.to_string().as_str())
        );
        let verified = restart_admission_snapshot(&ctx, false).await;
        assert!(verified.ownership_failed && verified.admission_closed);
        assert_eq!(verified.ownership_error, response.ownership_error);
        ctx.pool.add_worker(make_test_worker("free", 8)).await;
        let ready = handle_ready(&ctx).await;
        assert_eq!(ready.reason.as_deref(), Some("durable_ownership_uncertain"));
        assert_eq!(ready.total_available_slots, 0);
        assert_eq!(handle_status(&ctx).await.unwrap().daemon.slots_available, 0);
    }

    #[tokio::test]
    async fn test_handle_select_worker_preserves_affinity_pin_reason() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        pool.add_worker(make_test_worker("worker2", 8)).await;

        let ctx = make_test_context(pool);
        ctx.worker_selector
            .record_success("worker2", "test-project")
            .await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();

        assert_eq!(response.reason, SelectionReason::AffinityPinned);
        let worker = response.worker.expect("affinity-pinned worker");
        assert_eq!(worker.id.as_str(), "worker2");
        assert_eq!(worker.slots_available, 6);
    }

    #[tokio::test]
    async fn test_handle_select_worker_tracks_active_build_when_hook_pid_present() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        set_test_build_disk(&pool, "worker1", 100.0).await;

        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
            command: Some("cargo build --release".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(4242),
        };

        let response = handle_select_worker_with_wrapper(
            &ctx,
            request,
            false,
            None,
            Some("rchw-daemon-correlation".to_string()),
        )
        .await
        .unwrap();
        assert_eq!(response.reason, SelectionReason::Success);
        let build_id = response.build_id.expect("build_id should be assigned");

        let active = ctx.history.active_build(build_id).expect("active build");
        assert_eq!(active.project_id, "test-project");
        assert_eq!(active.worker_id, "worker1");
        assert_eq!(active.command, "cargo build --release");
        assert_eq!(active.hook_pid, 4242);
        assert_eq!(
            active.local_wrapper_id.as_deref(),
            Some("rchw-daemon-correlation")
        );
        assert_eq!(active.slots, 2);

        observe_test_execution(&ctx, build_id);
        // Release should finalize the active build and move it into history
        handle_release_worker(
            &ctx,
            ReleaseRequest {
                worker_source_topology_mismatch: None,
                transfer: None,
                local_wrapper_id: Some("rchw-daemon-correlation".to_string()),
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                worker_id: WorkerId::new("worker1"),
                slots: 2,
                build_id: Some(build_id),
                exit_code: Some(0),
                duration_ms: None,
                bytes_transferred: None,
                timing: None,
                worker_fault: false,
                worker_disk_full: false,
                worker_live_checkout_refused: false,
                worker_source_busy: false,
                worker_disk_roots: Vec::new(),
            },
        )
        .await
        .unwrap();

        assert!(ctx.history.active_build(build_id).is_none());
        let recent = ctx.history.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].id, build_id);
        assert_eq!(recent[0].project_id, "test-project");
        assert_eq!(recent[0].worker_id.as_deref(), Some("worker1"));
        assert_eq!(recent[0].exit_code, 0);
        assert_eq!(recent[0].location, rch_common::BuildLocation::Remote);
    }

    #[test]
    fn queue_wait_honours_a_jobs_long_wait_but_caps_compilations() {
        assert_eq!(queue_wait_secs(false, Some(329), 300), 300);
        assert_eq!(queue_wait_secs(false, Some(60), 300), 60);
        assert_eq!(queue_wait_secs(false, None, 300), 300);
        assert_eq!(queue_wait_secs(true, Some(21_599), 300), 21_599);
        assert_eq!(
            queue_wait_secs(true, Some(u64::MAX), 300),
            JOB_QUEUE_WAIT_CEILING_SECS
        );
        assert_eq!(queue_wait_secs(true, None, 300), 300);
        assert_eq!(queue_wait_secs(true, Some(0), 0), 1);
    }

    #[tokio::test]
    async fn explicit_batch_compile_persists_its_long_wait_without_job_mode() {
        let (tmp, ctx, _, _owner_id) = disk_contention_fixture().await;
        let hook_pid = crate::history::observable_test_process_id();
        let line = format!(
            "GET /select-worker/disk-budget?project=batch-compile&command=cargo%20check&cores=1&disk_headroom_gib=64&runtime=none&hook_pid={hook_pid}&local_wrapper_id=rchw-batch&wait=1&wait_timeout_secs=1499"
        );
        let ApiRequest::SelectWorker {
            queue_wait: ordinary,
            ..
        } = parse_request(&line).unwrap()
        else {
            panic!("selection expected")
        };
        let ApiRequest::SelectWorker {
            request,
            queue_wait,
            local_wrapper_id,
            ..
        } = parse_request(&format!("{line}&queue_wait_class=batch")).unwrap()
        else {
            panic!("batch selection expected")
        };
        assert!(!request.job_mode);
        assert_eq!(queue_wait_secs(false, ordinary, 300), 300);
        let digest = queue_selection_digest(&request, queue_wait).unwrap();
        assert_ne!(digest, queue_selection_digest(&request, ordinary).unwrap());

        let waiting_ctx = ctx.clone();
        let waiter = tokio::spawn(async move {
            handle_select_worker_mode(
                &waiting_ctx,
                request,
                true,
                queue_wait,
                local_wrapper_id,
                false,
            )
            .await
        });
        let queued = wait_for_disk_queue(&ctx).await;
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        let restored =
            BuildHistory::load_from_file(&tmp.path().join("history.jsonl"), 100).unwrap();
        let row = restored.queued_build(queued.id).unwrap();
        let contract = row.selection_contract.unwrap();
        assert_eq!(row.queued_at, queued.queued_at);
        assert_eq!(contract.timeout_secs, 1499);
        assert_eq!(contract.digest, digest);
        assert!(
            restored
                .resume_queued_build("rchw-batch", hook_pid, &digest)
                .is_ok()
        );
    }

    #[test]
    fn batch_queue_wait_requires_an_explicit_bounded_compile_request() {
        let base = "GET /select-worker?project=batch&queue_wait_class=batch";
        for query in [
            "&wait=1&command=cargo%20check",
            "&wait=1&command=cargo%20check&wait_timeout_secs=0",
            "&wait=1&command=cargo%20check&wait_timeout_secs=x",
            "&wait=1&command=echo%20hello&wait_timeout_secs=1499",
            "&wait=0&command=cargo%20check&wait_timeout_secs=1499",
            "&job_mode=1&wait=1&command=cargo%20check&wait_timeout_secs=1499",
            "&dry_run=1&wait=1&command=cargo%20check&wait_timeout_secs=1499",
            "&queue_wait_class=batch&wait=1&command=cargo%20check&wait_timeout_secs=1499",
        ] {
            assert!(parse_request(&format!("{base}{query}")).is_err(), "{query}");
        }
        let ApiRequest::SelectWorker { queue_wait, .. } = parse_request(&format!(
            "{base}&wait=1&command=cargo%20check&wait_timeout_secs={}",
            u64::MAX
        ))
        .unwrap() else {
            panic!("selection expected")
        };
        assert_eq!(
            queue_wait_secs(false, queue_wait, 300),
            JOB_QUEUE_WAIT_CEILING_SECS
        );
    }

    fn hold_diagnostic(
        id: &str,
        available: u32,
        total: u32,
        codes: &[&str],
    ) -> rch_common::WorkerSelectionDiagnostic {
        rch_common::WorkerSelectionDiagnostic {
            worker_id: WorkerId::new(id),
            status: "healthy".into(),
            circuit_state: "closed".into(),
            pressure_state: "healthy".into(),
            pressure_reason_code: "none".into(),
            success_rate: None,
            min_success_rate: 0.0,
            fallback_min_success_rate: 0.0,
            required_runtime: RequiredRuntime::default(),
            runtime_available: true,
            available_slots: available,
            total_slots: total,
            configured_total_slots: Some(total),
            estimated_cores: 3,
            active_project_excluded: false,
            final_decision: rch_common::WorkerSelectionDiagnosticDecision::Deny,
            final_reason: String::new(),
            reason_codes: codes.iter().map(|code| (*code).to_string()).collect(),
        }
    }

    #[test]
    fn queue_hold_candidate_is_a_worker_short_only_of_slots() {
        let diagnostics = rch_common::SelectionDiagnostics {
            required_runtime: RequiredRuntime::default(),
            estimated_cores: 3,
            min_success_rate: 0.0,
            fallback_min_success_rate: 0.0,
            active_project_exclusion_count: 1,
            workers: vec![
                hold_diagnostic("busy-a", 1, 3, &["slots.insufficient"]),
                hold_diagnostic("busy-b", 2, 3, &["slots.insufficient"]),
                hold_diagnostic("small", 2, 2, &["slots.request_exceeds_capacity"]),
                hold_diagnostic("excluded", 3, 3, &["active_project_exclusion"]),
                hold_diagnostic("critical", 3, 8, &["pressure.critical"]),
            ],
        };
        let checked = std::collections::HashSet::from(["busy-a".into(), "busy-b".into()]);
        // Closest to fitting first; an existing hold is kept while it qualifies.
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, None).as_deref(),
            Some("busy-b")
        );
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, Some("busy-a")).as_deref(),
            Some("busy-a")
        );
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, Some("excluded")).as_deref(),
            Some("busy-b")
        );
        let mut none_fit = diagnostics.clone();
        none_fit
            .workers
            .retain(|w| !w.worker_id.as_str().starts_with("busy"));
        assert_eq!(queue_hold_candidate(&none_fit, &checked, None), None);
        assert_eq!(
            queue_hold_candidate(&diagnostics, &std::collections::HashSet::new(), None),
            None,
            "a diagnostic alone does not prove the later suitability gates passed"
        );
    }

    #[test]
    fn undersized_queue_hold_requires_vetted_nonzero_occupied_capacity() {
        let mut diagnostics = rch_common::SelectionDiagnostics {
            required_runtime: RequiredRuntime::default(),
            estimated_cores: 4,
            min_success_rate: 0.0,
            fallback_min_success_rate: 0.0,
            active_project_exclusion_count: 0,
            workers: vec![
                hold_diagnostic("small", 0, 3, &["slots.request_exceeds_capacity"]),
                hold_diagnostic("free", 1, 3, &["slots.request_exceeds_capacity"]),
                hold_diagnostic("zero", 0, 0, &["slots.request_exceeds_capacity"]),
                hold_diagnostic(
                    "critical",
                    0,
                    3,
                    &["slots.request_exceeds_capacity", "pressure.critical"],
                ),
            ],
        };
        let checked = std::collections::HashSet::from([
            "small".into(),
            "free".into(),
            "zero".into(),
            "critical".into(),
        ]);
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, None).as_deref(),
            Some("small")
        );
        assert_eq!(
            queue_hold_candidate(
                &diagnostics,
                &std::collections::HashSet::new(),
                Some("small")
            ),
            None,
            "capacity diagnostics cannot authorize a hold without the admission checks"
        );
        diagnostics.workers[0].available_slots = 1;
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, Some("small")),
            None,
            "degraded execution needs one free slot, not a full worker drain"
        );
    }

    #[test]
    fn full_size_queue_waiter_takes_priority_over_degraded_hold() {
        let mut diagnostics = rch_common::SelectionDiagnostics {
            required_runtime: RequiredRuntime::default(),
            estimated_cores: 4,
            min_success_rate: 0.0,
            fallback_min_success_rate: 0.0,
            active_project_exclusion_count: 0,
            workers: vec![
                hold_diagnostic("small", 2, 3, &["disk_headroom_reserved"]),
                hold_diagnostic("full-size", 0, 8, &["slots.insufficient"]),
            ],
        };
        let checked = std::collections::HashSet::from(["small".into(), "full-size".into()]);
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, Some("small")).as_deref(),
            Some("full-size"),
            "selection cannot use degraded capacity while a suitable full-size worker waits"
        );
        // A new hold cannot start from a stale sample, but that full-size
        // waiter still prevents a useless hold on the undersized worker.
        diagnostics.workers[1].reason_codes = vec!["disk_headroom_awaiting_probe".into()];
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, Some("small")),
            None
        );
        let checked = std::collections::HashSet::from(["small".into()]);
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, None).as_deref(),
            Some("small"),
            "without an admissible full-size waiter, undersized disk contention may drain"
        );
        diagnostics.workers[0].reason_codes = vec!["disk_headroom_awaiting_probe".into()];
        assert_eq!(queue_hold_candidate(&diagnostics, &checked, None), None);
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, Some("small")).as_deref(),
            Some("small")
        );
    }

    #[test]
    fn single_slot_disk_hold_keeps_only_its_current_post_completion_probe_wait() {
        let mut diagnostics = rch_common::SelectionDiagnostics {
            required_runtime: RequiredRuntime::default(),
            estimated_cores: 1,
            min_success_rate: 0.0,
            fallback_min_success_rate: 0.0,
            active_project_exclusion_count: 0,
            workers: vec![hold_diagnostic("disk", 7, 8, &["disk_headroom_reserved"])],
        };
        let checked = std::collections::HashSet::from(["disk".into()]);
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, None).as_deref(),
            Some("disk")
        );
        diagnostics.workers[0].reason_codes = vec!["disk_headroom_awaiting_probe".into()];
        assert_eq!(queue_hold_candidate(&diagnostics, &checked, None), None);
        assert_eq!(
            queue_hold_candidate(&diagnostics, &checked, Some("disk")).as_deref(),
            Some("disk")
        );
        for refusal in [
            "disk_headroom_unknown",
            "disk_headroom_stale",
            "disk_headroom_insufficient",
            "pressure.critical",
            "slots.insufficient",
        ] {
            diagnostics.workers[0].reason_codes = vec![refusal.into()];
            assert_eq!(
                queue_hold_candidate(&diagnostics, &checked, Some("disk")),
                None,
                "{refusal}"
            );
        }
    }

    #[tokio::test]
    async fn queue_hold_steers_younger_requests_off_the_held_worker() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("held", 3)).await;
        set_test_build_disk(&pool, "held", 100.0).await;
        let ctx = make_test_context(pool);
        let request = |hook_pid| SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "other-project".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(hook_pid),
        };

        // An older 3-slot job waiter holds the only worker.
        let (queued, _claim) = ctx
            .history
            .enqueue_selection_build(
                "gate-project".into(),
                "bash job.sh -j 3".into(),
                std::process::id(),
                3,
                None,
                QueueSelectionContract {
                    digest: [1; 32],
                    timeout_secs: 3600,
                },
            )
            .unwrap();
        assert!(
            ctx.history
                .claim_queue_hold(queued.id, queued.queued_at_mono, "held".to_string())
        );

        // A request the held worker would take is busy, so it can queue.
        let blocked = handle_select_worker(&ctx, request(2001), false, None)
            .await
            .unwrap();
        assert!(blocked.worker.is_none());
        assert_eq!(blocked.reason, SelectionReason::AllWorkersBusy);
        assert!(ctx.history.active_builds().is_empty());

        // Once the waiter leaves the queue, the worker is selectable again.
        ctx.history.release_queue_hold(queued.id);
        let admitted = handle_select_worker(&ctx, request(2002), false, None)
            .await
            .unwrap();
        assert_eq!(
            admitted.worker.as_ref().map(|w| w.id.as_str()),
            Some("held")
        );
    }

    #[tokio::test]
    async fn half_open_api_preview_and_queue_hold_preserve_probe_until_durable_admission() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("recovering", 3)).await;
        set_test_build_disk(&pool, "recovering", 100.0).await;
        let worker = pool.get(&WorkerId::new("recovering")).await.unwrap();
        let mut ctx = make_test_context(pool);
        Arc::make_mut(&mut ctx.worker_selector)
            .circuit_config
            .half_open_max_probes = 1;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("history.jsonl");
        replace_test_history(
            &mut ctx,
            BuildHistory::new(100).with_persistence(path.clone()),
        );
        worker.half_open_circuit().await;
        let ApiRequest::SelectWorker { request, .. } =
            parse_request("GET /select-worker?project=probe-owner&cores=1").unwrap()
        else {
            panic!("selection expected");
        };

        for _ in 0..2 {
            let preview = handle_select_worker_dry_run(&ctx, &request).await;
            assert_eq!(preview.worker.unwrap().id.as_str(), "recovering");
            assert!(preview.build_id.is_none());
            assert!(worker.can_probe(&ctx.worker_selector.circuit_config).await);
        }
        assert_eq!(worker.used_slots(), 0);
        assert!(ctx.history.active_builds().is_empty());

        let (queued, _claim) = ctx
            .history
            .enqueue_selection_build(
                "older-project".into(),
                "bash job.sh".into(),
                std::process::id(),
                3,
                None,
                QueueSelectionContract {
                    digest: [7; 32],
                    timeout_secs: 3600,
                },
            )
            .unwrap();
        // Stop this request after its worker choice and before reservation.
        // An older waiter claims that worker during the handoff to history.
        let audit = ctx.worker_selector.audit_log.write().await;
        let selecting = handle_select_worker(&ctx, request.clone(), false, None);
        tokio::pin!(selecting);
        tokio::task::unconstrained(std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(selecting.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        }))
        .await;
        assert!(ctx.history.claim_queue_hold(
            queued.id,
            queued.queued_at_mono,
            "recovering".into()
        ));
        drop(audit);
        let blocked = selecting.await.unwrap();
        assert!(blocked.worker.is_none());
        assert_eq!(blocked.reason, SelectionReason::AllWorkersBusy);
        assert_eq!(worker.used_slots(), 0);
        assert!(ctx.history.active_builds().is_empty());
        assert!(worker.can_probe(&ctx.worker_selector.circuit_config).await);

        ctx.history.release_queue_hold(queued.id);
        let admitted = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        assert_eq!(admitted.worker.unwrap().id.as_str(), "recovering");
        assert_eq!(worker.used_slots(), 1);
        assert!(!worker.can_probe(&ctx.worker_selector.circuit_config).await);
        let restored = BuildHistory::load_from_file(&path, 100).unwrap();
        let active = restored.active_build(admitted.build_id.unwrap()).unwrap();
        assert_eq!(active.worker_id, "recovering");
        assert_eq!(active.slots, 1);
    }

    #[tokio::test]
    async fn test_handle_select_worker_blocks_same_project_on_same_worker() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        set_test_build_disk(&pool, "worker1", 100.0).await;

        let ctx = make_test_context(pool);
        let first_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "shared-project".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(1001),
        };

        let first_response = handle_select_worker(&ctx, first_request, false, None)
            .await
            .unwrap();
        assert_eq!(first_response.reason, SelectionReason::Success);
        assert_eq!(
            first_response.worker.as_ref().map(|w| w.id.as_str()),
            Some("worker1")
        );

        let second_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "shared-project".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(1002),
        };

        let second_response = handle_select_worker(&ctx, second_request, false, None)
            .await
            .unwrap();
        assert!(second_response.worker.is_none());
        assert_eq!(
            second_response.reason,
            SelectionReason::NoAdmissibleWorkers("active_project_exclusion=1".to_string())
        );
        let diagnostics = second_response
            .diagnostics
            .expect("daemon response should surface selector diagnostics");
        assert_eq!(diagnostics.active_project_exclusion_count, 1);
        assert_eq!(diagnostics.workers.len(), 1);
        assert!(
            diagnostics.workers[0]
                .reason_codes
                .iter()
                .any(|code| code == "active_project_exclusion")
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct LeaseWrapper(std::process::Child);

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl LeaseWrapper {
        fn start() -> Self {
            Self(
                std::process::Command::new("/bin/sh")
                    .args(["-c", "read -r gate"])
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .unwrap(),
            )
        }

        fn interrupt(&mut self) {
            self.0.kill().unwrap();
            self.0.wait().unwrap();
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl Drop for LeaseWrapper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn source_fence_test_request(pid: u32) -> SelectionRequest {
        let ApiRequest::SelectWorker { mut request, .. } =
            parse_request("GET /select-worker?project=interrupted-project&cores=2&runtime=none")
                .unwrap()
        else {
            panic!("selection expected");
        };
        request.command = Some("cargo check --all-targets".into());
        request.hook_pid = Some(pid);
        request
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn release_source_fence_test_build(ctx: &DaemonContext, lease: &DurableJobLease) {
        let ApiRequest::ReleaseWorker(request) = parse_request(&format!(
            "POST /release-worker?worker=worker1&build_id={}&local_wrapper_id={}&exit_code=130",
            lease.identity.remote_build_id.unwrap(),
            lease.identity.local_wrapper_id,
        ))
        .unwrap() else {
            panic!("release expected");
        };
        handle_release_worker(ctx, *request).await.unwrap();
    }

    /// This fixture starts at the worker-settlement boundary. It does not
    /// exercise SSH, worker activity locks or completion-receipt validation;
    /// their recovery tests establish when these durable flags may be written.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn settle_source_fence_test_lease(path: &std::path::Path, before: &DurableJobLease) {
        let mut settled = before.clone();
        let recipe = settled.recovery.as_mut().unwrap();
        recipe["sources_released"] = serde_json::json!(true);
        recipe["tree_retired"] = serde_json::json!(true);
        recipe["pair_released"] = serde_json::json!(true);
        recipe["retired"] = serde_json::json!(true);
        recipe["returned"] = serde_json::json!(143);
        recipe["daemon_exit_code"] = serde_json::json!(130);
        settled.exit_code = Some(143);
        settled.acknowledge_terminal(before.heartbeat_unix_ms + 1);
        std::fs::write(path, serde_json::to_vec(&settled).unwrap()).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn source_fence_racing_selection_reconciles_before_reserving_a_successor() {
        use rch_common::job_identity::JobIdentity;
        use rch_common::process_identity::{ProcessObservation, observe_process};

        let _guard = test_guard!();
        for settled_before_reservation in [false, true] {
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("worker1", 8)).await;
            set_test_build_disk(&pool, "worker1", 100.0).await;
            let ctx = make_test_context(pool);
            let worker = ctx.pool.get(&WorkerId::new("worker1")).await.unwrap();
            let request = source_fence_test_request(crate::history::observable_test_process_id());
            assert!(project_excluded_workers(&ctx, &request.project).is_empty());

            // Pause the actual selector after its permissive project snapshot
            // and worker choice, at the same asynchronous audit publication
            // used by the topology-admission race regression.
            let audit = ctx.worker_selector.audit_log.write().await;
            let selecting = handle_select_worker_with_wrapper(
                &ctx,
                request.clone(),
                false,
                None,
                Some(JobIdentity::new_local().local_wrapper_id),
            );
            tokio::pin!(selecting);
            tokio::task::unconstrained(std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(selecting.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            }))
            .await;
            assert!(ctx.history.active_builds().is_empty());
            assert_eq!(worker.used_slots(), 0);

            // Another runtime thread can reserve, publish and complete an
            // attempt while that selector is suspended. Use the production
            // ownership and release paths to establish its unresolved fence.
            let mut wrapper = LeaseWrapper::start();
            let ProcessObservation::Present(birth) = observe_process(wrapper.0.id()) else {
                panic!("test wrapper must have a native birth identity");
            };
            let mut lease = DurableJobLease::new(
                JobIdentity::new_local(),
                wrapper.0.id(),
                None,
                None,
                1_000,
                false,
                true,
                "blake3:source-fence-race".into(),
            );
            lease.process_birth = Some(birth);
            assert!(worker.reserve_slots(2).await);
            let owner = ctx
                .history
                .try_start_active_build_with_waiter(
                    request.project.clone(),
                    "worker1".into(),
                    request.command.clone().unwrap(),
                    wrapper.0.id(),
                    Some(lease.identity.local_wrapper_id.clone()),
                    2,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .expect("the concurrent attempt must own its reserved slots");
            lease.admit(owner.id, "worker1".into(), 1_000);
            lease.phase = "finalize".into();
            lease.recovery = Some(serde_json::json!({
                "source_roots": ["/owned/interrupted-project"],
                "pair": null, "retire_root": null,
                "execution_started": true, "retired": false
            }));
            let path = ctx
                .client_lease_dir
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            let bytes = serde_json::to_vec(&lease).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            wrapper.interrupt();
            tokio::time::timeout(
                Duration::from_secs(5),
                release_source_fence_test_build(&ctx, &lease),
            )
            .await
            .unwrap();
            assert!(ctx.history.active_builds().is_empty());
            assert_eq!(worker.available_slots().await, 8);

            if settled_before_reservation {
                // Inject the authoritative settlement boundary, not a worker
                // probe: the eager terminal fence still needs reconciliation.
                settle_source_fence_test_lease(&path, &lease);
            }
            drop(audit);
            let response = tokio::time::timeout(Duration::from_secs(5), selecting)
                .await
                .unwrap()
                .unwrap();
            let attempts: Vec<_> = ctx
                .worker_selector
                .get_audit_log(None)
                .await
                .into_iter()
                .filter(|entry| entry.project == request.project)
                .collect();
            assert_eq!(
                attempts.len(),
                2,
                "the new fence must force a fresh selection"
            );
            assert_eq!(attempts[0].selected_worker_id.as_deref(), Some("worker1"));
            assert_eq!(
                attempts[1].selected_worker_id.as_deref(),
                settled_before_reservation.then_some("worker1")
            );

            let admitted = if settled_before_reservation {
                response
            } else {
                assert!(response.worker.is_none());
                assert_eq!(
                    response.reason,
                    SelectionReason::NoAdmissibleWorkers("active_project_exclusion=1".into())
                );
                assert!(ctx.history.active_builds().is_empty());
                assert_eq!(worker.available_slots().await, 8);
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
                settle_source_fence_test_lease(&path, &lease);
                handle_select_worker_with_wrapper(
                    &ctx,
                    request.clone(),
                    false,
                    None,
                    Some(JobIdentity::new_local().local_wrapper_id),
                )
                .await
                .unwrap()
            };
            assert_eq!(admitted.reason, SelectionReason::Success);
            assert_eq!(admitted.worker.as_ref().unwrap().id.as_str(), "worker1");
            assert_ne!(admitted.build_id, Some(owner.id));
            assert_eq!(ctx.history.active_builds().len(), 1);
            assert_eq!(worker.used_slots(), 2);
            let competitor = handle_select_worker_with_wrapper(
                &ctx,
                request,
                false,
                None,
                Some(JobIdentity::new_local().local_wrapper_id),
            )
            .await
            .unwrap();
            assert!(competitor.worker.is_none());
            assert_eq!(
                competitor.reason,
                SelectionReason::NoAdmissibleWorkers("active_project_exclusion=1".into())
            );
            assert_eq!(ctx.history.active_builds().len(), 1);
            assert_eq!(worker.used_slots(), 2);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn interrupted_execute_and_finalize_source_fences_restore_real_admission() {
        use rch_common::job_identity::JobIdentity;
        use rch_common::process_identity::{ProcessObservation, ProcessStart, observe_process};

        let _guard = test_guard!();
        for phase in ["execute", "finalize"] {
            for recycled in [false, true] {
                let pool = WorkerPool::new();
                pool.add_worker(make_test_worker("worker1", 8)).await;
                set_test_build_disk(&pool, "worker1", 100.0).await;
                let ctx = make_test_context(pool);
                let worker = ctx.pool.get(&WorkerId::new("worker1")).await.unwrap();
                let mut wrapper = LeaseWrapper::start();
                let ProcessObservation::Present(birth) = observe_process(wrapper.0.id()) else {
                    panic!("test wrapper must have a native birth identity");
                };
                let mut lease = DurableJobLease::new(
                    JobIdentity::new_local(),
                    wrapper.0.id(),
                    None,
                    None,
                    1_000,
                    false,
                    true,
                    "blake3:interrupted-admission".into(),
                );
                lease.process_birth = Some(birth.clone());
                let admitted = handle_select_worker_with_wrapper(
                    &ctx,
                    source_fence_test_request(wrapper.0.id()),
                    false,
                    None,
                    Some(lease.identity.local_wrapper_id.clone()),
                )
                .await
                .unwrap();
                assert_eq!(admitted.reason, SelectionReason::Success);
                assert_eq!(worker.used_slots(), 2);
                lease.admit(admitted.build_id.unwrap(), "worker1".into(), 1_000);
                lease.phase = phase.into();
                lease.recovery = Some(serde_json::json!({
                    "source_roots": ["/owned/interrupted-project"],
                    "pair": null, "retire_root": null,
                    "execution_started": true, "retired": false
                }));
                if recycled {
                    // Model a recycled PID deterministically: this process is
                    // alive, but its recorded predecessor has a different birth.
                    match &mut lease.process_birth.as_mut().unwrap().start {
                        ProcessStart::Linux { ticks } => *ticks = ticks.saturating_add(1),
                        ProcessStart::Darwin { seconds, .. } => {
                            *seconds = seconds.saturating_add(1);
                        }
                    }
                } else {
                    wrapper.interrupt();
                }
                assert_eq!(
                    owner_presence(lease.wrapper_pid, lease.owner_identity().as_ref()),
                    OwnerPresence::Absent
                );
                let path = ctx
                    .client_lease_dir
                    .join(format!("{}.json", lease.identity.local_wrapper_id));
                let bytes = serde_json::to_vec(&lease).unwrap();
                std::fs::write(&path, &bytes).unwrap();

                // Reproduce the report's misleading capacity: the daemon has
                // completed the failed build, but the client still owns source.
                release_source_fence_test_build(&ctx, &lease).await;
                assert!(ctx.history.active_builds().is_empty());
                assert_eq!(worker.available_slots().await, 8);
                // A fresh post-completion probe funds the next build, but
                // cannot release the interrupted wrapper's source fence.
                set_test_build_disk(&ctx.pool, "worker1", 100.0).await;
                for _attempt in 0..2 {
                    let denied = handle_select_worker(
                        &ctx,
                        source_fence_test_request(crate::history::observable_test_process_id()),
                        false,
                        None,
                    )
                    .await
                    .unwrap();
                    assert!(denied.worker.is_none());
                    assert_eq!(
                        denied.reason,
                        SelectionReason::NoAdmissibleWorkers("active_project_exclusion=1".into())
                    );
                    let detail = denied
                        .diagnostics
                        .unwrap()
                        .workers
                        .into_iter()
                        .find(|worker| worker.worker_id.as_str() == "worker1")
                        .unwrap();
                    assert!(
                        detail
                            .reason_codes
                            .iter()
                            .any(|code| code == "project.source_fenced")
                    );
                    assert!(detail.final_reason.contains(&format!(
                        "rch jobs recover {}",
                        lease.identity.local_wrapper_id
                    )));
                    // Ordinary cancellation reports the exact existing daemon
                    // receipt; it cannot settle the worker's source obligation.
                    let (result, response) = serve_socket_request(
                        &ctx,
                        &format!(
                            "POST /builds/{}/cancel?local_wrapper_id={}\n",
                            lease.identity.remote_build_id.unwrap(),
                            lease.identity.local_wrapper_id,
                        ),
                    )
                    .await;
                    result.unwrap();
                    let (_, body) = response.split_once("\r\n\r\n").unwrap();
                    let cancelled: serde_json::Value = serde_json::from_str(body).unwrap();
                    assert_eq!(cancelled["status"], "completed");
                    assert_eq!(cancelled["record"]["exit_code"], 130);
                    assert_eq!(std::fs::read(&path).unwrap(), bytes);
                    assert!(ctx.history.active_builds().is_empty());
                    assert_eq!(worker.available_slots().await, 8);
                }

                // A local terminal flag alone is not worker settlement.
                let mut acknowledged = lease.clone();
                acknowledged.acknowledge_terminal(1_001);
                std::fs::write(&path, serde_json::to_vec(&acknowledged).unwrap()).unwrap();
                let denied = handle_select_worker(
                    &ctx,
                    source_fence_test_request(crate::history::observable_test_process_id()),
                    false,
                    None,
                )
                .await
                .unwrap();
                assert!(denied.worker.is_none());
                assert_eq!(
                    denied.reason,
                    SelectionReason::NoAdmissibleWorkers("active_project_exclusion=1".into())
                );

                settle_source_fence_test_lease(&path, &lease);
                let request =
                    source_fence_test_request(crate::history::observable_test_process_id());
                let (first, competing) = tokio::join!(
                    Box::pin(handle_select_worker(&ctx, request.clone(), false, None)),
                    Box::pin(handle_select_worker(&ctx, request, false, None)),
                );
                let responses = [first.unwrap(), competing.unwrap()];
                assert_eq!(
                    responses
                        .iter()
                        .filter(|response| response.worker.is_some())
                        .count(),
                    1,
                    "settlement must restore one admission without allowing two project owners"
                );
                let accepted = responses
                    .iter()
                    .find(|response| response.worker.is_some())
                    .unwrap();
                assert_eq!(accepted.reason, SelectionReason::Success);
                assert_eq!(accepted.worker.as_ref().unwrap().id.as_str(), "worker1");
                assert!(accepted.build_id.is_some());
                assert!(responses.iter().any(|response| {
                    response.reason
                        == SelectionReason::NoAdmissibleWorkers("active_project_exclusion=1".into())
                }));
                assert_eq!(ctx.history.active_builds().len(), 1);
                assert_eq!(worker.used_slots(), 2);
                if recycled {
                    assert!(wrapper.0.try_wait().unwrap().is_none());
                    assert_eq!(
                        owner_presence(wrapper.0.id(), Some(&birth)),
                        OwnerPresence::Live
                    );
                }
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn interrupted_execute_failed_cancellation_and_restart_keep_ownership_until_settlement() {
        use rch_common::job_identity::JobIdentity;
        use rch_common::process_identity::{ProcessObservation, observe_process};

        let _guard = test_guard!();
        let directory = tempfile::Builder::new()
            .prefix("rch-interrupted-admission-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let history_path = directory.path().join("history.jsonl");
        let lease_dir = directory.path().join("job-leases");
        std::fs::create_dir(&lease_dir).unwrap();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        set_test_build_disk(&pool, "worker1", 100.0).await;
        let mut ctx = make_test_context(pool);
        ctx.client_lease_dir = lease_dir.clone();
        replace_test_history(
            &mut ctx,
            BuildHistory::new(100).with_persistence(history_path.clone()),
        );
        let mut wrapper = LeaseWrapper::start();
        let ProcessObservation::Present(birth) = observe_process(wrapper.0.id()) else {
            panic!("test wrapper must have a native birth identity");
        };
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            wrapper.0.id(),
            None,
            None,
            1_000,
            false,
            true,
            "blake3:interrupted-restart".into(),
        );
        lease.process_birth = Some(birth);
        let selected = handle_select_worker_with_wrapper(
            &ctx,
            source_fence_test_request(wrapper.0.id()),
            false,
            None,
            Some(lease.identity.local_wrapper_id.clone()),
        )
        .await
        .unwrap();
        assert_eq!(selected.reason, SelectionReason::Success);
        let build_id = selected.build_id.unwrap();
        lease.admit(build_id, "worker1".into(), 1_000);
        lease.phase = "execute".into();
        lease.recovery = Some(serde_json::json!({
            "source_roots": ["/owned/interrupted-project"],
            "pair": null, "retire_root": null,
            "execution_started": true, "retired": false
        }));
        ctx.history
            .record_build_heartbeat(BuildHeartbeatRequest {
                build_id,
                worker_id: WorkerId::new("worker1"),
                hook_pid: Some(wrapper.0.id()),
                local_wrapper_id: Some(lease.identity.local_wrapper_id.clone()),
                // Interrupted metadata publication: cancellation cannot obtain
                // a worker kill receipt. This path deliberately makes no SSH call.
                remote_pgid_file: None,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: Some(1),
                progress_percent: None,
            })
            .unwrap();
        let path = lease_dir.join(format!("{}.json", lease.identity.local_wrapper_id));
        let bytes = serde_json::to_vec(&lease).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        wrapper.interrupt();

        for restart in [false, true] {
            if restart {
                let restored = BuildHistory::load_from_file(&history_path, 100).unwrap();
                let pool = WorkerPool::new();
                pool.add_worker(make_test_worker("worker1", 8)).await;
                set_test_build_disk(&pool, "worker1", 100.0).await;
                let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
                for active in restored.active_builds() {
                    worker.restore_slots(active.slots).unwrap();
                }
                ctx = make_test_context(pool);
                ctx.client_lease_dir = lease_dir.clone();
                replace_test_history(&mut ctx, restored);
            }
            let worker = ctx.pool.get(&WorkerId::new("worker1")).await.unwrap();
            let cancelled = handle_cancel_build(&ctx, build_id, true).await;
            assert_eq!(cancelled.status, "failed", "{cancelled:?}");
            assert_eq!(cancelled.slots_released, 0);
            assert!(ctx.history.active_build(build_id).is_some());
            assert!(!ctx.history.has_terminal_build(build_id));
            assert_eq!(worker.used_slots(), 2);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            let denied = handle_select_worker(
                &ctx,
                source_fence_test_request(crate::history::observable_test_process_id()),
                false,
                None,
            )
            .await
            .unwrap();
            assert!(denied.worker.is_none());
            assert_eq!(
                denied.reason,
                SelectionReason::NoAdmissibleWorkers("active_project_exclusion=1".into())
            );
        }

        // Source fences are a transient scheduling cache. Create this one
        // after restoring the active reservation, just as a failed completion
        // after restart does; no test assumes the cache itself is persisted.
        release_source_fence_test_build(&ctx, &lease).await;
        let worker = ctx.pool.get(&WorkerId::new("worker1")).await.unwrap();
        assert!(ctx.history.active_builds().is_empty());
        assert_eq!(worker.available_slots().await, 8);
        let denied = handle_select_worker(
            &ctx,
            source_fence_test_request(crate::history::observable_test_process_id()),
            false,
            None,
        )
        .await
        .unwrap();
        assert!(denied.worker.is_none());
        assert_eq!(
            denied.reason,
            SelectionReason::NoAdmissibleWorkers("active_project_exclusion=1".into())
        );
        settle_source_fence_test_lease(&path, &lease);
        let request = source_fence_test_request(crate::history::observable_test_process_id());
        // Source settlement restores the lane. The disk reading taken on
        // restart still predates the release of the previous build's budget.
        let stale = handle_select_worker(&ctx, request.clone(), false, None)
            .await
            .unwrap();
        assert!(stale.worker.is_none());
        assert_eq!(
            stale.reason,
            SelectionReason::NoAdmissibleWorkers("disk_headroom=1".into())
        );
        assert!(
            stale.diagnostics.unwrap().workers[0]
                .reason_codes
                .iter()
                .any(|code| code == "disk_headroom_stale")
        );
        assert!(ctx.history.active_builds().is_empty());
        assert_eq!(worker.used_slots(), 0);
        set_test_build_disk(&ctx.pool, "worker1", 100.0).await;
        let admitted = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        assert_eq!(admitted.reason, SelectionReason::Success);
        assert_eq!(admitted.worker.as_ref().unwrap().id.as_str(), "worker1");
        assert_ne!(admitted.build_id, Some(build_id));
        assert!(admitted.build_id.is_some());
        assert_eq!(worker.used_slots(), 2);
    }

    #[tokio::test]
    async fn test_handle_select_worker_routes_same_project_to_different_worker() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        pool.add_worker(make_test_worker("worker2", 8)).await;
        set_test_build_disk(&pool, "worker1", 100.0).await;
        set_test_build_disk(&pool, "worker2", 100.0).await;

        let ctx = make_test_context(pool);
        let first_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "shared-project".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("worker1")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(2001),
        };

        let first_response = handle_select_worker(&ctx, first_request, false, None)
            .await
            .unwrap();
        assert_eq!(first_response.reason, SelectionReason::Success);
        assert_eq!(
            first_response.worker.as_ref().map(|w| w.id.as_str()),
            Some("worker1")
        );

        let second_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "shared-project".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(2002),
        };

        let second_response = handle_select_worker(&ctx, second_request, false, None)
            .await
            .unwrap();
        assert_eq!(second_response.reason, SelectionReason::Success);
        assert_eq!(
            second_response.worker.as_ref().map(|w| w.id.as_str()),
            Some("worker2")
        );
    }

    #[tokio::test]
    async fn test_handle_select_worker_job_mode_burst_spreads_then_queues() {
        // bd-g7rpy: a job burst larger than the worker count spreads one shard
        // per worker (one-active-job-per-project-per-worker guard), then excess
        // shards QUEUE (AllWorkersBusy) instead of failing to local. The same
        // state for a compilation request still returns NoAdmissibleWorkers.
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        pool.add_worker(make_test_worker("worker2", 8)).await;
        set_test_build_disk(&pool, "worker1", 100.0).await;
        set_test_build_disk(&pool, "worker2", 100.0).await;

        let ctx = make_test_context(pool);
        let shard = |pid: u32, job_mode: bool| SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode,
            project: "burst-project".to_string(),
            command: Some("./run_shard.sh".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(pid),
        };

        let s1 = handle_select_worker(&ctx, shard(101, true), false, None)
            .await
            .unwrap();
        assert_eq!(s1.reason, SelectionReason::Success);

        let s2 = handle_select_worker(&ctx, shard(102, true), false, None)
            .await
            .unwrap();
        assert_eq!(s2.reason, SelectionReason::Success);
        // Spread: the guard forces shard 2 onto the OTHER worker.
        let w1 = s1.worker.as_ref().map(|w| w.id.as_str()).unwrap();
        let w2 = s2.worker.as_ref().map(|w| w.id.as_str()).unwrap();
        assert_ne!(w1, w2);

        let s3 = handle_select_worker(&ctx, shard(103, true), false, None)
            .await
            .unwrap();
        assert!(s3.worker.is_none());
        assert_eq!(s3.reason, SelectionReason::AllWorkersBusy);

        // Compilation request in the identical state: unchanged verdict.
        let compile = handle_select_worker(&ctx, shard(104, false), false, None)
            .await
            .unwrap();
        assert!(matches!(
            compile.reason,
            SelectionReason::NoAdmissibleWorkers(_)
        ));
    }
    #[tokio::test]
    async fn test_handle_select_worker_allows_different_projects_on_same_worker() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        set_test_build_disk(&pool, "worker1", 100.0).await;

        let ctx = make_test_context(pool);
        let first_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "project-a".to_string(),
            command: Some("cargo check".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(3001),
        };

        let first_response = handle_select_worker(&ctx, first_request, false, None)
            .await
            .unwrap();
        assert_eq!(first_response.reason, SelectionReason::Success);

        let second_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "project-b".to_string(),
            command: Some("cargo check".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(3002),
        };

        let second_response = handle_select_worker(&ctx, second_request, false, None)
            .await
            .unwrap();
        assert_eq!(second_response.reason, SelectionReason::Success);
        assert_eq!(
            second_response.worker.as_ref().map(|w| w.id.as_str()),
            Some("worker1")
        );
    }

    #[tokio::test]
    async fn test_handle_select_worker_preferred() {
        // An explicit `preferred_workers` request is an allow-set (d174384):
        // a requested worker that exists is selected over any other candidate,
        // and a requested worker absent from the pool is refused rather than
        // silently replaced by an unrelated worker.
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        pool.add_worker(make_test_worker("worker2", 8)).await;

        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("worker2")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        let worker = response.worker.unwrap();
        assert_eq!(worker.id.as_str(), "worker2");

        // A requested worker that is not in the pool never escapes the
        // allow-set: the selection refuses with NoMatchingWorkers instead of
        // handing back worker1.
        let absent_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "test-absent".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("no-such-worker")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let refusal = handle_select_worker(&ctx, absent_request, false, None)
            .await
            .unwrap();
        assert!(refusal.worker.is_none());
        assert_eq!(refusal.reason, SelectionReason::NoMatchingWorkers);
    }

    // =========================================================================
    // Reload API tests
    // =========================================================================

    #[test]
    fn test_parse_request_reload_requires_post() {
        let _guard = test_guard!();
        // Only POST should work for reload
        let result = parse_request("POST /reload");
        assert!(result.is_ok());
        assert!(
            matches!(result.unwrap(), ApiRequest::Reload),
            "expected reload request"
        );

        // GET should fail
        let result = parse_request("GET /reload");
        assert!(result.is_err());
    }

    // =========================================================================
    // format_wait_time tests
    // =========================================================================

    #[test]
    fn test_format_wait_time_seconds_only() {
        let _guard = test_guard!();
        assert_eq!(format_wait_time(0), "0s");
        assert_eq!(format_wait_time(1), "1s");
        assert_eq!(format_wait_time(30), "30s");
        assert_eq!(format_wait_time(59), "59s");
    }

    #[test]
    fn test_format_wait_time_minutes() {
        let _guard = test_guard!();
        assert_eq!(format_wait_time(60), "1m");
        assert_eq!(format_wait_time(61), "1m 1s");
        assert_eq!(format_wait_time(90), "1m 30s");
        assert_eq!(format_wait_time(120), "2m");
        assert_eq!(format_wait_time(3599), "59m 59s");
    }

    #[test]
    fn test_format_wait_time_hours() {
        let _guard = test_guard!();
        assert_eq!(format_wait_time(3600), "1h");
        assert_eq!(format_wait_time(3660), "1h 1m");
        assert_eq!(format_wait_time(7200), "2h");
        assert_eq!(format_wait_time(7260), "2h 1m");
        assert_eq!(format_wait_time(9000), "2h 30m");
    }

    // =========================================================================
    // Response type serialization tests
    // =========================================================================

    #[test]
    fn test_daemon_status_info_serialization() {
        let _guard = test_guard!();
        let info = DaemonStatusInfo {
            pid: 1234,
            uptime_secs: 3600,
            version: "1.0.0".to_string(),
            socket_path: "/tmp/test.sock".to_string(),
            started_at: "2025-01-01T00:00:00Z".to_string(),
            workers_total: 4,
            workers_healthy: 3,
            slots_total: 32,
            slots_available: 24,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"pid\":1234"));
        assert!(json.contains("\"uptime_secs\":3600"));
        assert!(json.contains("\"workers_total\":4"));
    }

    #[test]
    fn test_worker_status_info_serialization() {
        let _guard = test_guard!();
        let info = WorkerStatusInfo {
            source_topology_mismatches: Vec::new(),
            id: "worker1".to_string(),
            host: "localhost".to_string(),
            user: "user".to_string(),
            status: "healthy".to_string(),
            circuit_state: "closed".to_string(),
            used_slots: 2,
            total_slots: 8,
            speed_score: 95.5,
            latency_ms: Some(14),
            probe_times: Default::default(),
            last_error: None,
            consecutive_failures: 0,
            recovery_in_secs: None,
            failure_history: vec![true, true, true],
            pressure_state: "healthy".to_string(),
            pressure_confidence: "high".to_string(),
            pressure_reason_code: "pressure_healthy".to_string(),
            pressure_policy_rule: "all_pressure_rules_within_threshold".to_string(),
            pressure_disk_free_gb: Some(42.0),
            pressure_disk_total_gb: Some(128.0),
            pressure_disk_free_ratio: Some(0.328),
            pressure_build_disk_free_gb: None,
            pressure_build_disk_total_gb: None,
            pressure_disk_io_util_pct: Some(18.0),
            pressure_memory_pressure: Some(44.0),
            pressure_telemetry_age_secs: Some(7),
            pressure_telemetry_fresh: true,
            bypass: None,
            admin_disable: None,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"id\":\"worker1\""));
        assert!(json.contains("\"used_slots\":2"));
        assert!(json.contains("\"speed_score\":95.5"));
    }

    #[test]
    fn test_health_response_serialization() {
        let _guard = test_guard!();
        let response = HealthResponse {
            status: "healthy".to_string(),
            version: "1.0.0".to_string(),
            uptime_seconds: 3600,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"healthy\""));
        assert!(json.contains("\"version\":\"1.0.0\""));
    }

    #[test]
    fn test_ready_response_serialization_ready() {
        let _guard = test_guard!();
        let admission = RestartAdmissionResponse {
            success: true,
            status: "open".into(),
            daemon_incarnation: "test".into(),
            ..Default::default()
        };
        let response = PoolReadiness::observe(&admission, 1, 2, maintenance_wall_ms());
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"ready\""));
        assert!(json.contains("\"workers_available\":true"));
        // reason should be skipped when None
        assert!(!json.contains("reason"));
    }

    #[test]
    fn test_ready_response_serialization_not_ready() {
        let _guard = test_guard!();
        let admission = RestartAdmissionResponse {
            success: true,
            status: "open".into(),
            daemon_incarnation: "test".into(),
            ..Default::default()
        };
        let response = PoolReadiness::observe(&admission, 0, 0, maintenance_wall_ms());
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"not_ready\""));
        assert!(json.contains("\"reason\":\"no_workers_available\""));
    }

    #[test]
    fn test_active_build_serialization() {
        let _guard = test_guard!();
        let build = ActiveBuild {
            id: 30_071_436_022_382_747,
            id_text: "30071436022382747".to_string(),
            project_id: "my-project".to_string(),
            worker_id: "worker1".to_string(),
            command: "cargo build".to_string(),
            started_at: "2025-01-01T00:00:00Z".to_string(),
            last_heartbeat_at: "2025-01-01T00:00:03Z".to_string(),
            heartbeat_age_secs: 2,
            last_progress_at: "2025-01-01T00:00:02Z".to_string(),
            progress_age_secs: 3,
            heartbeat_phase: "execute".to_string(),
            heartbeat_detail: Some("Compiling crates".to_string()),
            heartbeat_counter: 9,
            heartbeat_percent: Some(42.0),
            slots: 4,
            detector_hook_alive: false,
            detector_heartbeat_stale: true,
            detector_progress_stale: true,
            detector_confidence: 0.91,
            detector_build_age_secs: 120,
            detector_slots_owned: 4,
            detector_last_evaluated_at: Some("2025-01-01T00:00:04Z".to_string()),
        };
        let json = serde_json::to_string(&build).unwrap();
        // This real-world build ID cannot survive a JavaScript JSON number.
        // Preserve the numeric contract and an exact actionable identifier.
        assert!(json.contains("\"id\":30071436022382747"));
        assert!(json.contains("\"id_text\":\"30071436022382747\""));
        assert!(json.contains("\"project_id\":\"my-project\""));
        assert!(json.contains("\"command\":\"cargo build\""));
        assert!(json.contains("\"heartbeat_phase\":\"execute\""));
        assert!(json.contains("\"heartbeat_counter\":9"));
        assert!(json.contains("\"detector_confidence\":0.91"));
    }

    #[test]
    fn test_queued_build_serialization() {
        let _guard = test_guard!();
        let build = QueuedBuild {
            id: (1_u64 << 63) + 1,
            id_text: "9223372036854775809".to_string(),
            project_id: "test".to_string(),
            command: "cargo test".to_string(),
            queued_at: "2025-01-01T00:00:00Z".to_string(),
            position: 1,
            slots_needed: 4,
            estimated_start: Some("2025-01-01T00:01:00Z".to_string()),
            wait_time: "1m 30s".to_string(),
        };
        let json = serde_json::to_string(&build).unwrap();
        assert!(json.contains("\"id\":9223372036854775809"));
        assert!(json.contains("\"id_text\":\"9223372036854775809\""));
        assert!(json.contains("\"position\":1"));
        assert!(json.contains("\"slots_needed\":4"));
        assert!(json.contains("\"wait_time\":\"1m 30s\""));
    }

    #[test]
    fn test_issue_serialization() {
        let _guard = test_guard!();
        let issue = Issue {
            severity: "warning".to_string(),
            summary: "Worker w1 is unreachable".to_string(),
            remediation: Some("rch doctor".to_string()),
            worker_id: None,
        };
        let json = serde_json::to_string(&issue).unwrap();
        assert!(json.contains("\"severity\":\"warning\""));
        assert!(json.contains("\"remediation\":\"rch doctor\""));
        // Daemon-level issues keep their pre-existing wire shape.
        assert!(!json.contains("worker_id"));

        let worker_scoped = Issue {
            worker_id: Some("w1".to_string()),
            ..issue
        };
        let json = serde_json::to_string(&worker_scoped).unwrap();
        assert!(json.contains("\"worker_id\":\"w1\""));
    }

    #[test]
    fn test_cancel_build_response_serialization() {
        let _guard = test_guard!();
        let response = CancelBuildResponse {
            status: "cancelled".to_string(),
            build_id: 123,
            worker_id: Some("worker1".to_string()),
            project_id: Some("test".to_string()),
            message: Some("Build cancelled".to_string()),
            slots_released: 4,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"build_id\":123"));
        assert!(json.contains("\"slots_released\":4"));
    }

    #[test]
    fn test_cancel_all_builds_response_serialization() {
        let _guard = test_guard!();
        let response = CancelAllBuildsResponse {
            status: "ok".to_string(),
            cancelled_count: 2,
            cancelled: vec![CancelledBuildInfo {
                build_id: 1,
                worker_id: "w1".to_string(),
                project_id: "p1".to_string(),
                slots_released: 4,
            }],
            message: None,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"cancelled_count\":2"));
    }

    #[test]
    fn test_worker_state_response_serialization() {
        let _guard = test_guard!();
        let response = WorkerStateResponse {
            status: "ok".to_string(),
            worker_id: "worker1".to_string(),
            action: "drain".to_string(),
            new_status: Some("draining".to_string()),
            reason: None,
            message: Some("Worker draining started".to_string()),
            active_slots: Some(4),
            expires_unix_ms: None,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"action\":\"drain\""));
        assert!(json.contains("\"new_status\":\"draining\""));
    }

    #[test]
    fn test_speedscore_view_serialization() {
        let _guard = test_guard!();
        let view = SpeedScoreView {
            total: 85.5,
            cpu_score: 90.0,
            memory_score: 80.0,
            disk_score: 85.0,
            network_score: 88.0,
            compilation_score: 82.0,
            measured_at: "2025-01-01T00:00:00Z".to_string(),
            version: 1,
        };
        let json = serde_json::to_string(&view).unwrap();
        assert!(json.contains("\"total\":85.5"));
        assert!(json.contains("\"cpu_score\":90"));
    }

    #[test]
    fn test_speedscore_response_serialization() {
        let _guard = test_guard!();
        let response = SpeedScoreResponse {
            worker_id: "worker1".to_string(),
            speedscore: None,
            message: Some("No speedscore available".to_string()),
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"worker_id\":\"worker1\""));
    }

    #[test]
    fn test_pagination_info_serialization() {
        let _guard = test_guard!();
        let info = PaginationInfo {
            total: 100,
            offset: 10,
            limit: 20,
            has_more: true,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"total\":100"));
        assert!(json.contains("\"has_more\":true"));
    }

    #[test]
    fn test_benchmark_trigger_response_serialization() {
        let _guard = test_guard!();
        let response = BenchmarkTriggerResponse {
            status: "queued".to_string(),
            worker_id: "worker1".to_string(),
            request_id: "abc-123".to_string(),
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"queued\""));
        assert!(json.contains("\"request_id\":\"abc-123\""));
    }

    // =========================================================================
    // API request parsing tests (additional endpoints)
    // =========================================================================

    #[test]
    fn test_parse_request_health() {
        let _guard = test_guard!();
        let req = parse_request("GET /health").unwrap();
        assert!(matches!(req, ApiRequest::Health));
    }

    #[test]
    fn test_parse_request_ready() {
        let _guard = test_guard!();
        let req = parse_request("GET /ready").unwrap();
        assert!(matches!(req, ApiRequest::Ready));
    }

    #[test]
    fn test_parse_request_metrics() {
        let _guard = test_guard!();
        let req = parse_request("GET /metrics").unwrap();
        assert!(matches!(req, ApiRequest::Metrics));
    }

    #[test]
    fn test_parse_request_budget() {
        let _guard = test_guard!();
        let req = parse_request("GET /budget").unwrap();
        assert!(matches!(req, ApiRequest::Budget));
    }

    #[test]
    fn test_parse_request_shutdown() {
        let _guard = test_guard!();
        assert!(parse_request("POST /shutdown").is_err());
        let query = format!(
            "daemon_incarnation={}&token={}",
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let req = parse_request(&format!("POST /shutdown?{query}")).unwrap();
        assert!(matches!(req, ApiRequest::Shutdown { force: false, .. }));
        let req = parse_request(&format!("POST /shutdown?{query}&force=true")).unwrap();
        assert!(matches!(req, ApiRequest::Shutdown { force: true, .. }));
    }

    #[test]
    fn test_parse_request_restart_admission_routes() {
        let _guard = test_guard!();
        let query = format!(
            "daemon_incarnation={}&token={}",
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let owner_record = "6a5a0649-d23a-4d74-b542-85f5e69de721:42";
        assert!(parse_request("POST /restart-admission").is_err());
        assert!(parse_request("POST /restart-admission/release").is_err());
        assert!(parse_request(&format!("POST /restart-admission?{query}")).is_err());
        assert!(matches!(
            parse_request(&format!(
                "POST /restart-admission?{query}&owner_identity={owner_record}"
            ))
            .unwrap(),
            ApiRequest::RestartAdmission {
                action: MaintenanceAction::Acquire { owner_identity, .. },
                ..
            } if owner_identity.to_record().as_deref() == Some(owner_record)
        ));
        assert!(matches!(
            parse_request(&format!("POST /restart-admission/release?{query}")).unwrap(),
            ApiRequest::RestartAdmission {
                action: MaintenanceAction::Release,
                ..
            }
        ));
        assert!(matches!(
            parse_request(&format!("POST /restart-admission/renew?{query}")).unwrap(),
            ApiRequest::RestartAdmission {
                action: MaintenanceAction::Renew,
                ..
            }
        ));
        assert!(matches!(
            parse_request(&format!("POST /restart-admission/recover?{query}")).unwrap(),
            ApiRequest::RestartAdmission {
                action: MaintenanceAction::Recover,
                ..
            }
        ));
        assert!(matches!(
            parse_request("GET /restart-admission").unwrap(),
            ApiRequest::RestartAdmissionStatus
        ));
        assert!(
            parse_request(&format!(
                "POST /restart-admission?{query}&token={}",
                Uuid::new_v4()
            ))
            .is_err()
        );
        assert!(parse_request("POST /restart-admission?daemon_incarnation=bad&token=bad").is_err());
        for record in [
            "",
            "unknown",
            "6a5a0649-d23a-4d74-b542-85f5e69de721:042",
            "6a5a0649-d23a-4d74-b542-85f5e69de721:darwin:100:1000000",
        ] {
            assert!(
                parse_request(&format!(
                    "POST /restart-admission?{query}&owner_identity={record}"
                ))
                .is_err()
            );
        }
        assert!(
            parse_request(&format!(
                "POST /restart-admission?{query}&owner_identity={owner_record}&owner_identity={owner_record}"
            ))
            .is_err()
        );
        for endpoint in [
            "/shutdown",
            "/restart-admission/renew",
            "/restart-admission/release",
            "/restart-admission/recover",
        ] {
            assert!(
                parse_request(&format!(
                    "POST {endpoint}?{query}&owner_identity={owner_record}"
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn test_parse_request_cancel_build() {
        let _guard = test_guard!();
        let req = parse_request("POST /builds/123/cancel").unwrap();
        match req {
            ApiRequest::CancelBuild {
                build_id, force, ..
            } => {
                assert_eq!(build_id, 123);
                assert!(!force);
            }
            _ => assert!(false, "expected cancel build request"),
        }

        let req = parse_request("POST /builds/456/cancel?force=true").unwrap();
        match req {
            ApiRequest::CancelBuild {
                build_id, force, ..
            } => {
                assert_eq!(build_id, 456);
                assert!(force);
            }
            _ => assert!(false, "expected cancel build request with force"),
        }
    }

    #[test]
    fn parse_forget_preserves_optional_wrapper_identity() {
        for (request, expected) in [
            ("POST /builds/42/forget", None),
            (
                "POST /builds/42/forget?local_wrapper_id=owner%26one",
                Some("owner&one"),
            ),
        ] {
            match parse_request(request).unwrap() {
                ApiRequest::ForgetBuild {
                    build_id,
                    local_wrapper_id,
                } => {
                    assert_eq!(build_id, 42);
                    assert_eq!(local_wrapper_id.as_deref(), expected);
                }
                request => panic!("wrong forget route: {request:?}"),
            }
        }
        for request in [
            "POST /builds/42/forget?local_wrapper_id",
            "POST /builds/42/forget?local_wrapper_id=",
            "POST /builds/42/forget?local_wrapper_id=owner&local_wrapper_id=other",
        ] {
            assert!(parse_request(request).is_err());
        }
    }

    #[tokio::test]
    async fn forget_rejects_another_wrappers_build_before_requesting_cancellation() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool.clone());
        let wrapper = rch_common::job_identity::JobIdentity::new_local().local_wrapper_id;
        let build = ctx.history.start_active_build_with_wrapper(
            "project".into(),
            "worker1".into(),
            "cargo test".into(),
            std::process::id(),
            Some(wrapper.clone()),
            2,
            rch_common::BuildLocation::Remote,
        );
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        worker.restore_slots(2).unwrap();
        let other_wrapper = rch_common::job_identity::JobIdentity::new_local().local_wrapper_id;
        for (requested, expected_status) in [(&other_wrapper, "error"), (&wrapper, "refused")] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let (shutdown, _) = tokio::sync::mpsc::channel(1);
            let handler = tokio::spawn(handle_connection(server, ctx.clone(), shutdown));
            client
                .write_all(
                    format!(
                        "POST /builds/{}/forget?local_wrapper_id={requested}\n",
                        build.id,
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut response))
                .await
                .expect("forget identity response must not wait on a worker")
                .unwrap();
            handler.await.unwrap().unwrap();
            let body: serde_json::Value =
                serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["status"], expected_status, "{body}");
            assert_eq!(body["slots_released"], 0);
            assert_eq!(worker.used_slots(), 2);
            assert_eq!(
                ctx.history
                    .active_build(build.id)
                    .unwrap()
                    .local_wrapper_id
                    .as_deref(),
                Some(wrapper.as_str()),
            );
            assert!(!ctx.history.has_terminal_build(build.id));
        }
    }

    #[test]
    fn process_observation_request_requires_exact_build_identity() {
        match parse_request(
            "POST /workers/worker%2Fone/process-observation-failure?build_id=42&local_wrapper_id=owner%26one",
        )
        .unwrap()
        {
            ApiRequest::WorkerProcessObservationFailure {
                worker_id,
                build_id,
                local_wrapper_id,
            } => {
                assert_eq!(worker_id.as_str(), "worker/one");
                assert_eq!(build_id, 42);
                assert_eq!(local_wrapper_id.as_deref(), Some("owner&one"));
            }
            other => panic!("wrong report route: {other:?}"),
        }
        for request in [
            "GET /workers/w/process-observation-failure?build_id=42",
            "POST /workers/w/process-observation-failure",
            "POST /workers/w/process-observation-failure?build_id=no",
            "POST /workers/w/process-observation-failure?build_id=42&build_id=43",
            "POST /workers/w/process-observation-failure?build_id=42&local_wrapper_id=",
            "POST /workers/w/process-observation-failure?build_id=42&slots=1",
        ] {
            assert!(parse_request(request).is_err(), "{request}");
        }
    }

    async fn process_observation_fixture() -> (
        tempfile::TempDir,
        DaemonContext,
        Arc<crate::workers::WorkerState>,
        u64,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        let mut ctx = make_test_context(pool);
        replace_test_history(
            &mut ctx,
            BuildHistory::new(100).with_persistence(directory.path().join("history.jsonl")),
        );
        ctx.bypass_store = Some(Arc::new(tokio::sync::Mutex::new(
            BypassRecordStore::with_path(directory.path().join("bypass.json")),
        )));
        let build = ctx
            .history
            .try_start_active_build_with_waiter(
                "process-owner".into(),
                "worker1".into(),
                "cargo test".into(),
                0,
                Some("owner1".into()),
                2,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        assert!(worker.reserve_slots(2).await);
        (directory, ctx, worker, build.id)
    }

    #[test]
    fn runtime_execution_report_requires_one_unambiguous_owner() {
        let request = parse_request(
            "POST /workers/worker%2Fone/runtime-execution-failure?build_id=42&local_wrapper_id=owner%26one",
        )
        .unwrap();
        let ApiRequest::WorkerRuntimeExecutionFailure {
            worker_id,
            build_id,
            local_wrapper_id,
        } = request
        else {
            panic!("runtime execution report expected");
        };
        assert_eq!(worker_id.as_str(), "worker/one");
        assert_eq!(build_id, 42);
        assert_eq!(local_wrapper_id.as_deref(), Some("owner&one"));
        for request in [
            "GET /workers/w/runtime-execution-failure?build_id=42",
            "POST /workers/w/runtime-execution-failure",
            "POST /workers/w/runtime-execution-failure?build_id=0",
            "POST /workers/w/runtime-execution-failure?build_id=no",
            "POST /workers/w/runtime-execution-failure?build_id=42&build_id=43",
            "POST /workers/w/runtime-execution-failure?build_id=42&local_wrapper_id=",
            "POST /workers/w/runtime-execution-failure?build_id=42&local_wrapper_id=a&local_wrapper_id=b",
            "POST /workers/w/runtime-execution-failure?build_id=42&slots=1",
            "POST /workers/w/runtime-execution-failure?build_id=42&reason=AVX2",
        ] {
            assert!(parse_request(request).is_err(), "{request}");
        }
    }

    #[tokio::test]
    async fn runtime_execution_report_survives_release_without_administrative_disable() {
        let (directory, mut ctx, worker, build_id) = process_observation_fixture().await;
        let admin_path = directory.path().join("admin.json");
        ctx.admin_disable_store = Some(Arc::new(tokio::sync::Mutex::new(
            rch_common::bypass_record::AdminDisableStore::with_path(&admin_path),
        )));
        let id = WorkerId::new("worker1");
        for _ in 0..2 {
            handle_runtime_execution_failure(&ctx, &id, build_id, Some("owner1"))
                .await
                .unwrap();
        }
        let before = BypassRecordStore::load(directory.path().join("bypass.json"))
            .get("worker1")
            .cloned()
            .unwrap();
        assert_eq!(
            before.failure_class,
            rch_common::BypassFailureClass::RuntimeExecution
        );
        assert_eq!(before.consecutive_failures, 1, "reports are idempotent");
        assert_eq!(
            before
                .details
                .get("runtime_execution_required")
                .map(String::as_str),
            Some("rust_compile_run_v1")
        );
        assert!(before.last_diagnostic.contains("cause unverified"));
        assert!(ctx.history.active_build(build_id).is_some());
        assert!(!ctx.history.has_terminal_build(build_id));
        assert_eq!(worker.used_slots(), 2);
        assert!(!worker.reserve_slots(1).await);
        assert_eq!(
            worker.lifecycle().await.admin,
            crate::workers::AdminIntent::Active
        );
        assert!(!admin_path.exists());

        let ApiRequest::ReleaseWorker(request) = parse_request(&format!(
            "POST /release-worker?worker=worker1&build_id={build_id}&local_wrapper_id=owner1&exit_code=132&worker_fault=1"
        ))
        .unwrap()
        else {
            panic!("release request expected");
        };
        handle_release_worker(&ctx, (*request).clone())
            .await
            .unwrap();
        handle_release_worker(&ctx, *request).await.unwrap();
        assert_eq!(worker.used_slots(), 0);
        assert!(ctx.history.has_terminal_build(build_id));
        assert!(ctx.history.active_build(build_id).is_none());
        worker.record_success().await;
        worker.apply_health_status(WorkerStatus::Healthy).await;
        assert!(!worker.reserve_slots(1).await);
        assert!(!handle_ready(&ctx).await.workers_available);
        let after = BypassRecordStore::load(directory.path().join("bypass.json"))
            .get("worker1")
            .cloned()
            .unwrap();
        assert_eq!(after.details, before.details);
        assert_eq!(after.consecutive_failures, 1);
        assert!(
            handle_runtime_execution_failure(&ctx, &id, build_id, Some("owner1"))
                .await
                .is_err(),
            "completed ownership cannot submit a new quarantine"
        );
        assert!(!admin_path.exists());
    }

    #[tokio::test]
    async fn runtime_execution_report_rejects_wrong_owner_and_replaced_endpoint() {
        for change in ["wrapper", "missing_wrapper", "worker", "retarget", "aba"] {
            let (_directory, ctx, worker, build_id) = process_observation_fixture().await;
            let original = worker.config.read().await.clone();
            if matches!(change, "retarget" | "aba") {
                let mut replacement = original.clone();
                replacement.host = "replacement.example".into();
                worker.update_config(replacement).await;
                if change == "aba" {
                    worker.update_config(original).await;
                }
            }
            let id = WorkerId::new(if change == "worker" {
                "worker2"
            } else {
                "worker1"
            });
            let wrapper = match change {
                "wrapper" => Some("owner2"),
                "missing_wrapper" => None,
                _ => Some("owner1"),
            };
            assert!(
                handle_runtime_execution_failure(&ctx, &id, build_id, wrapper)
                    .await
                    .is_err(),
                "{change}"
            );
            assert!(
                ctx.bypass_store
                    .as_ref()
                    .unwrap()
                    .lock()
                    .await
                    .all()
                    .is_empty()
            );
            assert_eq!(worker.used_slots(), 2);
            assert!(ctx.history.active_build(build_id).is_some());
            assert_ne!(
                worker.eligibility().await,
                crate::workers::EligibilityState::TemporaryBypass
            );
        }
    }

    #[tokio::test]
    async fn runtime_execution_persistence_failure_retains_quarantine_and_owner() {
        let (directory, ctx, worker, build_id) = process_observation_fixture().await;
        let path = directory.path().join("bypass.json");
        std::fs::create_dir(&path).unwrap();
        assert!(
            handle_runtime_execution_failure(
                &ctx,
                &WorkerId::new("worker1"),
                build_id,
                Some("owner1")
            )
            .await
            .is_err()
        );
        assert!(!worker.lifecycle().await.is_schedulable());
        assert_eq!(worker.used_slots(), 2);
        assert!(ctx.history.active_build(build_id).is_some());
        std::fs::rename(&path, directory.path().join("preserved-obstacle")).unwrap();
        handle_runtime_execution_failure(&ctx, &WorkerId::new("worker1"), build_id, Some("owner1"))
            .await
            .unwrap();
        assert_eq!(
            BypassRecordStore::load(path)
                .get("worker1")
                .unwrap()
                .consecutive_failures,
            1
        );
        assert_eq!(worker.used_slots(), 2);
    }

    #[tokio::test]
    async fn runtime_execution_report_never_changes_human_or_legacy_disable_intent() {
        for reason in [
            "operator maintenance",
            "cpu-capability-fault (build-script SIGILL) — likely missing ISA (e.g. AVX2)",
        ] {
            let (directory, mut ctx, worker, build_id) = process_observation_fixture().await;
            let path = directory.path().join("admin.json");
            ctx.admin_disable_store = Some(Arc::new(tokio::sync::Mutex::new(
                rch_common::bypass_record::AdminDisableStore::with_path(&path),
            )));
            let id = WorkerId::new("worker1");
            assert_eq!(
                handle_worker_disable(&ctx, &id, Some(reason.into()), false, None)
                    .await
                    .status,
                "ok"
            );
            let before = std::fs::read(&path).unwrap();
            handle_runtime_execution_failure(&ctx, &id, build_id, Some("owner1"))
                .await
                .unwrap();
            assert_eq!(
                worker.lifecycle().await.admin,
                crate::workers::AdminIntent::Disabled
            );
            assert_eq!(worker.status().await, WorkerStatus::Disabled);
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert_eq!(worker.used_slots(), 2);
        }
    }

    #[tokio::test]
    async fn process_observation_report_quarantines_without_releasing_or_completing() {
        let (directory, ctx, worker, build_id) = process_observation_fixture().await;
        let id = WorkerId::new("worker1");
        for _ in 0..2 {
            handle_process_observation_failure(&ctx, &id, build_id, Some("owner1"))
                .await
                .unwrap();
        }
        assert!(ctx.history.active_build(build_id).is_some());
        assert!(!ctx.history.has_terminal_build(build_id));
        assert_eq!(worker.used_slots(), 2);
        assert!(!worker.reserve_slots(1).await);
        assert_eq!(
            worker.lifecycle().await.admin,
            crate::workers::AdminIntent::Active
        );
        assert_eq!(worker.status().await, WorkerStatus::Unreachable);
        let record = ctx
            .bypass_store
            .as_ref()
            .unwrap()
            .lock()
            .await
            .get("worker1")
            .cloned()
            .unwrap();
        assert_eq!(
            record.failure_class,
            rch_common::BypassFailureClass::ProcessObservation
        );
        assert_eq!(record.consecutive_failures, 1);
        assert!(!record.local_fallback_allowed);
        assert_eq!(
            BypassRecordStore::load(directory.path().join("bypass.json")).get("worker1"),
            Some(&record)
        );
        assert!(
            BuildHistory::load_from_file(&directory.path().join("history.jsonl"), 100)
                .unwrap()
                .active_build(build_id)
                .is_some()
        );
    }

    #[tokio::test]
    async fn process_observation_bypass_survives_safe_unstarted_release() {
        let (directory, ctx, worker, build_id) = process_observation_fixture().await;
        assert!(
            !ctx.history
                .active_build(build_id)
                .unwrap()
                .remote_command_started()
        );
        handle_process_observation_failure(
            &ctx,
            &WorkerId::new("worker1"),
            build_id,
            Some("owner1"),
        )
        .await
        .unwrap();
        let before = BypassRecordStore::load(directory.path().join("bypass.json"))
            .get("worker1")
            .cloned()
            .unwrap();
        let ApiRequest::ReleaseWorker(request) = parse_request(&format!(
            "POST /release-worker?worker=worker1&build_id={build_id}&local_wrapper_id=owner1&exit_code=125"
        ))
        .unwrap()
        else {
            panic!("release request expected")
        };
        handle_release_worker(&ctx, (*request).clone())
            .await
            .unwrap();
        let settled = BypassRecordStore::load(directory.path().join("bypass.json"))
            .get("worker1")
            .cloned()
            .unwrap();
        // Settlement makes a recovery probe due. Only that probe can
        // supply evidence toward clearing the worker's quarantine.
        assert!(settled.probe_due(u64::try_from(Utc::now().timestamp_millis()).unwrap()));
        assert!(settled.next_probe_unix_ms <= before.next_probe_unix_ms);
        assert_eq!(
            settled,
            BypassRecord {
                next_probe_unix_ms: settled.next_probe_unix_ms,
                ..before
            }
        );
        handle_release_worker(&ctx, *request).await.unwrap();
        assert_eq!(worker.used_slots(), 0);
        assert!(ctx.history.active_build(build_id).is_none());
        assert!(ctx.history.has_terminal_build(build_id));
        worker.record_success().await;
        worker.apply_health_status(WorkerStatus::Healthy).await;
        assert_eq!(worker.status().await, WorkerStatus::Unreachable);
        assert!(!worker.reserve_slots(1).await);
        assert!(!handle_ready(&ctx).await.workers_available);
        assert_eq!(
            BypassRecordStore::load(directory.path().join("bypass.json")).get("worker1"),
            Some(&settled),
            "duplicate release and heartbeat must preserve the pending recovery probe"
        );
    }

    #[tokio::test]
    async fn process_observation_report_rejects_wrong_owner_and_replaced_endpoint() {
        for change in ["wrapper", "worker", "retarget", "aba"] {
            let (_directory, ctx, worker, build_id) = process_observation_fixture().await;
            let original = worker.config.read().await.clone();
            if matches!(change, "retarget" | "aba") {
                let mut replacement = original.clone();
                replacement.host = "replacement.example".into();
                worker.update_config(replacement).await;
                if change == "aba" {
                    worker.update_config(original).await;
                }
            }
            let id = WorkerId::new(if change == "worker" {
                "worker2"
            } else {
                "worker1"
            });
            let wrapper = if change == "wrapper" {
                "owner2"
            } else {
                "owner1"
            };
            assert!(
                handle_process_observation_failure(&ctx, &id, build_id, Some(wrapper))
                    .await
                    .is_err(),
                "{change}"
            );
            assert!(
                !ctx.bypass_store
                    .as_ref()
                    .unwrap()
                    .lock()
                    .await
                    .contains("worker1")
            );
            assert_eq!(worker.used_slots(), 2);
            assert!(ctx.history.active_build(build_id).is_some());
            assert!(!matches!(
                worker.eligibility().await,
                crate::workers::EligibilityState::TemporaryBypass
            ));
        }
    }

    #[tokio::test]
    async fn process_observation_persistence_failure_excludes_but_never_acknowledges() {
        let (directory, ctx, worker, build_id) = process_observation_fixture().await;
        std::fs::create_dir(directory.path().join("bypass.json")).unwrap();
        assert!(
            handle_process_observation_failure(
                &ctx,
                &WorkerId::new("worker1"),
                build_id,
                Some("owner1")
            )
            .await
            .is_err()
        );
        assert!(!worker.lifecycle().await.is_schedulable());
        assert_eq!(worker.used_slots(), 2);
        assert!(ctx.history.active_build(build_id).is_some());
        std::fs::rename(
            directory.path().join("bypass.json"),
            directory.path().join("preserved-obstacle"),
        )
        .unwrap();
        handle_process_observation_failure(
            &ctx,
            &WorkerId::new("worker1"),
            build_id,
            Some("owner1"),
        )
        .await
        .unwrap();
        assert!(BypassRecordStore::load(directory.path().join("bypass.json")).contains("worker1"));
        assert_eq!(worker.used_slots(), 2);
    }

    #[tokio::test]
    async fn process_observation_report_does_not_require_posix_recovery_on_windows() {
        let (_directory, ctx, worker, original_build) = process_observation_fixture().await;
        let mut config = worker.config.read().await.clone();
        config.tags.push("os:windows".into());
        worker.update_config(config).await;
        let build = ctx
            .history
            .try_start_active_build_with_waiter(
                "windows-project".into(),
                "worker1".into(),
                "cargo test".into(),
                0,
                Some("windows-owner".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        let error = handle_process_observation_failure(
            &ctx,
            &WorkerId::new("worker1"),
            build.id,
            Some("windows-owner"),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("Windows worker"));
        assert!(
            !ctx.bypass_store
                .as_ref()
                .unwrap()
                .lock()
                .await
                .contains("worker1")
        );
        assert!(ctx.history.active_build(original_build).is_some());
        assert!(ctx.history.active_build(build.id).is_some());
    }

    #[test]
    fn test_parse_request_cancel_all_builds() {
        let _guard = test_guard!();
        let req = parse_request("POST /builds/cancel-all").unwrap();
        match req {
            ApiRequest::CancelAllBuilds { force } => {
                assert!(!force);
            }
            _ => assert!(false, "expected cancel all builds request"),
        }

        let req = parse_request("POST /builds/cancel-all?force=true").unwrap();
        match req {
            ApiRequest::CancelAllBuilds { force } => {
                assert!(force);
            }
            _ => assert!(false, "expected cancel all builds with force"),
        }
    }

    #[test]
    fn test_parse_request_worker_drain() {
        let _guard = test_guard!();
        let req = parse_request("POST /workers/css/drain").unwrap();
        match req {
            ApiRequest::WorkerDrain { worker_id } => {
                assert_eq!(worker_id.as_str(), "css");
            }
            _ => assert!(false, "expected worker drain request"),
        }
    }

    #[test]
    fn test_parse_request_worker_enable() {
        let _guard = test_guard!();
        let req = parse_request("POST /workers/css/enable").unwrap();
        match req {
            ApiRequest::WorkerEnable { worker_id } => {
                assert_eq!(worker_id.as_str(), "css");
            }
            _ => assert!(false, "expected worker enable request"),
        }
    }

    #[test]
    fn test_parse_request_worker_disable() {
        let _guard = test_guard!();
        let req = parse_request("POST /workers/css/disable").unwrap();
        match req {
            ApiRequest::WorkerDisable {
                worker_id,
                reason,
                drain_first,
                for_secs,
            } => {
                assert_eq!(worker_id.as_str(), "css");
                assert!(reason.is_none());
                assert!(!drain_first);
                assert_eq!(for_secs, None);
            }
            _ => assert!(false, "expected worker disable request"),
        }

        let req = parse_request("POST /workers/css/disable?reason=maintenance&drain=true").unwrap();
        match req {
            ApiRequest::WorkerDisable {
                worker_id,
                reason,
                drain_first,
                for_secs,
            } => {
                assert_eq!(worker_id.as_str(), "css");
                assert_eq!(reason, Some("maintenance".to_string()));
                assert!(drain_first);
                assert_eq!(for_secs, None);
            }
            _ => assert!(false, "expected worker disable request with options"),
        }
    }

    #[test]
    fn timed_worker_disable_request_requires_one_positive_integer_duration() {
        let request =
            parse_request("POST /workers/css/disable?reason=maintenance&drain=true&for_secs=3600")
                .unwrap();
        assert!(matches!(
            request,
            ApiRequest::WorkerDisable {
                for_secs: Some(3600),
                drain_first: true,
                ..
            }
        ));
        for query in [
            "for_secs=0",
            "for_secs=-1",
            "for_secs=1.5",
            "for_secs=",
            "for_secs=1&for_secs=2",
            "for_secs=18446744073709551616",
        ] {
            assert!(
                parse_request(&format!("POST /workers/css/disable?{query}")).is_err(),
                "{query}"
            );
        }
    }

    #[test]
    fn test_parse_request_release_worker() {
        let _guard = test_guard!();
        let req = parse_request("POST /release-worker?worker=css&slots=4").unwrap();
        match req {
            ApiRequest::ReleaseWorker(req) => {
                assert_eq!(req.worker_id.as_str(), "css");
                assert_eq!(req.slots, 4);
            }
            _ => assert!(false, "expected release worker request"),
        }
    }

    #[test]
    fn test_parse_request_release_worker_with_build_id() {
        let _guard = test_guard!();
        let req = parse_request("POST /release-worker?worker=css&slots=4&build_id=123").unwrap();
        match req {
            ApiRequest::ReleaseWorker(req) => {
                assert_eq!(req.worker_id.as_str(), "css");
                assert_eq!(req.slots, 4);
                assert_eq!(req.build_id, Some(123));
            }
            _ => assert!(false, "expected release worker request with build_id"),
        }
    }

    #[test]
    fn test_parse_request_release_worker_with_exit_code() {
        let _guard = test_guard!();
        let req = parse_request("POST /release-worker?worker=css&slots=4&exit_code=0").unwrap();
        match req {
            ApiRequest::ReleaseWorker(req) => {
                assert_eq!(req.exit_code, Some(0));
            }
            _ => assert!(false, "expected release worker request with exit_code"),
        }
    }

    #[test]
    fn test_parse_request_release_worker_fault_flag() {
        let _guard = test_guard!();
        for (query, expected) in [
            ("&exit_code=101&worker_fault=1", true),
            ("&exit_code=101&worker_fault=true", true),
            ("&exit_code=101&worker_fault=0", false),
            ("&exit_code=101", false),
        ] {
            let req =
                parse_request(&format!("POST /release-worker?worker=css&slots=4{query}")).unwrap();
            let ApiRequest::ReleaseWorker(req) = req else {
                unreachable!("expected release worker request for {query}");
            };
            assert_eq!(req.worker_fault, expected, "{query}");
        }
    }

    #[test]
    fn test_parse_release_disk_peak_requires_one_unsigned_measurement() {
        let ApiRequest::ReleaseWorker(request) = parse_request(
            "POST /release-worker?worker=hz3&exit_code=0&disk_peak_output_bytes=22548578304",
        )
        .unwrap() else {
            panic!("expected release")
        };
        assert_eq!(
            request.disk_peak_output_bytes,
            Some(21 * rch_common::BuildDiskBudget::GIB),
        );
        for suffix in [
            "-1",
            "NaN",
            "18446744073709551616",
            "1&disk_peak_output_bytes=2",
        ] {
            assert!(
                parse_request(&format!(
                    "POST /release-worker?worker=hz3&exit_code=0&disk_peak_output_bytes={suffix}",
                ))
                .is_err(),
            );
        }
    }

    #[test]
    fn failed_disk_growth_requires_one_bounded_failed_execution_measurement() {
        let valid = "POST /release-worker?worker=hz3&build_id=42&exit_code=137&worker_fault=1&disk_peak_output_bytes=100";
        for growth in [0, 2, 100, 200] {
            let ApiRequest::ReleaseWorker(request) =
                parse_request(&format!("{valid}&disk_peak_growth_bytes={growth}")).unwrap()
            else {
                panic!("expected failed disk release");
            };
            assert_eq!(request.disk_peak_output_bytes, Some(100));
            assert_eq!(request.disk_peak_growth_bytes, Some(growth));
            assert!(request.disk_observation.is_none());
        }
        for growth in [
            "-1",
            "NaN",
            "201",
            "18446744073709551616",
            "9223372036854775808",
            "1&disk_peak_growth_bytes=2",
        ] {
            assert!(
                parse_request(&format!("{valid}&disk_peak_growth_bytes={growth}")).is_err(),
                "accepted {growth}"
            );
        }
        for (from, to) in [
            ("&build_id=42", ""),
            ("&build_id=42", "&build_id=0"),
            ("&exit_code=137", ""),
            ("&exit_code=137", "&exit_code=0"),
            ("&exit_code=137", "&exit_code=101"),
            ("&exit_code=137", "&exit_code=130"),
            ("&worker_fault=1", ""),
            ("&worker_fault=1", "&worker_fault=0"),
            ("&disk_peak_output_bytes=100", ""),
            (
                "&disk_peak_output_bytes=100",
                "&disk_peak_output_bytes=9223372036854775808",
            ),
        ] {
            let invalid = format!("{}&disk_peak_growth_bytes=2", valid.replace(from, to));
            assert!(parse_request(&invalid).is_err(), "accepted {invalid}");
        }
        let retained = rch_common::BuildDiskPool {
            identity: [1; 32],
            state: [2; 32],
            retained_bytes: 98,
        };
        let observation = rch_common::BuildDiskObservation {
            version: rch_common::BuildDiskObservation::VERSION,
            baseline_output_bytes: 98,
            peak_added_output_bytes: 2,
            peak_free_drop_bytes: 2,
            baseline_pool: retained,
            final_pool: retained,
        };
        assert!(observation.valid_for_peak(100));
        let observation = urlencoding_encode(&serde_json::to_string(&observation).unwrap());
        assert!(
            parse_request(&format!(
                "{valid}&disk_peak_growth_bytes=2&disk_observation={observation}"
            ))
            .is_err(),
            "failed growth cannot impersonate a complete retained-pool observation"
        );
    }

    #[test]
    fn disk_peak_requires_an_explicit_unambiguous_terminal_status() {
        for status in ["", "&exit_code=bad", "&exit_code=1&exit_code=0"] {
            assert!(
                parse_request(&format!(
                    "POST /release-worker?worker=hz3{status}&disk_peak_output_bytes=2147483648",
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn test_parse_request_record_build() {
        let _guard = test_guard!();
        let req =
            parse_request("POST /record-build?worker=css&project=myproject&is_test=true").unwrap();
        match req {
            ApiRequest::RecordBuild {
                worker_id,
                project,
                is_test,
            } => {
                assert_eq!(worker_id.as_str(), "css");
                assert_eq!(project, "myproject");
                assert!(is_test);
            }
            _ => assert!(false, "expected record build request"),
        }
    }

    #[test]
    fn test_parse_request_ingest_telemetry() {
        let _guard = test_guard!();
        let req = parse_request("POST /telemetry/ingest?source=piggyback").unwrap();
        match req {
            ApiRequest::IngestTelemetry(source) => {
                assert_eq!(source, TelemetrySource::Piggyback);
            }
            _ => assert!(false, "expected ingest telemetry request"),
        }

        let req = parse_request("POST /telemetry/ingest?source=ssh_poll").unwrap();
        match req {
            ApiRequest::IngestTelemetry(source) => {
                assert_eq!(source, TelemetrySource::SshPoll);
            }
            _ => assert!(false, "expected ingest telemetry request"),
        }
    }

    #[test]
    fn test_parse_request_wait_for_worker() {
        let _guard = test_guard!();
        let req = parse_request("GET /select-worker?project=test&wait=true&wait_timeout_secs=45")
            .unwrap();
        match req {
            ApiRequest::SelectWorker {
                wait_for_worker,
                queue_wait,
                ..
            } => {
                assert!(wait_for_worker);
                assert_eq!(queue_wait, QueueWait::Standard(Some(45)));
            }
            _ => assert!(false, "expected select worker request"),
        }

        let req = parse_request("GET /select-worker?project=test&wait=false").unwrap();
        match req {
            ApiRequest::SelectWorker {
                wait_for_worker,
                queue_wait,
                ..
            } => {
                assert!(!wait_for_worker);
                assert_eq!(queue_wait, QueueWait::Standard(None));
            }
            _ => assert!(false, "expected select worker request"),
        }

        let req = parse_request("GET /select-worker?project=test&wait_timeout_secs=0").unwrap();
        match req {
            ApiRequest::SelectWorker { queue_wait, .. } => {
                assert_eq!(queue_wait, QueueWait::Standard(None));
            }
            _ => assert!(false, "expected select worker request"),
        }
    }

    // =========================================================================
    // Handler tests
    // =========================================================================

    #[tokio::test]
    async fn test_handle_ready_respects_selection_health_floor_and_half_open_budget() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 4)).await;
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        let ctx = make_test_context(pool);
        worker.record_failure(None).await;
        assert_eq!(handle_status(&ctx).await.unwrap().daemon.slots_available, 0);
        assert!(!handle_ready(&ctx).await.workers_available);
        let query = "project=probe&worker=worker1&runtime=none&cores=1";
        assert_eq!(
            select_over_socket(&ctx, query).await.reason,
            SelectionReason::NoWorkersPassedHealth
        );
        worker.record_success().await; // exactly the fallback floor (one of two)
        assert!(handle_ready(&ctx).await.workers_available);
        assert!(select_over_socket(&ctx, query).await.worker.is_some());
        worker.half_open_circuit().await;
        let circuit = &ctx.worker_selector.circuit_config;
        for _ in 0..circuit.half_open_max_probes {
            assert!(handle_ready(&ctx).await.workers_available);
            assert!(worker.start_probe(circuit).await);
        }
        assert!(!handle_ready(&ctx).await.workers_available);
        assert_eq!(handle_status(&ctx).await.unwrap().daemon.slots_available, 0);
        worker.close_circuit().await;
        assert_eq!(handle_ready(&ctx).await.total_available_slots, 3);
    }

    #[tokio::test]
    async fn test_handle_ready_tracks_selection_through_a_racing_hold_and_recovery() {
        use tower::ServiceExt;
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 4)).await;
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        worker.set_status(WorkerStatus::Degraded).await;
        let ctx = make_test_context(pool);
        let router = crate::http_api::create_router(ctx.clone());
        let probe = || {
            router.clone().oneshot(
                axum::http::Request::builder()
                    .uri("/ready")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
        };
        let query = "project=probe&worker=worker1&runtime=none&cores=1";
        let before = handle_ready(&ctx).await;
        assert_eq!(before.total_available_slots, 4);
        assert_eq!(before.maintenance_generation, 0);
        assert_eq!(probe().await.unwrap().status(), 200);
        assert!(select_over_socket(&ctx, query).await.worker.is_some());

        // Suspend a probe at the worker read, acquire the barrier, then let
        // the in-flight probe finish. No scheduler timing assumptions.
        let lock = worker.config.write().await;
        let pending = handle_ready(&ctx);
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => panic!("probe skipped a locked worker"),
            () = std::future::ready(()) => {}
        }
        let fence = acquire_test_maintenance(&ctx).await;
        drop(lock);
        let held = pending.await;
        assert_eq!(held.maintenance_generation, 1);
        assert_eq!(
            held.reason.as_deref(),
            Some("restart_admission_barrier_active")
        );
        assert_eq!((held.available_workers, held.total_available_slots), (0, 0));
        let full = handle_status(&ctx).await.unwrap();
        assert_eq!(full.daemon.slots_available, 0);
        assert_eq!(full.readiness.reason, held.reason);
        assert!(!before.is_current(&full.admission, maintenance_wall_ms()));
        assert!(held.is_current(&full.admission, maintenance_wall_ms()));
        let http = probe().await.unwrap();
        assert_eq!(http.status(), 503);
        let body = axum::body::to_bytes(http.into_body(), 4096).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains(&fence.token));
        let http: PoolReadiness = serde_json::from_slice(&body).unwrap();
        assert!(http.is_current(&full.admission, maintenance_wall_ms()));
        assert_eq!(http.reason, held.reason);
        let refused = select_over_socket(&ctx, query).await;
        assert!(refused.worker.is_none());
        assert_eq!(
            refused.reason,
            SelectionReason::SelectionError("restart_admission_barrier_active".into())
        );

        let release = handle_restart_admission(
            &ctx,
            &fence,
            MaintenanceAction::Release,
            MaintenancePeer::capture(i32::try_from(std::process::id()).ok()).as_ref(),
        )
        .await;
        assert!(release.success);
        assert!(!before.is_current(&release, maintenance_wall_ms()));
        assert!(!held.is_current(&release, maintenance_wall_ms()));
        let recovered = handle_ready(&ctx).await;
        assert_eq!(recovered.total_available_slots, 3);
        assert_eq!(recovered.maintenance_generation, 1);
        assert_eq!(probe().await.unwrap().status(), 200);
        // The first project still owns its slot. A pinned retry must wait,
        // even though an unrelated project can use the recovered capacity.
        let retry = select_over_socket(&ctx, query).await;
        assert!(retry.worker.is_none());
        assert_eq!(retry.reason, SelectionReason::AllWorkersBusy);
        assert_eq!(retry.diagnostics.unwrap().active_project_exclusion_count, 1);
        let other = "project=other&worker=worker1&runtime=none&cores=1";
        assert!(select_over_socket(&ctx, other).await.worker.is_some());
        assert_eq!(handle_ready(&ctx).await.total_available_slots, 2);
        ctx.admission_barrier.write().await.begin_shutdown();
        let stopped = handle_ready(&ctx).await;
        assert_eq!(stopped.reason.as_deref(), Some("shutdown_committed"));
        assert_eq!(stopped.total_available_slots, 0);
        assert_eq!(probe().await.unwrap().status(), 503);
    }

    #[tokio::test]
    async fn test_handle_ready_with_available_workers() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let response = handle_ready(&ctx).await;
        assert_eq!(response.status, "ready");
        assert!(response.workers_available);
        assert!(response.reason.is_none());
    }

    #[tokio::test]
    async fn test_handle_ready_no_workers() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_ready(&ctx).await;
        assert_eq!(response.status, "not_ready");
        assert!(!response.workers_available);
        assert!(response.reason.is_some());
    }

    #[tokio::test]
    async fn test_handle_ready_all_slots_used() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 4)).await;

        // Reserve all slots
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        worker.reserve_slots(4).await;

        let ctx = make_test_context(pool);
        let response = handle_ready(&ctx).await;
        assert_eq!(response.status, "not_ready");
        assert!(!response.workers_available);
    }

    #[tokio::test]
    async fn test_handle_ready_ignores_non_assignable_workers_with_free_slots() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("drained", 4)).await;
        pool.add_worker(make_test_worker("disabled", 4)).await;
        pool.add_worker(make_test_worker("unreachable", 4)).await;
        pool.set_status(&WorkerId::new("drained"), WorkerStatus::Drained)
            .await;
        pool.set_status(&WorkerId::new("disabled"), WorkerStatus::Disabled)
            .await;
        pool.set_status(&WorkerId::new("unreachable"), WorkerStatus::Unreachable)
            .await;
        let ctx = make_test_context(pool);

        let response = handle_ready(&ctx).await;
        assert_eq!(response.status, "not_ready");
        assert!(!response.workers_available);
        assert_eq!(response.reason.as_deref(), Some("no_workers_available"));
    }

    #[tokio::test]
    async fn test_handle_ready_ignores_open_circuit_workers_with_free_slots() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 4)).await;
        let worker = pool
            .get(&WorkerId::new("worker1"))
            .await
            .expect("worker should exist");
        worker.open_circuit().await;
        let ctx = make_test_context(pool);

        let response = handle_ready(&ctx).await;
        assert_eq!(response.status, "not_ready");
        assert!(!response.workers_available);
        assert_eq!(response.reason.as_deref(), Some("no_workers_available"));
    }

    #[tokio::test]
    async fn test_handle_cancel_build_not_found() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_cancel_build(&ctx, 9999, false).await;
        assert_eq!(response.status, "error");
        assert_eq!(response.build_id, 9999);
        assert!(response.message.unwrap().contains("not found"));
        assert_eq!(response.slots_released, 0);
    }

    #[tokio::test]
    async fn test_handle_cancel_all_builds_empty() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_cancel_all_builds(&ctx, false).await;
        assert_eq!(response.status, "ok");
        assert_eq!(response.cancelled_count, 0);
        assert!(response.cancelled.is_empty());
    }

    #[test]
    fn ownership_mismatch_names_the_owner_and_what_works() {
        let owned = ownership_mismatch_message(7, Some(Some("rchw-abc")));
        assert!(owned.contains("rchw-abc"), "{owned}");
        assert!(owned.contains("rch jobs cancel rchw-abc"), "{owned}");
        assert!(owned.contains("6h"), "{owned}");
        let anonymous = ownership_mismatch_message(7, Some(None));
        assert!(anonymous.contains("no wrapper identity"), "{anonymous}");
        let done = ownership_mismatch_message(7, None);
        assert!(done.contains("already completed"), "{done}");
        for message in [owned, anonymous, done] {
            assert!(message.starts_with("build ownership mismatch"), "{message}");
        }
    }

    #[tokio::test]
    async fn describe_caller_names_the_calling_process() {
        let pid = std::process::id();
        let described = describe_caller(pid as i32).await;
        assert!(described.starts_with(&format!("pid={pid} ")), "{described}");
        assert!(
            described.contains("cmd=") && described.contains("parent="),
            "{described}"
        );
        // A pid that cannot exist still yields an attributable line, not a hang.
        assert_eq!(describe_caller(i32::MAX).await, format!("pid={}", i32::MAX));
    }

    #[tokio::test]
    async fn test_handle_worker_drain_not_found() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_worker_drain(&ctx, &WorkerId::new("nonexistent")).await;
        assert_eq!(response.status, "error");
        assert!(response.message.unwrap().contains("not found"));
    }

    #[tokio::test]
    async fn test_handle_worker_drain_success() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let response = handle_worker_drain(&ctx, &WorkerId::new("worker1")).await;
        assert_eq!(response.status, "ok");
        assert_eq!(response.worker_id, "worker1");
        assert_eq!(response.action, "drain");
        assert_eq!(response.new_status, Some("drained".to_string()));
    }

    #[tokio::test]
    async fn test_handle_worker_enable_not_found() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_worker_enable(&ctx, &WorkerId::new("nonexistent")).await;
        assert_eq!(response.status, "error");
        assert!(response.message.unwrap().contains("not found"));
    }

    #[tokio::test]
    async fn test_handle_worker_enable_success() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        // Set to draining first
        pool.set_status(&WorkerId::new("worker1"), WorkerStatus::Draining)
            .await;
        let ctx = make_test_context(pool);

        let response = handle_worker_enable(&ctx, &WorkerId::new("worker1")).await;
        assert_eq!(response.status, "ok");
        assert_eq!(response.worker_id, "worker1");
        assert_eq!(response.action, "enable");
        assert_eq!(response.new_status, Some("healthy".to_string()));
    }

    #[tokio::test]
    async fn test_handle_worker_disable_not_found() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response =
            handle_worker_disable(&ctx, &WorkerId::new("nonexistent"), None, false, None).await;
        assert_eq!(response.status, "error");
        assert!(response.message.unwrap().contains("not found"));
    }

    #[tokio::test]
    async fn test_handle_worker_disable_success() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let response = handle_worker_disable(
            &ctx,
            &WorkerId::new("worker1"),
            Some("maintenance".to_string()),
            false,
            None,
        )
        .await;
        assert_eq!(response.status, "ok");
        assert_eq!(response.worker_id, "worker1");
        assert_eq!(response.action, "disable");
        assert_eq!(response.new_status, Some("disabled".to_string()));
    }

    #[tokio::test]
    async fn test_handle_worker_disable_with_drain() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        // Simulate an active build so drain_first takes the draining branch.
        let worker = ctx.pool.get(&WorkerId::new("worker1")).await.unwrap();
        assert!(worker.reserve_slots(1).await);

        let response =
            handle_worker_disable(&ctx, &WorkerId::new("worker1"), None, true, None).await;
        assert_eq!(response.status, "ok");
        assert_eq!(response.action, "disable");
        // When drain_first is true, should set to draining first
        assert_eq!(response.new_status, Some("draining".to_string()));
    }

    #[tokio::test]
    async fn test_worker_disable_persists_durable_record_and_enable_removes_it() {
        use rch_common::bypass_record::AdminDisableStore;

        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let mut ctx = make_test_context(pool);
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("admin_disables.json");
        ctx.admin_disable_store = Some(Arc::new(tokio::sync::Mutex::new(
            AdminDisableStore::with_path(&store_path),
        )));

        let response = handle_worker_disable(
            &ctx,
            &WorkerId::new("worker1"),
            Some("cpu-capability-fault (SIGILL)".to_string()),
            false,
            None,
        )
        .await;
        assert_eq!(response.status, "ok");

        // A fresh load from disk is the restart-survival property under test.
        let reloaded = AdminDisableStore::load(&store_path);
        assert_eq!(
            reloaded
                .get("worker1")
                .expect("record persisted")
                .reason
                .as_deref(),
            Some("cpu-capability-fault (SIGILL)"),
        );

        let response = handle_worker_enable(&ctx, &WorkerId::new("worker1")).await;
        assert_eq!(response.status, "ok");
        assert!(
            AdminDisableStore::load(&store_path)
                .get("worker1")
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_worker_disable_with_drain_also_persists_durable_record() {
        use rch_common::bypass_record::AdminDisableStore;

        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let mut ctx = make_test_context(pool);
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("admin_disables.json");
        ctx.admin_disable_store = Some(Arc::new(tokio::sync::Mutex::new(
            AdminDisableStore::with_path(&store_path),
        )));

        let worker = ctx.pool.get(&WorkerId::new("worker1")).await.unwrap();
        assert!(worker.reserve_slots(1).await);
        let response =
            handle_worker_disable(&ctx, &WorkerId::new("worker1"), None, true, None).await;
        assert_eq!(response.new_status, Some("draining".to_string()));

        // The intent is durable even while the worker is still draining.
        assert!(
            AdminDisableStore::load(&store_path)
                .get("worker1")
                .is_some()
        );
    }

    // =========================================================================
    // Worker capabilities info tests
    // =========================================================================

    #[test]
    fn test_worker_capabilities_info_serialization() {
        let _guard = test_guard!();
        let info = WorkerCapabilitiesInfo {
            source_topology_mismatches: Vec::new(),
            id: "worker1".to_string(),
            host: "localhost".to_string(),
            user: "test".to_string(),
            capabilities: WorkerCapabilities::default(),
            pressure_assessment: crate::disk_pressure::PressureAssessment::default(),
            refresh: None,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"id\":\"worker1\""));
    }

    #[test]
    fn test_worker_capabilities_response_serialization() {
        let _guard = test_guard!();
        let response = WorkerCapabilitiesResponse { workers: vec![] };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"workers\":[]"));
    }

    // =========================================================================
    // Self-test response types tests
    // =========================================================================

    #[test]
    fn test_self_test_status_response_serialization() {
        let _guard = test_guard!();
        let response = SelfTestStatusResponse {
            enabled: true,
            schedule: Some("daily".to_string()),
            interval: Some("24h".to_string()),
            last_run: None,
            next_run: Some("2025-01-02T00:00:00Z".to_string()),
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"enabled\":true"));
        assert!(json.contains("\"schedule\":\"daily\""));
    }

    // =========================================================================
    // SpeedScore list response tests
    // =========================================================================

    #[test]
    fn test_speedscore_list_response_serialization() {
        let _guard = test_guard!();
        let response = SpeedScoreListResponse {
            workers: vec![SpeedScoreWorker {
                worker_id: "worker1".to_string(),
                speedscore: None,
                status: WorkerStatus::Healthy,
            }],
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"worker_id\":\"worker1\""));
    }

    #[test]
    fn test_speedscore_history_response_serialization() {
        let _guard = test_guard!();
        let response = SpeedScoreHistoryResponse {
            worker_id: "worker1".to_string(),
            history: vec![],
            pagination: PaginationInfo {
                total: 0,
                offset: 0,
                limit: 20,
                has_more: false,
            },
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"worker_id\":\"worker1\""));
        assert!(json.contains("\"has_more\":false"));
    }

    #[test]
    fn test_selection_response_json_includes_protocol_version() {
        let _guard = test_guard!();
        let response = SelectionResponse {
            worker: None,
            reason: SelectionReason::AllWorkersBusy,
            build_id: None,
            diagnostics: None,
        };

        let json = selection_response_json(&response).expect("selection response serializes");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");

        assert_eq!(
            value["selection_protocol_version"],
            rch_common::SELECTION_RESPONSE_PROTOCOL_VERSION
        );
        assert_eq!(value["reason"], "all_workers_busy");
    }

    // =========================================================================
    // ApiResponse tests
    // =========================================================================

    #[test]
    fn test_api_response_ok_serialization() {
        let _guard = test_guard!();
        let response: ApiResponse<HealthResponse> = ApiResponse::Ok(HealthResponse {
            status: "healthy".to_string(),
            version: "1.0.0".to_string(),
            uptime_seconds: 100,
        });
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"healthy\""));
    }

    #[test]
    fn test_api_response_error_serialization() {
        let _guard = test_guard!();
        let response: ApiResponse<HealthResponse> =
            ApiResponse::Error(ApiError::new(ErrorCode::ConfigNotFound, "Not found"));
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"details\":\"Not found\""));
    }

    // =========================================================================
    // Telemetry poll tests
    // =========================================================================

    #[tokio::test]
    async fn test_handle_telemetry_poll_worker_not_found() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_telemetry_poll(&ctx, &WorkerId::new("nonexistent")).await;
        assert!(response.error.is_some());
        assert!(response.error.unwrap().contains("not found"));
    }

    #[tokio::test]
    async fn test_handle_speedscore_worker_not_found() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_speedscore(&ctx, &WorkerId::new("nonexistent")).await;
        match response {
            ApiResponse::Error(e) => {
                assert!(
                    e.details
                        .as_deref()
                        .unwrap_or_default()
                        .contains("not found")
                );
            }
            _ => assert!(false, "expected error response"),
        }
    }

    #[tokio::test]
    async fn test_handle_speedscore_success() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let response = handle_speedscore(&ctx, &WorkerId::new("worker1")).await;
        match response {
            ApiResponse::Ok(r) => {
                assert_eq!(r.worker_id, "worker1");
                // No speedscore initially
                assert!(r.speedscore.is_none());
            }
            _ => assert!(false, "expected ok response"),
        }
    }

    #[tokio::test]
    async fn test_handle_speedscore_list() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        pool.add_worker(make_test_worker("worker2", 4)).await;
        let ctx = make_test_context(pool);

        let response = handle_speedscore_list(&ctx).await;
        match response {
            ApiResponse::Ok(r) => {
                assert_eq!(r.workers.len(), 2);
            }
            _ => assert!(false, "expected ok response"),
        }
    }

    #[tokio::test]
    async fn test_handle_benchmark_trigger_worker_not_found() {
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_benchmark_trigger(&ctx, &WorkerId::new("nonexistent")).await;
        match response {
            ApiResponse::Error(e) => {
                assert!(
                    e.details
                        .as_deref()
                        .unwrap_or_default()
                        .contains("not found")
                );
            }
            _ => assert!(false, "expected error response"),
        }
    }

    #[tokio::test]
    async fn test_handle_benchmark_trigger_success() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let response = handle_benchmark_trigger(&ctx, &WorkerId::new("worker1")).await;
        match response {
            ApiResponse::Ok(r) => {
                assert_eq!(r.status, "queued");
                assert_eq!(r.worker_id, "worker1");
                assert!(!r.request_id.is_empty());
            }
            _ => assert!(false, "expected ok response"),
        }
    }

    #[tokio::test]
    async fn test_handle_benchmark_trigger_rate_limited() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let first = handle_benchmark_trigger(&ctx, &WorkerId::new("worker1")).await;
        assert!(matches!(first, ApiResponse::Ok(_)));

        let second = handle_benchmark_trigger(&ctx, &WorkerId::new("worker1")).await;
        match second {
            ApiResponse::Error(err) => {
                assert!(
                    err.details
                        .as_deref()
                        .unwrap_or_default()
                        .contains("rate limited")
                );
                assert!(err.retry_after_secs.is_some());
            }
            _ => assert!(false, "expected rate-limited error response"),
        }
    }

    // =========================================================================
    // SpeedScore history tests
    // =========================================================================

    #[tokio::test]
    async fn test_handle_speedscore_history_worker_not_found() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response =
            handle_speedscore_history(&ctx, &WorkerId::new("nonexistent"), 7, 20, 0).await;
        match response {
            ApiResponse::Error(e) => {
                assert!(
                    e.details
                        .as_deref()
                        .unwrap_or_default()
                        .contains("not found")
                );
            }
            _ => assert!(false, "expected error response"),
        }
    }

    #[tokio::test]
    async fn test_handle_speedscore_history_success_empty() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let response = handle_speedscore_history(&ctx, &WorkerId::new("worker1"), 7, 20, 0).await;
        match response {
            ApiResponse::Ok(r) => {
                assert_eq!(r.worker_id, "worker1");
                assert!(r.history.is_empty()); // No history entries yet
                assert!(!r.pagination.has_more);
            }
            _ => assert!(false, "expected ok response"),
        }
    }

    #[tokio::test]
    async fn test_handle_speedscore_history_clamps_days() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        // Request 0 days - should be clamped to 1
        let response = handle_speedscore_history(&ctx, &WorkerId::new("worker1"), 0, 20, 0).await;
        match response {
            ApiResponse::Ok(r) => {
                assert_eq!(r.worker_id, "worker1");
            }
            _ => assert!(false, "expected ok response"),
        }

        // Request 1000 days - should be clamped to 365
        let response =
            handle_speedscore_history(&ctx, &WorkerId::new("worker1"), 1000, 20, 0).await;
        match response {
            ApiResponse::Ok(r) => {
                assert_eq!(r.worker_id, "worker1");
            }
            _ => assert!(false, "expected ok response"),
        }
    }

    #[tokio::test]
    async fn test_handle_speedscore_history_clamps_limit() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        // Request limit of 0 - should be clamped to 1
        let response = handle_speedscore_history(&ctx, &WorkerId::new("worker1"), 7, 0, 0).await;
        match response {
            ApiResponse::Ok(r) => {
                assert_eq!(r.pagination.limit, 1);
            }
            _ => assert!(false, "expected ok response"),
        }

        // Request limit of 5000 - should be clamped to 1000
        let response = handle_speedscore_history(&ctx, &WorkerId::new("worker1"), 7, 5000, 0).await;
        match response {
            ApiResponse::Ok(r) => {
                assert_eq!(r.pagination.limit, 1000);
            }
            _ => assert!(false, "expected ok response"),
        }
    }

    // =========================================================================
    // Workers capabilities tests
    // =========================================================================

    #[tokio::test]
    async fn test_handle_workers_capabilities_empty_pool() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_workers_capabilities(&ctx, false, None).await;
        match response {
            ApiResponse::Ok(r) => {
                assert!(r.workers.is_empty());
            }
            _ => assert!(false, "expected ok response"),
        }
    }

    #[tokio::test]
    async fn test_handle_workers_capabilities_with_workers() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        pool.add_worker(make_test_worker("worker2", 4)).await;
        let ctx = make_test_context(pool);

        let response = handle_workers_capabilities(&ctx, false, None).await;
        match response {
            ApiResponse::Ok(r) => {
                assert_eq!(r.workers.len(), 2);
                // Check worker info is populated
                let w1 = r.workers.iter().find(|w| w.id == "worker1").unwrap();
                assert_eq!(w1.host, "localhost");
                assert_eq!(w1.user, "user");
            }
            _ => assert!(false, "expected ok response"),
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn targeted_capability_refresh_invalidates_only_current_worker_preflight() {
        let _guard = test_guard!();
        struct MockOverrideGuard;
        impl Drop for MockOverrideGuard {
            fn drop(&mut self) {
                rch_common::mock::clear_mock_overrides();
            }
        }
        rch_common::mock::set_mock_enabled_override(Some(true));
        let _mock_guard = MockOverrideGuard;
        let pool = WorkerPool::new();
        let target_id = WorkerId::new("target");
        let other_id = WorkerId::new("other");
        for id in [&target_id, &other_id] {
            pool.add_worker(make_test_worker(id.as_str(), 8)).await;
            pool.get(id)
                .await
                .unwrap()
                .record_toolchain_preflight(
                    "nightly-2026-11-11".into(),
                    false,
                    Some("toolchain_preflight_command_failed:1:missing".into()),
                )
                .await;
        }
        let target = pool.get(&target_id).await.unwrap();
        let other = pool.get(&other_id).await.unwrap();
        let ctx = make_test_context(pool);

        // An overlapping inventory request is reported as cached and cannot
        // clear a refusal before the live probe has actually published.
        let inventory_in_flight = target.try_capability_probe().unwrap();
        let response = handle_workers_capabilities(&ctx, true, Some(&target_id)).await;
        let ApiResponse::Ok(response) = response else {
            panic!("overlapping refresh query failed");
        };
        assert_eq!(response.workers.len(), 1);
        assert!(!response.workers[0].refresh.as_ref().unwrap().live);
        assert!(
            !target
                .toolchain_preflight_status("nightly-2026-11-11")
                .await
                .unwrap()
                .usable
        );
        drop(inventory_in_flight);

        let response = handle_workers_capabilities(&ctx, true, Some(&target_id)).await;
        let ApiResponse::Ok(response) = response else {
            panic!("targeted refresh failed");
        };
        assert_eq!(response.workers.len(), 1);
        assert_eq!(response.workers[0].id, "target");
        assert!(response.workers[0].refresh.as_ref().unwrap().live);
        assert!(
            target
                .toolchain_preflight_status("nightly-2026-11-11")
                .await
                .is_none()
        );
        assert!(
            !other
                .toolchain_preflight_status("nightly-2026-11-11")
                .await
                .unwrap()
                .usable
        );

        let response =
            handle_workers_capabilities(&ctx, true, Some(&WorkerId::new("absent"))).await;
        let ApiResponse::Ok(response) = response else {
            panic!("missing worker query failed");
        };
        assert!(response.workers.is_empty());
        assert!(
            !other
                .toolchain_preflight_status("nightly-2026-11-11")
                .await
                .unwrap()
                .usable
        );
    }

    // =========================================================================
    // Release worker tests
    // =========================================================================

    #[tokio::test]
    async fn disk_full_release_quarantines_only_the_completed_build_owner() {
        let _guard = test_guard!();
        for (exit, flag, request_worker, wrapper, quarantine) in [
            (101, true, "worker1", "owner", true),
            (0, true, "worker1", "owner", false),
            (101, false, "worker1", "owner", false),
            (101, true, "worker2", "owner", false),
            (101, true, "worker1", "wrong-owner", false),
        ] {
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("worker1", 8)).await;
            pool.add_worker(make_test_worker("worker2", 8)).await;
            let mut ctx = make_test_context(pool.clone());
            let directory = tempfile::tempdir().unwrap();
            let store_path = directory.path().join("bypasses.json");
            let store = Arc::new(tokio::sync::Mutex::new(BypassRecordStore::with_path(
                &store_path,
            )));
            ctx.bypass_store = Some(store.clone());
            let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
            let build = ctx
                .history
                .try_start_active_build_with_waiter(
                    "disk-project".into(),
                    "worker1".into(),
                    "cargo build".into(),
                    12345,
                    Some("owner".into()),
                    2,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            assert!(worker.reserve_slots(2).await);
            ctx.history
                .record_build_heartbeat(BuildHeartbeatRequest {
                    build_id: build.id,
                    worker_id: WorkerId::new("worker1"),
                    hook_pid: None,
                    local_wrapper_id: Some("owner".into()),
                    remote_pgid_file: None,
                    phase: rch_common::BuildHeartbeatPhase::Execute,
                    detail: None,
                    progress_counter: Some(1),
                    progress_percent: None,
                })
                .unwrap();
            let request = parse_request(&format!(
                "POST /release-worker?worker={request_worker}&build_id={}&local_wrapper_id={wrapper}&exit_code={exit}&worker_disk_full={flag}&worker_disk_roots=%5B%22%2Fbuild-volume%2Frch%22%5D", build.id
            )).unwrap();
            let ApiRequest::ReleaseWorker(request) = request else {
                panic!("release request expected")
            };
            assert_eq!(request.worker_disk_full, flag);
            assert_eq!(request.worker_disk_roots, ["/build-volume/rch"]);
            let result = handle_release_worker(&ctx, (*request).clone()).await;
            let owned = request_worker == "worker1" && wrapper == "owner";
            assert_eq!(result.is_ok(), owned, "{request:?}: {result:?}");
            assert_eq!(worker.used_slots(), if owned { 0 } else { 2 });
            assert_eq!(
                worker.lifecycle().await.admin,
                crate::workers::AdminIntent::Active
            );
            assert_eq!(store.lock().await.contains("worker1"), quarantine);
            assert!(!store.lock().await.contains("worker2"));
            if quarantine {
                let persisted = BypassRecordStore::load(&store_path);
                let before = persisted.get("worker1").unwrap().clone();
                assert_eq!(
                    before.failure_class,
                    rch_common::BypassFailureClass::DiskInodePressure
                );
                assert_eq!(before.disk_roots, ["/build-volume/rch"]);
                assert_eq!(
                    worker.eligibility().await,
                    crate::workers::EligibilityState::TemporaryBypass
                );
                worker.apply_health_status(WorkerStatus::Healthy).await;
                assert_eq!(worker.status().await, WorkerStatus::Unreachable);
                pool.get(&WorkerId::new("worker2"))
                    .await
                    .unwrap()
                    .disable(Some("test maintenance".into()))
                    .await;
                assert!(
                    !handle_ready(&ctx).await.workers_available,
                    "quarantined free slots must not advertise ready capacity"
                );
                handle_release_worker(&ctx, *request).await.unwrap();
                assert_eq!(
                    store.lock().await.get("worker1"),
                    Some(&before),
                    "duplicate completion must not advance failure backoff"
                );
                assert_eq!(
                    ctx.worker_selector
                        .cache_warmth("worker1", "disk-project", crate::selection::CacheUse::Build)
                        .await,
                    0.0
                );
            } else {
                assert!(worker.lifecycle().await.is_schedulable());
                if owned {
                    assert_eq!(
                        ctx.worker_selector
                            .cache_warmth(
                                "worker1",
                                "disk-project",
                                crate::selection::CacheUse::Build
                            )
                            .await,
                        1.0,
                        "successful builds and ordinary project failures retain useful cache warmth"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn live_checkout_refusal_keeps_the_project_off_the_owner_worker() {
        // bd-fbtws: (exit, flag, owner, fenced)
        for (exit, flag, wrapper, fenced) in [
            (101, true, "owner", true),
            (0, true, "owner", false),
            (101, false, "owner", false),
            (101, true, "wrong-owner", false),
        ] {
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("worker1", 8)).await;
            let ctx = make_test_context(pool.clone());
            let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
            let build = ctx
                .history
                .try_start_active_build_with_waiter(
                    "live-project".into(),
                    "worker1".into(),
                    "cargo build".into(),
                    12345,
                    Some("owner".into()),
                    2,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            assert!(worker.reserve_slots(2).await);
            let request = parse_request(&format!(
                "POST /release-worker?worker=worker1&build_id={}&local_wrapper_id={wrapper}&exit_code={exit}&worker_live_checkout_refused={}",
                build.id,
                u8::from(flag)
            ))
            .unwrap();
            let ApiRequest::ReleaseWorker(request) = request else {
                panic!("release request expected")
            };
            assert_eq!(request.worker_live_checkout_refused, flag);
            let result = handle_release_worker(&ctx, *request).await;
            assert_eq!(result.is_ok(), wrapper == "owner", "{result:?}");
            // A refused release keeps the build active, which excludes the
            // worker on its own; the fence is what outlives completion.
            assert_eq!(
                ctx.history
                    .live_checkout_fenced_workers("live-project")
                    .contains("worker1"),
                fenced
            );
            if fenced {
                assert!(project_excluded_workers(&ctx, "live-project").contains("worker1"));
            }
            assert!(project_excluded_workers(&ctx, "other-project").is_empty());
        }
    }

    #[tokio::test]
    async fn source_busy_release_keeps_the_project_off_that_worker() {
        // bd-p3kuz: (exit, flag, fenced)
        for (exit, flag, fenced) in [(101, true, true), (0, true, false), (101, false, false)] {
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("worker1", 8)).await;
            let ctx = make_test_context(pool.clone());
            let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
            let build = ctx
                .history
                .try_start_active_build_with_waiter(
                    "held-project".into(),
                    "worker1".into(),
                    "cargo test".into(),
                    12345,
                    Some("owner".into()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            assert!(worker.reserve_slots(1).await);
            let request = parse_request(&format!(
                "POST /release-worker?worker=worker1&build_id={}&local_wrapper_id=owner&exit_code={exit}&worker_source_busy={}",
                build.id,
                u8::from(flag)
            ))
            .unwrap();
            let ApiRequest::ReleaseWorker(request) = request else {
                panic!("release request expected")
            };
            assert_eq!(request.worker_source_busy, flag);
            assert!(!request.worker_live_checkout_refused);
            handle_release_worker(&ctx, *request).await.unwrap();
            assert_eq!(
                project_excluded_workers(&ctx, "held-project").contains("worker1"),
                fenced
            );
            assert!(
                ctx.history
                    .live_checkout_fenced_workers("held-project")
                    .is_empty()
            );
            assert!(project_excluded_workers(&ctx, "other-project").is_empty());
        }
    }

    #[tokio::test]
    async fn project_lanes_keep_a_worker_eligible_until_every_lane_is_busy() {
        // bd-sgvod
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool.clone());
        let start = |wrapper: &str| {
            ctx.history
                .try_start_active_build_in_lanes(
                    "lane-project".into(),
                    "worker1".into(),
                    "cargo test".into(),
                    12345,
                    Some(wrapper.into()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    None,
                    None,
                    ctx.pool.project_lanes("worker1"),
                )
                .unwrap()
        };
        assert!(matches!(start("one"), ActiveBuildAdmission::Admitted(_)));
        // One lane (the default): a second build of the project is excluded.
        assert!(project_excluded_workers(&ctx, "lane-project").contains("worker1"));
        pool.set_project_lanes(std::collections::HashMap::from([(
            "worker1".to_string(),
            2,
        )]));
        assert!(!project_excluded_workers(&ctx, "lane-project").contains("worker1"));
        let ActiveBuildAdmission::Admitted(second) = start("two") else {
            panic!("the second project lane must admit another build");
        };
        assert_eq!(second.project_lane, 1);
        assert!(project_excluded_workers(&ctx, "lane-project").contains("worker1"));
        assert!(project_excluded_workers(&ctx, "other-project").is_empty());
        // Out-of-range settings are clamped.
        pool.set_project_lanes(std::collections::HashMap::from([(
            "worker1".to_string(),
            0,
        )]));
        assert_eq!(pool.project_lanes("worker1"), 1);
        pool.set_project_lanes(std::collections::HashMap::from([(
            "worker1".to_string(),
            99,
        )]));
        assert_eq!(
            pool.project_lanes("worker1"),
            crate::workers::MAX_PROJECT_LANES
        );
    }

    #[tokio::test]
    async fn worker_remote_base_selection_binds_each_worker_and_retains_mirrors() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        for (id, base) in [
            ("worker-a", Some("/mnt/fast/rch")),
            ("worker-b", Some("/srv/storage/rch")),
            ("worker-default", None),
        ] {
            let mut config = make_test_worker(id, 8);
            config.remote_base = base.map(str::to_owned);
            pool.add_worker(config).await;
            set_test_build_disk(&pool, id, 100.0).await;
        }
        let ctx = make_test_context(pool.clone());
        let fallback = rch_common::SourceTopology {
            canonical_root: "/fallback/staging".into(),
            alias_root: "/fallback/staging".into(),
        };
        let mirrored = rch_common::SourceTopology {
            canonical_root: "/data/projects".into(),
            alias_root: "/dp".into(),
        };
        for (id, override_base) in [
            ("worker-a", Some("/mnt/fast/rch")),
            ("worker-b", Some("/srv/storage/rch")),
            ("worker-default", None),
        ] {
            for isolated in [true, false] {
                let requested = if isolated { &fallback } else { &mirrored };
                let ApiRequest::SelectWorker { request, .. } = parse_request(&format!(
                    "GET /select-worker?project={id}-{isolated}&cores=1&worker={id}&isolated_source={isolated}&source_topology={}",
                    urlencoding_encode(&serde_json::to_string(requested).unwrap()),
                )).unwrap() else { panic!("selection expected"); };
                let selected = handle_select_worker_with_wrapper(
                    &ctx,
                    request,
                    false,
                    None,
                    Some(format!("rchw-{}", Uuid::new_v4())),
                )
                .await
                .unwrap();
                let worker = selected.worker.unwrap();
                assert_eq!(worker.id.as_str(), id);
                assert_eq!(worker.remote_base.as_deref(), override_base);
                let active = ctx
                    .history
                    .active_build(selected.build_id.unwrap())
                    .unwrap();
                let expected = if isolated {
                    let base = override_base.unwrap_or("/fallback/staging");
                    rch_common::SourceTopology {
                        canonical_root: base.into(),
                        alias_root: base.into(),
                    }
                } else {
                    mirrored.clone()
                };
                assert_eq!(active.requested_source_topology, Some(expected));
                assert_eq!(
                    active
                        .worker_endpoint
                        .unwrap()
                        .config
                        .remote_base
                        .as_deref(),
                    override_base
                );
            }
        }
    }

    #[tokio::test]
    async fn worker_remote_base_ownership_survives_reload_and_restart_without_retargeting() {
        let _guard = test_guard!();
        for original_base in [None, Some("/mnt/original/rch")] {
            let temporary = tempfile::tempdir().unwrap();
            let path = temporary.path().join("history.jsonl");
            let pool = WorkerPool::new();
            let mut config = make_test_worker("storage-worker", 8);
            config.remote_base = original_base.map(str::to_owned);
            pool.add_worker(config).await;
            set_test_build_disk(&pool, "storage-worker", 100.0).await;
            let worker = pool.get(&WorkerId::new("storage-worker")).await.unwrap();
            let mut ctx = make_test_context(pool.clone());
            replace_test_history(
                &mut ctx,
                BuildHistory::new(100).with_persistence(path.clone()),
            );
            let topology = rch_common::SourceTopology {
                canonical_root: "/fallback/staging".into(),
                alias_root: "/fallback/staging".into(),
            };
            let ApiRequest::SelectWorker { request, .. } = parse_request(&format!(
                "GET /select-worker?project=retained-storage&cores=1&isolated_source=true&source_topology={}",
                urlencoding_encode(&serde_json::to_string(&topology).unwrap()),
            )).unwrap() else { panic!("selection expected"); };
            let wrapper = format!("rchw-{}", Uuid::new_v4());
            let selected = handle_select_worker_with_wrapper(
                &ctx,
                request.clone(),
                false,
                None,
                Some(wrapper.clone()),
            )
            .await
            .unwrap();
            let build_id = selected.build_id.unwrap();
            assert_eq!(
                selected.worker.unwrap().remote_base.as_deref(),
                original_base
            );
            let mut updated = worker.config.read().await.clone();
            updated.remote_base = Some("/mnt/replacement/rch".into());
            worker.update_config(updated).await;

            let recovered = BuildHistory::load_from_file(&path, 100).unwrap();
            let active = recovered.active_build(build_id).unwrap();
            let expected_root = original_base.unwrap_or("/fallback/staging");
            assert_eq!(
                active.requested_source_topology,
                Some(rch_common::SourceTopology {
                    canonical_root: expected_root.into(),
                    alias_root: expected_root.into(),
                })
            );
            assert_eq!(
                active
                    .worker_endpoint
                    .unwrap()
                    .config
                    .remote_base
                    .as_deref(),
                original_base,
                "recovery must retain None as well as explicit original overrides"
            );

            let mut changed = request;
            changed.project = "retarget-attempt".into();
            changed.source_topology = Some(rch_common::SourceTopology {
                canonical_root: "/different/request".into(),
                alias_root: "/different/request".into(),
            });
            let retry =
                handle_select_worker_with_wrapper(&ctx, changed, false, None, Some(wrapper))
                    .await
                    .unwrap();
            assert!(retry.worker.is_none());
            assert_eq!(worker.used_slots(), 1);
            assert_eq!(ctx.history.active_builds().len(), 1);
            assert!(ctx.history.active_build(build_id).is_some());
        }
    }

    #[tokio::test]
    async fn source_topology_refusal_is_durable_scoped_and_reported() {
        let _guard = test_guard!();
        let tmp = tempfile::tempdir().unwrap();
        let history_path = tmp.path().join("history.jsonl");
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        pool.add_worker(make_test_worker("worker2", 8)).await;
        let mut ctx = make_test_context(pool.clone());
        replace_test_history(
            &mut ctx,
            BuildHistory::new(100).with_persistence(history_path.clone()),
        );
        for id in ["worker1", "worker2"] {
            set_test_build_disk(&pool, id, 100.0).await;
        }
        let topology = rch_common::SourceTopology {
            canonical_root: "/Users/dispatcher/projects".into(),
            alias_root: "/dp".into(),
        };
        let mismatch = rch_common::SourceTopologyMismatch {
            topology: topology.clone(),
            detail: "conflicting alias base: /dp resolves to /data/projects, canonical resolves to /Users/dispatcher/projects".into(),
        };
        let ApiRequest::SelectWorker { request: pinned, .. } = parse_request(&format!(
            "GET /select-worker?project=topology-project&cores=1&worker=worker1&runtime=none&source_topology={}",
            urlencoding_encode(&serde_json::to_string(&topology).unwrap()),
        )).unwrap() else { panic!("selection expected"); };
        let wrapper = format!("rchw-{}", Uuid::new_v4());
        let admitted = handle_select_worker_with_wrapper(
            &ctx,
            pinned.clone(),
            false,
            None,
            Some(wrapper.clone()),
        )
        .await
        .unwrap();
        assert_eq!(admitted.worker.unwrap().id.as_str(), "worker1");
        let build_id = admitted.build_id.unwrap();
        let ApiRequest::ReleaseWorker(release) = parse_request(&format!(
            "POST /release-worker?worker=worker1&build_id={build_id}&local_wrapper_id={wrapper}&exit_code=1&worker_source_topology_mismatch={}",
            urlencoding_encode(&serde_json::to_string(&mismatch).unwrap()),
        )).unwrap() else { panic!("release expected"); };

        let release = *release;
        let mut wrong_owner = release.clone();
        wrong_owner.local_wrapper_id = Some("wrong-owner".into());
        assert!(handle_release_worker(&ctx, wrong_owner).await.is_err());
        assert!(ctx.history.source_topology_fences().is_empty());
        let mut wrong_mapping = release.clone();
        wrong_mapping
            .worker_source_topology_mismatch
            .as_mut()
            .unwrap()
            .topology
            .alias_root = "/unrelated-alias".into();
        assert!(
            handle_release_worker(&ctx, wrong_mapping.clone())
                .await
                .is_err()
        );
        assert!(ctx.history.source_topology_fences().is_empty());
        assert_eq!(
            ctx.history
                .active_build(build_id)
                .unwrap()
                .requested_source_topology
                .as_ref(),
            Some(&topology)
        );
        replace_test_history(
            &mut ctx,
            BuildHistory::load_from_file(&history_path, 100).unwrap(),
        );
        assert_eq!(
            ctx.history
                .active_build(build_id)
                .unwrap()
                .requested_source_topology
                .as_ref(),
            Some(&topology)
        );
        assert!(handle_release_worker(&ctx, wrong_mapping).await.is_err());
        assert!(ctx.history.source_topology_fences().is_empty());
        handle_release_worker(&ctx, release.clone()).await.unwrap();
        handle_release_worker(&ctx, release.clone()).await.unwrap();
        assert_eq!(ctx.history.source_topology_fences().len(), 1);
        assert!(ctx.history.active_builds().is_empty());
        let worker1 = pool.get(&WorkerId::new("worker1")).await.unwrap();
        assert_eq!(worker1.used_slots(), 0);

        let mut contradictory = release.clone();
        contradictory
            .worker_source_topology_mismatch
            .as_mut()
            .unwrap()
            .detail = "a different refusal".into();
        assert!(handle_release_worker(&ctx, contradictory).await.is_err());
        // Liveness/capabilities success cannot erase a requested-topology failure.
        let mut healthy_capabilities = worker1.capabilities().await;
        healthy_capabilities.projects_root_ok = Some(true);
        worker1.set_capabilities(healthy_capabilities).await;
        replace_test_history(
            &mut ctx,
            BuildHistory::load_from_file(&history_path, 100).unwrap(),
        );
        assert_eq!(ctx.history.source_topology_fences().len(), 1);
        for _ in 0..3 {
            let refused = handle_select_worker(&ctx, pinned.clone(), false, None)
                .await
                .unwrap();
            assert_eq!(refused.reason, SelectionReason::SourceTopologyIncompatible);
            assert!(refused.worker.is_none());
            assert!(refused.build_id.is_none());
            let diagnostic = refused
                .diagnostics
                .unwrap()
                .workers
                .into_iter()
                .find(|worker| worker.worker_id.as_str() == "worker1")
                .unwrap();
            assert!(
                diagnostic
                    .reason_codes
                    .iter()
                    .any(|code| code == "topology.source_incompatible")
            );
            assert!(
                diagnostic
                    .final_reason
                    .contains("/Users/dispatcher/projects")
            );
            assert!(diagnostic.final_reason.contains("--refresh"));
        }
        assert!(ctx.history.active_builds().is_empty());
        Arc::make_mut(&mut ctx.worker_selector).set_default_source_topology(topology.clone());
        let mut legacy = pinned.clone();
        legacy.source_topology = None;
        assert_eq!(
            handle_select_worker_dry_run(&ctx, &legacy).await.reason,
            SelectionReason::SourceTopologyIncompatible
        );
        let status = handle_status(&ctx).await.unwrap();
        let worker_status = status
            .workers
            .iter()
            .find(|worker| worker.id == "worker1")
            .unwrap();
        assert_eq!(
            worker_status.source_topology_mismatches,
            vec![mismatch.clone()]
        );
        let status_json = serde_json::to_value(worker_status).unwrap();
        assert_eq!(
            status_json["source_topology_mismatches"][0]["topology"]["canonical_root"],
            "/Users/dispatcher/projects"
        );
        assert!(status.issues.iter().any(|issue| {
            issue.summary.contains("/dp")
                && issue
                    .remediation
                    .as_ref()
                    .is_some_and(|action| action.contains("--refresh"))
        }));
        let capabilities = get_workers_capabilities(&ctx, false, None).await;
        assert_eq!(
            capabilities
                .workers
                .iter()
                .find(|worker| worker.id == "worker1")
                .unwrap()
                .source_topology_mismatches,
            vec![mismatch.clone()]
        );

        let mut automatic = pinned.clone();
        automatic.preferred_workers.clear();
        ctx.worker_selector
            .record_success("worker1", &automatic.project)
            .await;
        let fallback = handle_select_worker_dry_run(&ctx, &automatic).await;
        assert_eq!(fallback.worker.unwrap().id.as_str(), "worker2");
        let worker2 = pool.get(&WorkerId::new("worker2")).await.unwrap();
        assert!(worker2.reserve_slots(8).await);
        let busy = handle_select_worker_dry_run(&ctx, &automatic).await;
        assert!(busy.worker.is_none());
        assert_ne!(
            busy.reason,
            SelectionReason::SourceTopologyIncompatible,
            "a compatible worker can become available"
        );
        worker2.release_slots(8).await;

        let mut other_layout = pinned.clone();
        other_layout
            .source_topology
            .as_mut()
            .unwrap()
            .canonical_root = "/data/projects".into();
        assert_eq!(
            handle_select_worker_dry_run(&ctx, &other_layout)
                .await
                .worker
                .unwrap()
                .id
                .as_str(),
            "worker1"
        );

        let original_endpoint = worker1.config.read().await.clone();
        let mut replacement = original_endpoint.clone();
        replacement.host = "replacement-host".into();
        worker1.update_config(replacement).await;
        worker1
            .record_transport_result(true, Duration::from_secs(30), &Default::default())
            .await;
        worker1.apply_health_status(WorkerStatus::Healthy).await;
        set_test_build_disk(&pool, "worker1", 100.0).await;
        assert_eq!(
            handle_select_worker_dry_run(&ctx, &pinned)
                .await
                .worker
                .unwrap()
                .id
                .as_str(),
            "worker1",
            "old endpoint evidence must not exclude a replacement worker"
        );
        worker1.update_config(original_endpoint).await;
        worker1
            .record_transport_result(true, Duration::from_secs(30), &Default::default())
            .await;
        worker1.apply_health_status(WorkerStatus::Healthy).await;
        set_test_build_disk(&pool, "worker1", 100.0).await;
        assert_eq!(
            handle_select_worker_dry_run(&ctx, &pinned).await.reason,
            SelectionReason::SourceTopologyIncompatible
        );

        let fence = ctx.history.source_topology_fences().pop().unwrap();
        ctx.history.clear_source_topology_fence(&fence).unwrap();
        // A lost acknowledgment retried after successful revalidation must not
        // restore the old exclusion, and must still acknowledge the same owner.
        handle_release_worker(&ctx, release).await.unwrap();
        assert!(ctx.history.source_topology_fences().is_empty());
        assert_eq!(
            handle_select_worker_dry_run(&ctx, &pinned)
                .await
                .worker
                .unwrap()
                .id
                .as_str(),
            "worker1"
        );
        replace_test_history(
            &mut ctx,
            BuildHistory::load_from_file(&history_path, 100).unwrap(),
        );
        assert!(ctx.history.source_topology_fences().is_empty());
    }

    #[tokio::test]
    async fn source_topology_final_admission_rechecks_refusal_published_after_selection() {
        let _guard = test_guard!();
        for add_compatible_peer in [false, true] {
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("worker1", 8)).await;
            set_test_build_disk(&pool, "worker1", 100.0).await;
            let ctx = make_test_context(pool.clone());
            let topology = rch_common::SourceTopology {
                canonical_root: "/Users/dispatcher/projects".into(),
                alias_root: "/dp".into(),
            };
            let mismatch = rch_common::SourceTopologyMismatch {
                topology: topology.clone(),
                detail: "conflicting alias base".into(),
            };
            let ApiRequest::SelectWorker { mut request, .. } = parse_request(&format!(
                "GET /select-worker?project=refusing-owner&cores=1&source_topology={}",
                urlencoding_encode(&serde_json::to_string(&topology).unwrap()),
            ))
            .unwrap() else {
                panic!("selection expected");
            };
            let first_wrapper = format!("rchw-{}", Uuid::new_v4());
            let first = handle_select_worker_with_wrapper(
                &ctx,
                request.clone(),
                false,
                None,
                Some(first_wrapper.clone()),
            )
            .await
            .unwrap();
            let first_id = first.build_id.unwrap();
            request.project = "concurrent-new-owner".into();
            let next_wrapper = format!("rchw-{}", Uuid::new_v4());

            // The audit is published after the selector has chosen worker1.
            // Hold only that final publication to expose the real asynchronous
            // gap between choosing a candidate and committing its ownership.
            let audit = ctx.worker_selector.audit_log.write().await;
            let selecting = handle_select_worker_with_wrapper(
                &ctx,
                request,
                false,
                None,
                Some(next_wrapper.clone()),
            );
            tokio::pin!(selecting);
            // A cooperative-budget yield can otherwise stop selection before
            // the audit wait, while it still owns a cache read guard needed by
            // release. Only the held audit lock should suspend this fixture.
            tokio::task::unconstrained(std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(selecting.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            }))
            .await;
            let ApiRequest::ReleaseWorker(release) = parse_request(&format!(
                "POST /release-worker?worker=worker1&build_id={first_id}&local_wrapper_id={first_wrapper}&exit_code=1&worker_source_topology_mismatch={}",
                urlencoding_encode(&serde_json::to_string(&mismatch).unwrap()),
            )).unwrap() else { panic!("release expected"); };
            tokio::time::timeout(
                Duration::from_secs(5),
                handle_release_worker(&ctx, *release),
            )
            .await
            .unwrap()
            .unwrap();
            if add_compatible_peer {
                pool.add_worker(make_test_worker("worker2", 8)).await;
                set_test_build_disk(&pool, "worker2", 100.0).await;
            }
            drop(audit);
            let response = tokio::time::timeout(Duration::from_secs(5), selecting)
                .await
                .unwrap()
                .unwrap();
            let attempts: Vec<_> = ctx
                .worker_selector
                .get_audit_log(None)
                .await
                .into_iter()
                .filter(|entry| entry.project == "concurrent-new-owner")
                .collect();
            assert_eq!(
                attempts.len(),
                2,
                "stale selection must be reconsidered after final admission refuses it"
            );
            assert_eq!(
                attempts[0].selected_worker_id.as_deref(),
                Some("worker1"),
                "the paused request must have selected worker1 before the refusal was published"
            );
            assert_eq!(
                attempts[1].selected_worker_id.as_deref(),
                add_compatible_peer.then_some("worker2")
            );
            let worker1 = pool.get(&WorkerId::new("worker1")).await.unwrap();
            assert_eq!(
                worker1.used_slots(),
                0,
                "stale candidate reservation must be returned"
            );
            if add_compatible_peer {
                assert_eq!(response.worker.unwrap().id.as_str(), "worker2");
                assert!(response.build_id.is_some());
                assert_eq!(ctx.history.active_builds().len(), 1);
            } else {
                assert_eq!(response.reason, SelectionReason::SourceTopologyIncompatible);
                assert!(response.worker.is_none());
                assert!(response.build_id.is_none());
                assert!(ctx.history.active_builds().is_empty());
            }
            assert!(
                !ctx.history
                    .active_builds()
                    .iter()
                    .any(|build| build.worker_id == "worker1")
            );
        }
    }

    #[tokio::test]
    async fn source_topology_retargeted_report_stays_diagnostic_after_aba_and_restart() {
        let _guard = test_guard!();
        for restore_original_endpoint in [false, true] {
            let temporary = tempfile::tempdir().unwrap();
            let path = temporary.path().join("history.jsonl");
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("worker1", 8)).await;
            set_test_build_disk(&pool, "worker1", 100.0).await;
            let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
            let mut ctx = make_test_context(pool.clone());
            replace_test_history(
                &mut ctx,
                BuildHistory::new(100).with_persistence(path.clone()),
            );
            let mismatch = rch_common::SourceTopologyMismatch {
                topology: rch_common::SourceTopology {
                    canonical_root: "/Users/dispatcher/projects".into(),
                    alias_root: "/dp".into(),
                },
                detail: "conflicting alias base".into(),
            };
            let ApiRequest::SelectWorker { request, .. } = parse_request(&format!(
                "GET /select-worker?project=retargeted-owner&cores=1&source_topology={}",
                urlencoding_encode(&serde_json::to_string(&mismatch.topology).unwrap()),
            ))
            .unwrap() else {
                panic!("selection expected");
            };
            let wrapper = format!("rchw-{}", Uuid::new_v4());
            let selected = handle_select_worker_with_wrapper(
                &ctx,
                request,
                false,
                None,
                Some(wrapper.clone()),
            )
            .await
            .unwrap();
            let build_id = selected.build_id.unwrap();
            let original = worker.config.read().await.clone();
            let mut replacement = original.clone();
            replacement.host = "replacement.example".into();
            assert!(worker.update_config(replacement).await);
            if restore_original_endpoint {
                assert!(worker.update_config(original).await);
            }
            assert!(
                ctx.history
                    .active_build(build_id)
                    .unwrap()
                    .worker_endpoint
                    .unwrap()
                    .source_was_retargeted()
            );

            // Crash after recording the refusal but before completion. The
            // report-only decision must survive loss of the runtime generation
            // even when the current endpoint has returned to its old identity.
            ctx.history
                .record_source_topology_mismatch(build_id, "worker1", Some(&wrapper), &mismatch)
                .unwrap();
            assert!(ctx.history.source_topology_fences().is_empty());
            replace_test_history(&mut ctx, BuildHistory::load_from_file(&path, 100).unwrap());
            assert_eq!(
                ctx.history
                    .active_build(build_id)
                    .unwrap()
                    .source_topology_mismatch,
                Some(mismatch.clone())
            );
            let ApiRequest::ReleaseWorker(release) = parse_request(&format!(
                "POST /release-worker?worker=worker1&build_id={build_id}&local_wrapper_id={wrapper}&exit_code=1&worker_source_topology_mismatch={}",
                urlencoding_encode(&serde_json::to_string(&mismatch).unwrap()),
            )).unwrap() else { panic!("release expected"); };
            let release = *release;
            handle_release_worker(&ctx, release.clone()).await.unwrap();
            assert_eq!(worker.used_slots(), 0);
            assert!(ctx.history.active_builds().is_empty());
            assert!(ctx.history.source_topology_fences().is_empty());
            assert_eq!(
                ctx.history
                    .terminal_build(build_id, &wrapper)
                    .unwrap()
                    .exit_code,
                1
            );
            replace_test_history(&mut ctx, BuildHistory::load_from_file(&path, 100).unwrap());
            handle_release_worker(&ctx, release).await.unwrap();
            assert!(ctx.history.source_topology_fences().is_empty());
        }
    }

    #[tokio::test]
    async fn source_topology_legacy_row_completes_without_poisoning_an_unbound_mapping() {
        let _guard = test_guard!();
        for has_endpoint in [false, true] {
            let temporary = tempfile::tempdir().unwrap();
            let path = temporary.path().join("history.jsonl");
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("worker1", 8)).await;
            set_test_build_disk(&pool, "worker1", 100.0).await;
            let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
            let mut ctx = make_test_context(pool.clone());
            replace_test_history(
                &mut ctx,
                BuildHistory::new(100).with_persistence(path.clone()),
            );
            let wrapper = format!("rchw-{}", Uuid::new_v4());
            assert!(worker.reserve_slots(1).await);
            // Pre-upgrade rows retain their wrapper but may also predate saved
            // endpoint coordinates. Neither shape proves a requested topology.
            let old = ctx
                .history
                .try_start_active_build_with_waiter(
                    "legacy-project".into(),
                    "worker1".into(),
                    "cargo check".into(),
                    std::process::id(),
                    Some(wrapper.clone()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    if has_endpoint {
                        Some(worker.endpoint_snapshot().await)
                    } else {
                        None
                    },
                )
                .unwrap()
                .unwrap();
            assert!(
                serde_json::to_value(&old)
                    .unwrap()
                    .get("requested_source_topology")
                    .is_none()
            );
            replace_test_history(&mut ctx, BuildHistory::load_from_file(&path, 100).unwrap());
            let mismatch = rch_common::SourceTopologyMismatch {
                topology: rch_common::SourceTopology {
                    canonical_root: "/configured/projects".into(),
                    alias_root: "/dp".into(),
                },
                detail: "conflicting alias base".into(),
            };
            let ApiRequest::ReleaseWorker(release) = parse_request(&format!(
            "POST /release-worker?worker=worker1&build_id={}&local_wrapper_id={wrapper}&exit_code=1&worker_source_topology_mismatch={}",
            old.id, urlencoding_encode(&serde_json::to_string(&mismatch).unwrap()),
        )).unwrap() else { panic!("release expected"); };
            let release = *release;
            ctx.history
                .record_source_topology_mismatch(old.id, "worker1", Some(&wrapper), &mismatch)
                .unwrap();
            replace_test_history(&mut ctx, BuildHistory::load_from_file(&path, 100).unwrap());
            handle_release_worker(&ctx, release.clone()).await.unwrap();
            assert_eq!(worker.used_slots(), 0);
            assert!(ctx.history.active_builds().is_empty());
            assert!(ctx.history.source_topology_fences().is_empty());
            assert_eq!(
                ctx.history
                    .terminal_build(old.id, &wrapper)
                    .unwrap()
                    .exit_code,
                1
            );
            replace_test_history(&mut ctx, BuildHistory::load_from_file(&path, 100).unwrap());
            handle_release_worker(&ctx, release.clone()).await.unwrap();
            assert!(ctx.history.source_topology_fences().is_empty());

            // A new admission from a legacy client still receives the daemon's
            // configured scope atomically; only pre-upgrade rows lack this proof.
            Arc::make_mut(&mut ctx.worker_selector)
                .set_default_source_topology(mismatch.topology.clone());
            let ApiRequest::SelectWorker { request, .. } =
                parse_request("GET /select-worker?project=legacy-client&cores=1").unwrap()
            else {
                panic!("selection expected");
            };
            assert!(request.source_topology.is_none());
            let new_wrapper = format!("rchw-{}", Uuid::new_v4());
            let selected = handle_select_worker_with_wrapper(
                &ctx,
                request,
                false,
                None,
                Some(new_wrapper.clone()),
            )
            .await
            .unwrap();
            let new_id = selected.build_id.unwrap();
            assert_eq!(
                ctx.history
                    .active_build(new_id)
                    .unwrap()
                    .requested_source_topology,
                Some(mismatch.topology.clone())
            );
            let mut bound_release = release.clone();
            bound_release.build_id = Some(new_id);
            bound_release.local_wrapper_id = Some(new_wrapper);
            handle_release_worker(&ctx, bound_release).await.unwrap();
            handle_release_worker(&ctx, release).await.unwrap();
            assert_eq!(ctx.history.source_topology_fences().len(), 1);
            assert_eq!(ctx.history.source_topology_fences()[0].build_id, new_id);
        }
    }

    #[tokio::test]
    async fn source_topology_refusal_requires_an_owned_preexecution_endpoint() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool.clone());
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        let mismatch = rch_common::SourceTopologyMismatch {
            topology: rch_common::SourceTopology {
                canonical_root: "/projects".into(),
                alias_root: "/dp".into(),
            },
            detail: "conflicting alias base".into(),
        };
        let build = ctx
            .history
            .try_start_active_build_with_waiter(
                "test".into(),
                "worker1".into(),
                "cargo check".into(),
                12345,
                Some("owner".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        ctx.history
            .record_build_heartbeat(BuildHeartbeatRequest {
                build_id: build.id,
                worker_id: WorkerId::new("worker1"),
                local_wrapper_id: Some("owner".into()),
                hook_pid: None,
                remote_pgid_file: None,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: None,
                progress_percent: None,
            })
            .expect("owned execution heartbeat accepted");
        assert!(
            ctx.history
                .record_source_topology_mismatch(build.id, "worker1", Some("owner"), &mismatch)
                .is_err()
        );
        assert!(ctx.history.source_topology_fences().is_empty());
        assert!(ctx.history.active_build(build.id).is_some());
    }

    #[tokio::test]
    async fn source_topology_scoped_probe_is_visible_without_global_worker_quarantine() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("layout-worker", 8)).await;
        let ctx = make_test_context(pool.clone());
        let worker = pool.get(&WorkerId::new("layout-worker")).await.unwrap();
        worker
            .set_capabilities(WorkerCapabilities {
                projects_root_ok: Some(false),
                projects_root_topology: Some(rch_common::SourceTopology {
                    canonical_root: "/projects".into(),
                    alias_root: "/dp".into(),
                }),
                projects_root_issue: Some("alias_wrong_target:/other".into()),
                ..Default::default()
            })
            .await;
        let status = handle_status(&ctx).await.unwrap();
        let reported = status
            .workers
            .iter()
            .find(|worker| worker.id == "layout-worker")
            .unwrap();
        assert_eq!(reported.status, "healthy");
        assert_eq!(reported.source_topology_mismatches.len(), 1);
        assert!(
            reported.source_topology_mismatches[0]
                .detail
                .starts_with("worker capability probe")
        );
        assert!(ctx.history.source_topology_fences().is_empty());
        let capabilities = get_workers_capabilities(&ctx, false, None).await;
        assert_eq!(
            capabilities.workers[0].source_topology_mismatches,
            reported.source_topology_mismatches
        );
    }

    fn disk_fault_release_request(build_id: u64) -> ReleaseRequest {
        ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            local_wrapper_id: Some("disk-owner".into()),
            worker_id: WorkerId::new("worker1"),
            slots: 2,
            build_id: Some(build_id),
            exit_code: Some(101),
            duration_ms: Some(50),
            bytes_transferred: None,
            timing: None,
            worker_fault: true,
            worker_disk_full: true,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: vec!["/build-volume/rch".into()],
        }
    }

    #[tokio::test]
    async fn disk_fault_restart_replays_either_commit_boundary_without_duplicate_quarantine() {
        let _guard = test_guard!();
        for bypass_was_committed in [false, true] {
            let temporary = tempfile::tempdir().unwrap();
            let history_path = temporary.path().join("history.jsonl");
            let store_path = temporary.path().join("bypasses.json");
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("worker1", 8)).await;
            let mut ctx = make_test_context(pool);
            replace_test_history(
                &mut ctx,
                BuildHistory::new(10).with_persistence(history_path.clone()),
            );
            ctx.bypass_store = Some(Arc::new(tokio::sync::Mutex::new(
                BypassRecordStore::with_path(&store_path),
            )));
            let worker = ctx.pool.get(&WorkerId::new("worker1")).await.unwrap();
            let build = ctx
                .history
                .try_start_active_build_with_waiter(
                    "disk-project".into(),
                    "worker1".into(),
                    "cargo build".into(),
                    12345,
                    Some("disk-owner".into()),
                    2,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            // Crash frontier one: the real ownership transaction completed,
            // but no worker quarantine has yet been written.
            ctx.history
                .complete_durable_with_disk_fault(
                    build.id,
                    "worker1",
                    Some("disk-owner"),
                    crate::history::BuildCompletion {
                        exit_code: 101,
                        duration_ms: Some(50),
                        disk_peak_output_bytes: None,
                        disk_peak_growth_bytes: None,
                        disk_observation: None,
                        bytes_transferred: None,
                        timing: None,
                        cancellation: None,
                    },
                    Some(vec!["/build-volume/rch".into()]),
                    false,
                )
                .unwrap()
                .unwrap();
            let fault = ctx.history.pending_disk_fault(build.id).unwrap();
            let before = if bypass_was_committed {
                let worker = ctx.pool.get(&WorkerId::new("worker1")).await.unwrap();
                // Crash frontier two: the real bypass producer fsynced its
                // record, then completion acknowledgment was interrupted.
                assert!(
                    crate::bypass_recovery_service::record_worker_disk_bypass(
                        ctx.bypass_store.as_ref().unwrap(),
                        Some(&worker),
                        "worker1",
                        &fault.incident_id,
                        &fault.roots,
                        "disk exhausted",
                        fault.reported_unix_ms,
                        || Err(std::io::Error::other("interrupted before acknowledgment")),
                    )
                    .await
                    .is_err()
                );
                Some(
                    BypassRecordStore::load(&store_path)
                        .get("worker1")
                        .unwrap()
                        .clone(),
                )
            } else {
                None
            };
            drop(ctx);

            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("worker1", 8)).await;
            let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
            // An unrelated recovered build still owns this capacity. Fault
            // replay must never release it on behalf of the terminal build.
            assert!(worker.reserve_slots(3).await);
            let mut restored = make_test_context(pool);
            replace_test_history(
                &mut restored,
                BuildHistory::load_from_file(&history_path, 10).unwrap(),
            );
            let store = Arc::new(tokio::sync::Mutex::new(BypassRecordStore::load(
                &store_path,
            )));
            restored.bypass_store = Some(store.clone());
            assert!(restored.history.active_builds().is_empty());
            replay_pending_disk_faults(&restored).await.unwrap();
            assert_eq!(worker.used_slots(), 3);
            assert!(!worker.lifecycle().await.is_schedulable());
            let after = store.lock().await.get("worker1").unwrap().clone();
            assert_eq!(after.disk_roots, ["/build-volume/rch"]);
            if let Some(before) = before {
                assert_eq!(
                    after, before,
                    "replay must not advance failure/backoff or replace evidence"
                );
            }
            assert!(!restored.history.has_pending_disk_fault("worker1"));
            assert!(
                BuildHistory::load_from_file(&history_path, 10)
                    .unwrap()
                    .pending_disk_faults()
                    .is_empty()
            );

            let mut duplicate = disk_fault_release_request(build.id);
            duplicate.worker_disk_roots = vec!["../invalid-new-retry-root".into()];
            handle_release_worker(&restored, duplicate.clone())
                .await
                .unwrap();
            assert_eq!(store.lock().await.get("worker1"), Some(&after));
            // Once newer recovery has removed the bypass, old completion
            // retries and another restart cannot put the worker back into it.
            store.lock().await.remove("worker1").unwrap();
            worker.recover_to_canary().await.unwrap();
            worker.promote_from_canary().await.unwrap();
            replace_test_history(
                &mut restored,
                BuildHistory::load_from_file(&history_path, 10).unwrap(),
            );
            replay_pending_disk_faults(&restored).await.unwrap();
            handle_release_worker(&restored, duplicate).await.unwrap();
            assert!(!store.lock().await.contains("worker1"));
            assert!(worker.lifecycle().await.is_schedulable());
            assert_eq!(worker.used_slots(), 3);
        }
    }

    #[tokio::test]
    async fn disk_fault_failed_bypass_write_retains_intent_and_retry_releases_no_other_slots() {
        let _guard = test_guard!();
        let temporary = tempfile::tempdir().unwrap();
        let history_path = temporary.path().join("history.jsonl");
        let store_path = temporary.path().join("bypasses.json");
        // A real rename failure, with no mocked persistence success.
        std::fs::create_dir(&store_path).unwrap();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        assert!(worker.reserve_slots(5).await);
        let mut ctx = make_test_context(pool);
        replace_test_history(
            &mut ctx,
            BuildHistory::new(10).with_persistence(history_path.clone()),
        );
        let store = Arc::new(tokio::sync::Mutex::new(BypassRecordStore::with_path(
            &store_path,
        )));
        ctx.bypass_store = Some(store.clone());
        let build = ctx
            .history
            .try_start_active_build_with_waiter(
                "disk-project".into(),
                "worker1".into(),
                "cargo build".into(),
                12345,
                Some("disk-owner".into()),
                2,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        let mut request = disk_fault_release_request(build.id);
        request.worker_disk_roots = vec!["../bad".into()];
        assert!(handle_release_worker(&ctx, request).await.is_err());
        assert!(ctx.history.active_build(build.id).is_some());
        assert_eq!(worker.used_slots(), 5);

        let request = disk_fault_release_request(build.id);
        assert!(handle_release_worker(&ctx, request.clone()).await.is_err());
        assert_eq!(worker.used_slots(), 3);
        assert!(ctx.history.active_build(build.id).is_none());
        assert!(ctx.history.has_pending_disk_fault("worker1"));
        assert!(
            BuildHistory::load_from_file(&history_path, 10)
                .unwrap()
                .has_pending_disk_fault("worker1")
        );
        assert!(!worker.lifecycle().await.is_schedulable());
        let recorded = store.lock().await.get("worker1").unwrap().clone();
        std::fs::rename(
            &store_path,
            temporary.path().join("preserved-rename-obstacle"),
        )
        .unwrap();
        handle_release_worker(&ctx, request).await.unwrap();
        assert_eq!(worker.used_slots(), 3);
        assert!(!ctx.history.has_pending_disk_fault("worker1"));
        assert_eq!(
            BypassRecordStore::load(&store_path).get("worker1"),
            Some(&recorded)
        );
    }

    #[tokio::test]
    async fn late_disk_faults_archive_exact_incidents_without_quarantining_replacements() {
        for change in [
            "retarget",
            "aba",
            "restart",
            "legacy",
            "retarget_then_remove",
        ] {
            for durable_store in [false, true] {
                let temporary = tempfile::tempdir().unwrap();
                let history_path = temporary.path().join("history.jsonl");
                let store_path = temporary.path().join("bypasses.json");
                let original = make_test_worker("worker1", 8);
                let pool = WorkerPool::new();
                pool.add_worker(original.clone()).await;
                let mut worker = pool.get(&original.id).await.unwrap();
                let mut ctx = make_test_context(pool);
                replace_test_history(
                    &mut ctx,
                    BuildHistory::new(100).with_persistence(history_path.clone()),
                );
                if durable_store {
                    ctx.bypass_store = Some(Arc::new(tokio::sync::Mutex::new(
                        BypassRecordStore::with_path(&store_path),
                    )));
                }
                let build = ctx
                    .history
                    .try_start_active_build_with_waiter(
                        "old-volume".into(),
                        original.id.to_string(),
                        "cargo build".into(),
                        0,
                        Some("disk-owner".into()),
                        2,
                        rch_common::BuildLocation::Remote,
                        None,
                        crate::disk_pressure::DiskHeadroomAdmission::default(),
                        if change == "legacy" {
                            None
                        } else {
                            Some(worker.endpoint_snapshot().await)
                        },
                    )
                    .unwrap()
                    .unwrap();
                let other = ctx.history.start_active_build(
                    "other-build".into(),
                    original.id.to_string(),
                    "cargo check".into(),
                    0,
                    1,
                    rch_common::BuildLocation::Remote,
                );
                assert!(worker.reserve_slots(3).await);
                let mut replacement = original.clone();
                replacement.host = "replacement.example".into();
                if change == "restart" {
                    ctx.history
                        .complete_durable_with_disk_fault(
                            build.id,
                            "worker1",
                            Some("disk-owner"),
                            crate::history::BuildCompletion {
                                exit_code: 101,
                                duration_ms: None,
                                disk_peak_output_bytes: None,
                                disk_peak_growth_bytes: None,
                                disk_observation: None,
                                bytes_transferred: None,
                                timing: None,
                                cancellation: None,
                            },
                            Some(vec!["/build-volume/rch".into()]),
                            false,
                        )
                        .unwrap()
                        .unwrap();
                    replace_test_history(
                        &mut ctx,
                        BuildHistory::load_from_file(&history_path, 100).unwrap(),
                    );
                    ctx.pool = WorkerPool::new();
                    ctx.pool.add_worker(replacement).await;
                    worker = ctx.pool.get(&original.id).await.unwrap();
                    for active in ctx.history.active_builds() {
                        ctx.pool
                            .restore_recovered_slots(&original.id, active.slots)
                            .await
                            .unwrap();
                    }
                    replay_pending_disk_faults(&ctx).await.unwrap();
                } else {
                    ctx.pool.add_worker(replacement).await;
                    if change == "aba" {
                        ctx.pool.add_worker(original.clone()).await;
                    } else if change == "retarget_then_remove" {
                        // Retirement may preserve an unchanged endpoint's
                        // obligation, but must not erase a known retarget.
                        assert!(ctx.pool.remove_worker(&original.id).await);
                        ctx.pool.add_worker(original.clone()).await;
                        worker = ctx.pool.get(&original.id).await.unwrap();
                        for active in ctx.history.active_builds() {
                            ctx.pool
                                .restore_recovered_slots(&original.id, active.slots)
                                .await
                                .unwrap();
                        }
                    }
                    worker.apply_health_status(WorkerStatus::Healthy).await;
                    handle_release_worker(&ctx, disk_fault_release_request(build.id))
                        .await
                        .unwrap();
                }
                assert!(
                    worker.lifecycle().await.is_schedulable(),
                    "{change}/{durable_store}"
                );
                assert_eq!(worker.used_slots(), 1);
                assert!(ctx.history.active_build(other.id).is_some());
                assert!(ctx.history.active_build(build.id).is_none());
                assert!(ctx.history.pending_disk_fault(build.id).is_none());
                let archived = ctx.history.unapplied_disk_fault(build.id).unwrap();
                assert_eq!(archived.roots, ["/build-volume/rch"]);
                assert_eq!(archived.worker_endpoint.is_none(), change == "legacy");
                if let Some(endpoint) = archived.worker_endpoint.as_ref() {
                    assert!(endpoint.matches_config(&original));
                }
                assert!(!BypassRecordStore::load(&store_path).contains("worker1"));

                // An archived stale fault remains evidence when the old
                // coordinates return in a later daemon; it never replays.
                replace_test_history(
                    &mut ctx,
                    BuildHistory::load_from_file(&history_path, 100).unwrap(),
                );
                ctx.pool = WorkerPool::new();
                ctx.pool.add_worker(original.clone()).await;
                worker = ctx.pool.get(&original.id).await.unwrap();
                for active in ctx.history.active_builds() {
                    ctx.pool
                        .restore_recovered_slots(&original.id, active.slots)
                        .await
                        .unwrap();
                }
                replay_pending_disk_faults(&ctx).await.unwrap();
                let mut duplicate = disk_fault_release_request(build.id);
                duplicate.worker_disk_roots = vec!["../injected-retry-root".into()];
                handle_release_worker(&ctx, duplicate).await.unwrap();
                assert!(worker.lifecycle().await.is_schedulable());
                assert_eq!(worker.used_slots(), 1);
                assert_eq!(ctx.history.unapplied_disk_fault(build.id), Some(archived));
                assert!(!BypassRecordStore::load(&store_path).contains("worker1"));
            }
        }
    }

    #[tokio::test]
    async fn test_handle_release_worker_basic() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;

        // Reserve some slots first
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        let reserved = worker.reserve_slots(4).await;
        assert!(reserved);

        let ctx = make_test_context(pool.clone());

        let request = ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            local_wrapper_id: None,
            worker_id: WorkerId::new("worker1"),
            slots: 4,
            build_id: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            exit_code: None,
            duration_ms: None,
            bytes_transferred: None,
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        };

        let result = handle_release_worker(&ctx, request).await;
        assert!(result.is_err());
        // An unowned legacy request cannot free another build's reservation.
        assert_eq!(worker.available_slots().await, 4);
    }

    /// Select a build the way every client since v1.0.56 does: with a wrapper
    /// identity and this test process as its hook process.
    async fn select_wrapper_owned_build(ctx: &DaemonContext, worker_id: &str) -> (u64, String) {
        let wrapper = format!("rchw-{}", Uuid::new_v4());
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "legacy-client-project".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new(worker_id)],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(crate::history::observable_test_process_id()),
        };
        let response =
            handle_select_worker_with_wrapper(ctx, request, false, None, Some(wrapper.clone()))
                .await
                .unwrap();
        assert_eq!(response.worker.unwrap().id.as_str(), worker_id);
        (response.build_id.unwrap(), wrapper)
    }

    fn observe_test_execution(ctx: &DaemonContext, build_id: u64) {
        let state = ctx.history.active_build(build_id).unwrap();
        ctx.history
            .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                build_id,
                worker_id: WorkerId::new(state.worker_id),
                hook_pid: None,
                local_wrapper_id: state.local_wrapper_id,
                remote_pgid_file: None,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: Some(1),
                progress_percent: None,
            })
            .expect("completed build fixture entered execution");
    }

    /// Serve one request over a real socket pair, so the daemon reads its peer
    /// from the kernel exactly as it does in production.
    async fn serve_socket_request(ctx: &DaemonContext, line: &str) -> (Result<()>, String) {
        let (mut client, server) = UnixStream::pair().unwrap();
        let peer_pid = server.peer_cred().unwrap().pid().unwrap();
        assert_eq!(
            u32::try_from(peer_pid).unwrap(),
            crate::history::observable_test_process_id(),
            "the socket peer and the procfs identity must name this test process"
        );
        let (shutdown_tx, _) = tokio::sync::mpsc::channel(1);
        let connection = tokio::spawn(handle_connection(server, ctx.clone(), shutdown_tx));
        client.write_all(line.as_bytes()).await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        (connection.await.unwrap(), response)
    }

    /// GH #119: v1.0.56-v2.0.x clients select with `local_wrapper_id` but
    /// release without it. The build's own client process must still be able
    /// to release it, over the real socket route and with the v2.0.x request
    /// line byte for byte.
    #[tokio::test]
    async fn legacy_client_release_without_wrapper_frees_its_own_build() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("legacy", 8)).await;
        set_test_build_disk(&pool, "legacy", 100.0).await;
        let ctx = make_test_context(pool.clone());
        let worker = pool.get(&WorkerId::new("legacy")).await.unwrap();
        let (build_id, wrapper) = select_wrapper_owned_build(&ctx, "legacy").await;
        assert_eq!(worker.used_slots(), 4);

        let (result, response) = serve_socket_request(
            &ctx,
            &format!(
                "POST /release-worker?worker=legacy&slots=4&build_id={build_id}&exit_code=0\n"
            ),
        )
        .await;
        result.unwrap();
        assert!(response.starts_with("HTTP/1.0 200"), "{response}");
        assert_eq!(worker.used_slots(), 0);
        assert!(ctx.history.active_build(build_id).is_none());
        // The terminal receipt keeps the recorded owner: the same release
        // presented by that owner is an acknowledged repeat.
        assert!(
            ctx.history
                .complete_durable(
                    build_id,
                    "legacy",
                    Some(&wrapper),
                    crate::history::BuildCompletion {
                        exit_code: 0,
                        duration_ms: None,
                        bytes_transferred: None,
                        disk_peak_output_bytes: None,
                        disk_peak_growth_bytes: None,
                        disk_observation: None,
                        timing: None,
                        cancellation: None,
                    },
                )
                .unwrap()
                .is_none()
        );
    }

    /// GH #119: the legacy acceptance is no ownership bypass. A wrapper-less
    /// release from any process but the build's client, one naming another
    /// worker, and a current client's wrong wrapper (even from the owner
    /// process) are all still refused, and the slots stay reserved.
    #[tokio::test]
    async fn release_without_wrapper_is_refused_unless_the_builds_own_client_sends_it() {
        use rch_common::process_identity::ProcessStart;
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("legacy", 8)).await;
        pool.add_worker(make_test_worker("other", 8)).await;
        set_test_build_disk(&pool, "legacy", 100.0).await;
        let ctx = make_test_context(pool.clone());
        let worker = pool.get(&WorkerId::new("legacy")).await.unwrap();
        let (build_id, wrapper) = select_wrapper_owned_build(&ctx, "legacy").await;
        let owner = MaintenancePeer::capture(
            i32::try_from(crate::history::observable_test_process_id()).ok(),
        )
        .unwrap();
        let mut recycled = owner.clone();
        recycled.identity.start = match recycled.identity.start {
            ProcessStart::Linux { ticks } => ProcessStart::Linux { ticks: ticks + 1 },
            ProcessStart::Darwin {
                seconds,
                microseconds,
            } => ProcessStart::Darwin {
                seconds: seconds + 1,
                microseconds,
            },
        };
        let mut other_pid = owner.clone();
        other_pid.pid += 1;
        let release = |worker_id: &str, local_wrapper_id: Option<&str>| ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            local_wrapper_id: local_wrapper_id.map(str::to_owned),
            worker_id: WorkerId::new(worker_id),
            slots: 4,
            build_id: Some(build_id),
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            exit_code: Some(0),
            duration_ms: None,
            bytes_transferred: None,
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        };

        for (case, request, peer) in [
            ("no peer", release("legacy", None), None),
            ("recycled PID", release("legacy", None), Some(&recycled)),
            ("another process", release("legacy", None), Some(&other_pid)),
            ("another worker", release("other", None), Some(&owner)),
            (
                "wrong wrapper from the owner",
                release("legacy", Some("rchw-not-the-owner")),
                Some(&owner),
            ),
        ] {
            assert!(
                handle_release_worker_from(&ctx, request, peer, false)
                    .await
                    .is_err(),
                "{case}: release must be refused"
            );
            assert_eq!(worker.used_slots(), 4, "{case}: slots must stay reserved");
            assert!(ctx.history.active_build(build_id).is_some(), "{case}");
        }

        // The current protocol is unchanged: the owner's wrapper releases it.
        handle_release_worker_from(
            &ctx,
            release("legacy", Some(&wrapper)),
            Some(&recycled),
            false,
        )
        .await
        .unwrap();
        assert_eq!(worker.used_slots(), 0);
        assert!(ctx.history.active_build(build_id).is_none());
    }

    #[tokio::test]
    async fn test_handle_release_worker_with_build_completion() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;

        let ctx = make_test_context(pool.clone());

        // Start a build first using the correct API
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        let build = ctx
            .history
            .try_start_active_build_with_waiter(
                "test-project".to_string(),
                "worker1".to_string(),
                "cargo build".to_string(),
                12345,
                None,
                4,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        let build_id = build.id;

        // Reserve slots
        worker.reserve_slots(4).await;
        observe_test_execution(&ctx, build_id);

        let request = ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            local_wrapper_id: None,
            worker_id: WorkerId::new("worker1"),
            slots: 4,
            build_id: Some(build_id),
            exit_code: Some(0),
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            duration_ms: Some(5000),
            bytes_transferred: Some(1024 * 1024),
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        };

        let result = handle_release_worker(&ctx, request).await;
        assert!(result.is_ok());

        // Verify build was completed in history
        let recent = ctx.history.recent(10);
        let completed = recent.iter().find(|b| b.id == build_id);
        assert!(completed.is_some());
        assert_eq!(completed.unwrap().exit_code, 0);

        let stats = worker.circuit_stats().await;
        assert_eq!(stats.error_rate(), 0.0);
        assert_eq!(stats.recent_results(), &[true]);
        assert_eq!(
            ctx.worker_selector
                .get_fallback_worker("test-project")
                .await,
            Some("worker1".to_string())
        );
    }

    #[tokio::test]
    async fn successful_preparation_releases_once_without_compiler_feedback() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool.clone());
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        worker
            .record_failure(Some("prior compiler failure".into()))
            .await;
        let wrapper = "source-only-owner";
        let build = ctx
            .history
            .try_start_active_build_with_waiter(
                "source-project".into(),
                "worker1".into(),
                "cargo build".into(),
                12345,
                Some(wrapper.into()),
                2,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        assert!(!build.remote_command_started());
        assert!(worker.reserve_slots(2).await);
        let mut events = ctx.events.subscribe();
        let release = ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            local_wrapper_id: Some(wrapper.into()),
            worker_id: WorkerId::new("worker1"),
            slots: 2,
            build_id: Some(build.id),
            exit_code: Some(0),
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            duration_ms: None,
            bytes_transferred: Some(1024),
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        };
        let mut forged = release.clone();
        forged.local_wrapper_id = Some("different-owner".into());
        assert!(handle_release_worker(&ctx, forged).await.is_err());
        assert_eq!(worker.used_slots(), 2);
        assert!(ctx.history.active_build(build.id).is_some());

        handle_release_worker(&ctx, release.clone()).await.unwrap();
        assert_eq!(worker.used_slots(), 0);
        assert!(ctx.history.active_build(build.id).is_none());
        assert_eq!(
            ctx.history
                .terminal_build(build.id, wrapper)
                .unwrap()
                .exit_code,
            0
        );
        assert!(ctx.history.recent(10).is_empty());
        assert_eq!(worker.circuit_stats().await.recent_results(), &[false]);
        assert_eq!(
            ctx.worker_selector
                .get_fallback_worker("source-project")
                .await,
            None
        );
        assert_eq!(
            ctx.worker_selector
                .get_pinned_worker("source-project")
                .await,
            None
        );
        assert_eq!(
            ctx.worker_selector
                .cache_warmth(
                    "worker1",
                    "source-project",
                    crate::selection::CacheUse::Build
                )
                .await,
            0.0
        );
        let event: serde_json::Value = serde_json::from_str(&events.try_recv().unwrap()).unwrap();
        assert_eq!(event["event"], "build_preparation_completed");
        assert_eq!(event["data"]["build_id"], build.id);

        assert!(worker.reserve_slots(1).await);
        handle_release_worker(&ctx, release).await.unwrap();
        assert_eq!(
            worker.used_slots(),
            1,
            "duplicate release cannot free a later reservation"
        );
        assert!(
            events.try_recv().is_err(),
            "a duplicate produces no second terminal event"
        );
    }

    #[tokio::test]
    async fn completed_build_feedback_is_bound_but_slot_release_survives_retarget_and_restart() {
        for change in ["unchanged", "retarget", "aba", "restart", "legacy"] {
            let directory = tempfile::tempdir().unwrap();
            let history_path = directory.path().join("history.jsonl");
            let original = make_test_worker("bound-completion", 8);
            let pool = WorkerPool::new();
            pool.add_worker(original.clone()).await;
            set_test_build_disk(&pool, original.id.as_str(), 100.0).await;
            let mut worker = pool.get(&original.id).await.unwrap();
            let mut ctx = make_test_context(pool.clone());
            replace_test_history(
                &mut ctx,
                BuildHistory::new(100).with_persistence(history_path.clone()),
            );
            let other = ctx.history.start_active_build(
                "other-build".into(),
                original.id.to_string(),
                "cargo check".into(),
                0,
                1,
                rch_common::BuildLocation::Remote,
            );
            assert!(worker.reserve_slots(1).await);

            let build_id = if change == "legacy" {
                assert!(worker.reserve_slots(2).await);
                ctx.history
                    .start_active_build(
                        "finished-build".into(),
                        original.id.to_string(),
                        "cargo build".into(),
                        0,
                        2,
                        rch_common::BuildLocation::Remote,
                    )
                    .id
            } else {
                let response = handle_select_worker(
                    &ctx,
                    SelectionRequest {
                        source_topology: None,
                        isolated_source: false,
                        disk_observation_version: 0,
                        job_mode: false,
                        project: "finished-build".into(),
                        command: Some("cargo build".into()),
                        command_priority: CommandPriority::Normal,
                        estimated_cores: 2,
                        disk_headroom_gib: 0,
                        preferred_workers: vec![],
                        toolchain: None,
                        required_runtime: RequiredRuntime::default(),
                        classification_duration_us: None,
                        hook_pid: None,
                        required_tools: Vec::new(),
                    },
                    false,
                    None,
                )
                .await
                .unwrap();
                let selected = response.worker.unwrap();
                let id = response.build_id.unwrap();
                let active = ctx.history.active_build(id).unwrap();
                let endpoint = active.worker_endpoint.as_ref().unwrap();
                assert_eq!(endpoint.config.id, selected.id);
                assert_eq!(endpoint.config.host, selected.host);
                assert_eq!(endpoint.config.user, selected.user);
                assert_eq!(endpoint.config.identity_file, selected.identity_file);
                assert_eq!(
                    rch_common::declared_os(&endpoint.config.tags),
                    selected.declared_os
                );
                id
            };
            assert_eq!(worker.used_slots(), 3);
            observe_test_execution(&ctx, build_id);
            if matches!(change, "retarget" | "aba") {
                let mut replacement = original.clone();
                replacement.host = "replacement.host".into();
                pool.add_worker(replacement).await;
                if change == "aba" {
                    pool.add_worker(original.clone()).await;
                }
            } else if change == "restart" {
                replace_test_history(
                    &mut ctx,
                    BuildHistory::load_from_file(&history_path, 100).unwrap(),
                );
                ctx.pool = WorkerPool::new();
                ctx.pool.add_worker(original.clone()).await;
                worker = ctx.pool.get(&original.id).await.unwrap();
                for active in ctx.history.active_builds() {
                    worker.restore_slots(active.slots).unwrap();
                }
            }
            worker
                .record_failure(Some("current endpoint evidence".into()))
                .await;
            let release = ReleaseRequest {
                worker_source_topology_mismatch: None,
                transfer: None,
                local_wrapper_id: None,
                worker_id: original.id.clone(),
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                slots: 999,
                build_id: Some(build_id),
                exit_code: Some(0),
                duration_ms: None,
                bytes_transferred: None,
                timing: None,
                worker_fault: false,
                worker_disk_full: false,
                worker_live_checkout_refused: false,
                worker_source_busy: false,
                worker_disk_roots: Vec::new(),
            };
            handle_release_worker(&ctx, release.clone()).await.unwrap();
            assert_eq!(
                worker.used_slots(),
                1,
                "{change}: release follows exact ownership"
            );
            let stats = worker.circuit_stats().await;
            assert_eq!(
                stats.consecutive_failures(),
                u32::from(change != "unchanged"),
                "{change}"
            );
            assert_eq!(
                ctx.worker_selector
                    .get_fallback_worker("finished-build")
                    .await,
                (change == "unchanged").then(|| original.id.to_string()),
                "{change}: old ownership cannot pin the current worker"
            );
            handle_release_worker(&ctx, release).await.unwrap();
            assert_eq!(
                worker.used_slots(),
                1,
                "{change}: duplicate completion released another build"
            );
            assert!(ctx.history.active_build(other.id).is_some());
            assert!(ctx.history.active_build(build_id).is_none());
            assert_eq!(ctx.history.recent(10).len(), 1);
        }
    }

    #[tokio::test]
    async fn test_handle_release_worker_uses_active_build_slots() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;

        let ctx = make_test_context(pool.clone());
        let build = ctx.history.start_active_build(
            "test-project".to_string(),
            "worker1".to_string(),
            "cargo build".to_string(),
            12345,
            4,
            rch_common::BuildLocation::Remote,
        );
        let build_id = build.id;

        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        assert!(worker.reserve_slots(4).await);

        let request = ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            local_wrapper_id: None,
            worker_id: WorkerId::new("worker1"),
            slots: 0,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            build_id: Some(build_id),
            exit_code: Some(0),
            duration_ms: Some(5000),
            bytes_transferred: Some(1024 * 1024),
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        };

        handle_release_worker(&ctx, request).await.unwrap();

        assert_eq!(worker.available_slots().await, 8);
        assert!(ctx.history.active_build(build_id).is_none());
    }

    #[tokio::test]
    async fn test_handle_release_worker_build_id_is_idempotent() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;

        let ctx = make_test_context(pool.clone());
        let build = ctx.history.start_active_build(
            "test-project".to_string(),
            "worker1".to_string(),
            "cargo build".to_string(),
            12345,
            4,
            rch_common::BuildLocation::Remote,
        );
        let build_id = build.id;
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        assert!(worker.reserve_slots(4).await);

        let release = || ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            local_wrapper_id: None,
            worker_id: WorkerId::new("worker1"),
            slots: 4,
            build_id: Some(build_id),
            exit_code: Some(1),
            duration_ms: None,
            bytes_transferred: None,
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        };
        handle_release_worker(&ctx, release()).await.unwrap();
        assert_eq!(worker.available_slots().await, 8);

        // Simulate a later build reserving capacity before a duplicate/late
        // release for the completed build arrives.
        assert!(worker.reserve_slots(2).await);
        handle_release_worker(&ctx, release()).await.unwrap();
        assert_eq!(worker.available_slots().await, 6);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_handle_release_worker_concurrent_duplicates_claim_build_once() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool.clone());
        let build = ctx.history.start_active_build(
            "test-project".to_string(),
            "worker1".to_string(),
            "cargo build".to_string(),
            12345,
            4,
            rch_common::BuildLocation::Remote,
        );
        let build_id = build.id;
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        assert!(worker.reserve_slots(4).await);

        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let spawn_release = |ctx: DaemonContext, barrier: Arc<tokio::sync::Barrier>| {
            tokio::spawn(async move {
                barrier.wait().await;
                handle_release_worker(
                    &ctx,
                    ReleaseRequest {
                        worker_source_topology_mismatch: None,
                        transfer: None,
                        local_wrapper_id: None,
                        disk_peak_output_bytes: None,
                        disk_peak_growth_bytes: None,
                        disk_observation: None,
                        worker_id: WorkerId::new("worker1"),
                        slots: 4,
                        build_id: Some(build_id),
                        exit_code: Some(1),
                        duration_ms: None,
                        bytes_transferred: None,
                        timing: None,
                        worker_fault: false,
                        worker_disk_full: false,
                        worker_live_checkout_refused: false,
                        worker_source_busy: false,
                        worker_disk_roots: Vec::new(),
                    },
                )
                .await
            })
        };
        let first = spawn_release(ctx.clone(), barrier.clone());
        let second = spawn_release(ctx.clone(), barrier.clone());
        barrier.wait().await;
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();

        assert_eq!(worker.available_slots().await, 8);
        assert!(ctx.history.active_build(build_id).is_none());
        assert_eq!(
            ctx.history
                .recent(10)
                .iter()
                .filter(|record| record.id == build_id)
                .count(),
            1
        );

        // A later duplicate remains a no-op after new capacity is reserved.
        assert!(worker.reserve_slots(2).await);
        handle_release_worker(
            &ctx,
            ReleaseRequest {
                worker_source_topology_mismatch: None,
                transfer: None,
                local_wrapper_id: None,
                worker_id: WorkerId::new("worker1"),
                slots: 4,
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                build_id: Some(build_id),
                exit_code: Some(1),
                duration_ms: None,
                bytes_transferred: None,
                timing: None,
                worker_fault: false,
                worker_disk_full: false,
                worker_live_checkout_refused: false,
                worker_source_busy: false,
                worker_disk_roots: Vec::new(),
            },
        )
        .await
        .unwrap();
        assert_eq!(worker.available_slots().await, 6);
    }

    #[tokio::test]
    async fn test_release_after_remote_failure_warms_cache_without_health_or_pin() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool.clone());
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();

        let endpoint = worker.endpoint_snapshot().await;
        let start = |project: &str| {
            let build = ctx
                .history
                .try_start_active_build_with_waiter(
                    project.to_string(),
                    "worker1".to_string(),
                    "cargo build".to_string(),
                    12345,
                    None,
                    2,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(endpoint.clone()),
                )
                .unwrap()
                .unwrap();
            build.id
        };
        let release = |build_id| ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            local_wrapper_id: None,
            worker_id: WorkerId::new("worker1"),
            slots: 2,
            build_id: Some(build_id),
            exit_code: Some(101),
            duration_ms: Some(5000),
            bytes_transferred: None,
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        };

        // GH #81: the remote command ran (Execute heartbeat), then exited 101.
        let ran = start("ran-project");
        assert!(worker.reserve_slots(2).await);
        ctx.history
            .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                build_id: ran,
                worker_id: WorkerId::new("worker1"),
                hook_pid: None,
                local_wrapper_id: None,
                remote_pgid_file: None,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: Some(1),
                progress_percent: None,
            })
            .expect("heartbeat accepted");
        handle_release_worker(&ctx, release(ran)).await.unwrap();
        assert_eq!(
            ctx.worker_selector
                .cache_warmth("worker1", "ran-project", crate::selection::CacheUse::Build)
                .await,
            1.0
        );
        assert_eq!(
            ctx.worker_selector.get_pinned_worker("ran-project").await,
            None
        );
        assert!(worker.circuit_stats().await.recent_results().is_empty());

        // Never got past sync-up: the worker's cache learned nothing.
        let unsynced = start("unsynced-project");
        assert!(worker.reserve_slots(2).await);
        handle_release_worker(&ctx, release(unsynced))
            .await
            .unwrap();
        assert_eq!(
            ctx.worker_selector
                .cache_warmth(
                    "worker1",
                    "unsynced-project",
                    crate::selection::CacheUse::Build
                )
                .await,
            0.0
        );
        assert_eq!(worker.available_slots().await, 8);

        // The command ran, but the hook blamed the worker (e.g. its toolchain
        // or a system library is missing): warming it would route the next
        // build of the project straight back to the broken worker.
        let broken = start("broken-worker-project");
        assert!(worker.reserve_slots(2).await);
        ctx.history
            .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                build_id: broken,
                worker_id: WorkerId::new("worker1"),
                hook_pid: None,
                local_wrapper_id: None,
                remote_pgid_file: None,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: Some(1),
                progress_percent: None,
            })
            .expect("heartbeat accepted");
        let mut faulted = release(broken);
        faulted.worker_fault = true;
        handle_release_worker(&ctx, faulted).await.unwrap();
        assert_eq!(
            ctx.worker_selector
                .cache_warmth(
                    "worker1",
                    "broken-worker-project",
                    crate::selection::CacheUse::Build
                )
                .await,
            0.0
        );
        assert_eq!(worker.available_slots().await, 8);
    }

    #[tokio::test]
    async fn test_handle_release_worker_nonzero_exit_preserves_worker_health() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;

        let ctx = make_test_context(pool.clone());
        let build = ctx.history.start_active_build(
            "test-project".to_string(),
            "worker1".to_string(),
            "cargo test".to_string(),
            12345,
            4,
            rch_common::BuildLocation::Remote,
        );
        let build_id = build.id;

        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        worker.reserve_slots(4).await;

        let request = ReleaseRequest {
            worker_source_topology_mismatch: None,
            transfer: None,
            local_wrapper_id: None,
            worker_id: WorkerId::new("worker1"),
            slots: 4,
            build_id: Some(build_id),
            exit_code: Some(101),
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            duration_ms: Some(5000),
            bytes_transferred: Some(1024 * 1024),
            timing: None,
            worker_fault: false,
            worker_disk_full: false,
            worker_live_checkout_refused: false,
            worker_source_busy: false,
            worker_disk_roots: Vec::new(),
        };

        let result = handle_release_worker(&ctx, request).await;
        assert!(result.is_ok());

        let recent = ctx.history.recent(10);
        let completed = recent
            .iter()
            .find(|b| b.id == build_id)
            .expect("build should be completed");
        assert_eq!(completed.exit_code, 101);

        let stats = worker.circuit_stats().await;
        assert_eq!(stats.error_rate(), 0.0);
        assert!(stats.recent_results().is_empty());
        assert_eq!(
            ctx.worker_selector
                .get_fallback_worker("test-project")
                .await,
            None
        );
    }

    /// bd-ejd3e: rch_build_duration_seconds and rch_transfer_duration_seconds
    /// were registered, but no release ever observed them.
    #[tokio::test]
    async fn test_release_observes_build_and_transfer_durations() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool.clone());
        let build_id = ctx
            .history
            .start_active_build(
                "duration-metrics-project".to_string(),
                "worker1".to_string(),
                "cargo build".to_string(),
                12345,
                2,
                rch_common::BuildLocation::Remote,
            )
            .id;
        assert!(
            pool.get(&WorkerId::new("worker1"))
                .await
                .unwrap()
                .reserve_slots(2)
                .await
        );
        ctx.history
            .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                build_id,
                worker_id: WorkerId::new("worker1"),
                hook_pid: None,
                local_wrapper_id: None,
                remote_pgid_file: None,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: Some(1),
                progress_percent: None,
            })
            .expect("heartbeat accepted");

        let build = metrics::BUILD_DURATION.with_label_values(&["remote"]);
        let upload = metrics::TRANSFER_DURATION.with_label_values(&["upload"]);
        let download = metrics::TRANSFER_DURATION.with_label_values(&["download"]);
        let before = [&build, &upload, &download]
            .map(|histogram| (histogram.get_sample_count(), histogram.get_sample_sum()));

        handle_release_worker(
            &ctx,
            ReleaseRequest {
                worker_source_topology_mismatch: None,
                transfer: None,
                local_wrapper_id: None,
                worker_id: WorkerId::new("worker1"),
                slots: 2,
                build_id: Some(build_id),
                exit_code: Some(0),
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                duration_ms: Some(42_000),
                bytes_transferred: None,
                timing: Some(rch_common::CommandTimingBreakdown {
                    sync_up: Some(Duration::from_secs(3)),
                    exec: Some(Duration::from_secs(36)),
                    sync_down: Some(Duration::from_secs(2)),
                    total: Some(Duration::from_secs(42)),
                    ..Default::default()
                }),
                worker_fault: false,
                worker_disk_full: false,
                worker_live_checkout_refused: false,
                worker_source_busy: false,
                worker_disk_roots: Vec::new(),
            },
        )
        .await
        .unwrap();

        // Other tests may observe the same process-global series concurrently,
        // so require at least this release's sample, count and sum alike.
        for ((histogram, seconds), (count, sum)) in
            [(&build, 42.0), (&upload, 3.0), (&download, 2.0)]
                .into_iter()
                .zip(before)
        {
            assert!(histogram.get_sample_count() > count);
            assert!(histogram.get_sample_sum() >= sum + seconds);
        }
    }

    /// bd-50j5k: rch_transfer_bytes_total and rch_transfer_files_total stayed
    /// 0, because no release told rchd what the hook moved. The hook's release
    /// now carries each build's upload and download bytes and files.
    #[tokio::test]
    async fn test_release_records_directional_transfer_counts_once() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool.clone());
        let build_id = ctx
            .history
            .start_active_build(
                "transfer-metrics-project".to_string(),
                "worker1".to_string(),
                "cargo build".to_string(),
                12345,
                2,
                rch_common::BuildLocation::Remote,
            )
            .id;
        assert!(
            pool.get(&WorkerId::new("worker1"))
                .await
                .unwrap()
                .reserve_slots(2)
                .await
        );
        ctx.history
            .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                build_id,
                worker_id: WorkerId::new("worker1"),
                hook_pid: None,
                local_wrapper_id: None,
                remote_pgid_file: None,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: Some(1),
                progress_percent: None,
            })
            .expect("heartbeat accepted");
        let ApiRequest::ReleaseWorker(request) = parse_request(&format!(
            "POST /release-worker?worker=worker1&slots=2&build_id={build_id}&exit_code=0\
             &bytes_transferred=7340032&upload_bytes=5242880&upload_files=120\
             &download_bytes=2097152&download_files=3"
        ))
        .unwrap() else {
            panic!("release request expected");
        };

        // No other test records these series, so the deltas are exact.
        let counts = |direction: &str| {
            (
                metrics::TRANSFER_BYTES_TOTAL
                    .with_label_values(&[direction])
                    .get(),
                metrics::TRANSFER_FILES_TOTAL
                    .with_label_values(&[direction])
                    .get(),
            )
        };
        let (upload, download) = (counts("upload"), counts("download"));
        handle_release_worker(&ctx, (*request).clone())
            .await
            .unwrap();
        // A retried release of the finished build adds nothing.
        handle_release_worker(&ctx, *request).await.unwrap();
        assert!(ctx.history.has_terminal_build(build_id));
        assert_eq!(
            counts("upload"),
            (upload.0 + 5_242_880.0, upload.1 + 120.0),
            "upload bytes and files"
        );
        assert_eq!(
            counts("download"),
            (download.0 + 2_097_152.0, download.1 + 3.0),
            "download bytes and files"
        );
    }

    /// bd-ejd3e: rch_daemon_connections_active stayed 0 however many clients
    /// held the socket open.
    #[tokio::test]
    async fn test_open_socket_connections_count_as_active() {
        let _guard = test_guard!();
        let ctx = make_test_context(WorkerPool::new());
        let gauge = || metrics::DAEMON_CONNECTIONS_ACTIVE.get();

        let mut clients = Vec::new();
        let mut handlers = Vec::new();
        for _ in 0..3 {
            let (client, server) = UnixStream::pair().unwrap();
            let (shutdown_tx, _shutdown_rx) = tokio::sync::mpsc::channel(1);
            handlers.push(tokio::spawn(handle_connection(
                server,
                ctx.clone(),
                shutdown_tx,
            )));
            clients.push(client);
        }
        // The handlers wait for a request line; each open connection counts.
        // Other tests' connections only add to the process-global gauge.
        let peak = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if gauge() >= 3.0 {
                    return gauge();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("three open connections, gauge {}", gauge()));

        drop(clients);
        for handler in handlers {
            handler.await.unwrap().unwrap();
        }
        // Closing them takes all three back out.
        tokio::time::timeout(Duration::from_secs(10), async {
            while gauge() > peak - 3.0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "closed connections still counted: {} > {}",
                gauge(),
                peak - 3.0
            )
        });
    }

    /// bd-ejd3e: the socket `/metrics` route reports uptime, not 0.
    #[tokio::test]
    async fn test_socket_metrics_reports_daemon_uptime() {
        let _guard = test_guard!();
        let _ = metrics::register_metrics();
        let mut ctx = make_test_context(WorkerPool::new());
        ctx.started_at = Instant::now() - Duration::from_secs(100);

        let (mut client, server) = UnixStream::pair().unwrap();
        let (shutdown_tx, _shutdown_rx) = tokio::sync::mpsc::channel(1);
        let handler = tokio::spawn(handle_connection(server, ctx, shutdown_tx));
        client.write_all(b"GET /metrics\n").await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        handler.await.unwrap().unwrap();

        let uptime: f64 = response
            .lines()
            .find_map(|line| line.strip_prefix("rch_daemon_uptime_seconds "))
            .expect("uptime sample")
            .parse()
            .unwrap();
        assert!((100.0..106.0).contains(&uptime), "uptime {uptime}");
    }

    #[tokio::test]
    async fn test_handle_build_heartbeat_updates_active_build_state() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let build = ctx.history.start_active_build(
            "test-project".to_string(),
            "worker1".to_string(),
            "cargo build".to_string(),
            43210,
            4,
            rch_common::BuildLocation::Remote,
        );

        let response = handle_build_heartbeat(
            &ctx,
            BuildHeartbeatRequest {
                build_id: build.id,
                worker_id: WorkerId::new("worker1"),
                hook_pid: Some(43210),
                local_wrapper_id: Some("rchw-test".to_string()),
                remote_pgid_file: Some("/tmp/rch/test-project/hash/.rch-run/99.pgid".to_string()),
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: Some("Compiling".to_string()),
                progress_counter: Some(4),
                progress_percent: Some(18.0),
            },
        )
        .await;

        assert_eq!(response.status, "ok");
        let active = ctx.history.active_build(build.id).expect("active build");
        assert_eq!(
            active.heartbeat_phase,
            rch_common::BuildHeartbeatPhase::Execute
        );
        assert_eq!(
            active.remote_pgid_file.as_deref(),
            Some("/tmp/rch/test-project/hash/.rch-run/99.pgid")
        );
        assert_eq!(active.heartbeat_counter, 4);
        assert_eq!(active.heartbeat_percent, Some(18.0));
    }

    #[tokio::test]
    async fn test_handle_build_heartbeat_rejects_worker_mismatch() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let build = ctx.history.start_active_build(
            "test-project".to_string(),
            "worker1".to_string(),
            "cargo build".to_string(),
            5555,
            2,
            rch_common::BuildLocation::Remote,
        );

        let response = handle_build_heartbeat(
            &ctx,
            BuildHeartbeatRequest {
                build_id: build.id,
                worker_id: WorkerId::new("worker-x"),
                hook_pid: Some(5555),
                local_wrapper_id: None,
                remote_pgid_file: None,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: Some("Mismatch".to_string()),
                progress_counter: Some(2),
                progress_percent: None,
            },
        )
        .await;

        assert_eq!(response.status, "ignored");
    }

    // =========================================================================
    // Record build tests
    // =========================================================================

    #[tokio::test]
    async fn test_handle_record_build_basic() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let result =
            handle_record_build(&ctx, &WorkerId::new("worker1"), "my-project", false).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_record_build_test_flag() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        // Record a test build
        let result = handle_record_build(&ctx, &WorkerId::new("worker1"), "my-project", true).await;
        assert!(result.is_ok());
    }

    // =========================================================================
    // Status handler tests
    // =========================================================================

    #[tokio::test]
    async fn test_handle_status_empty_pool() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let result = handle_status(&ctx).await;
        assert!(result.is_ok());

        let status = result.unwrap();
        assert!(status.workers.is_empty());
        assert!(status.active_builds.is_empty());
        assert!(status.queued_builds.is_empty());
        assert_eq!(status.daemon.workers_total, 0);
        assert_eq!(status.daemon.workers_healthy, 0);
    }

    #[tokio::test]
    async fn test_handle_status_reuses_only_published_health_times() {
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("probe", 4)).await;
        let worker = pool.get(&WorkerId::new("probe")).await.unwrap();
        let ctx = make_test_context(pool);
        let first = handle_status(&ctx).await.unwrap();
        assert_eq!(first.workers[0].probe_times, Default::default());
        worker.record_probe_time(100, true);
        worker.record_probe_time(250, false);
        for _ in 0..2 {
            let full = handle_status(&ctx).await.unwrap();
            let wire = serde_json::to_value(&full.workers[0]).unwrap();
            assert_eq!(wire["probe_times"]["last_probe_unix_ms"], 250);
            assert_eq!(wire["probe_times"]["last_success_unix_ms"], 100);
        }
    }

    #[tokio::test]
    async fn test_handle_status_with_workers() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        pool.add_worker(make_test_worker("worker2", 4)).await;
        let ctx = make_test_context(pool);

        let result = handle_status(&ctx).await;
        assert!(result.is_ok());

        let status = result.unwrap();
        assert_eq!(status.workers.len(), 2);
        assert_eq!(status.daemon.workers_total, 2);
        assert_eq!(status.daemon.slots_total, 12); // 8 + 4
        assert_eq!(status.daemon.version, "0.1.0");
        assert_eq!(status.daemon.pid, 1234);
    }

    #[tokio::test]
    async fn status_preserves_effective_admin_disable_and_never_reenables() {
        use rch_common::bypass_record::{AdminDisableRecord, AdminDisableStore};

        let _guard = test_guard!();
        for persistence_failure in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let parent = directory.path().join("state");
            if persistence_failure {
                std::fs::write(&parent, b"unrelated file").unwrap();
            } else {
                std::fs::create_dir(&parent).unwrap();
            }
            let path = parent.join("administrative.json");
            let record = AdminDisableRecord {
                worker_id: "worker1".into(),
                reason: Some("operator review required".into()),
                disabled_unix_ms: 1_000,
                // An elapsed deadline authorizes the separate recovery owner;
                // status itself must never consume or rewrite the decision.
                expires_unix_ms: Some(2_000),
            };
            let mut store = AdminDisableStore::with_path(&path);
            assert_eq!(store.upsert(record.clone()).is_err(), persistence_failure);
            let store = Arc::new(tokio::sync::Mutex::new(store));
            let pool = WorkerPool::new().with_admin_disable_store(Arc::clone(&store));
            pool.add_worker(make_test_worker("worker1", 8)).await;
            pool.add_worker(make_test_worker("worker2", 4)).await;
            let mut ctx = make_test_context(pool);
            ctx.admin_disable_store = Some(Arc::clone(&store));
            ctx.pool
                .get(&WorkerId::new("worker1"))
                .await
                .unwrap()
                .open_circuit()
                .await;

            for _ in 0..2 {
                let status = handle_status(&ctx).await.unwrap();
                let disabled = status.workers.iter().find(|w| w.id == "worker1").unwrap();
                assert_eq!(disabled.admin_disable.as_ref(), Some(&record));
                assert_eq!(disabled.status, "disabled");
                assert_eq!(disabled.recovery_in_secs, None);
                assert!(
                    status
                        .workers
                        .iter()
                        .find(|w| w.id == "worker2")
                        .unwrap()
                        .admin_disable
                        .is_none()
                );
                assert_eq!(status.daemon.workers_healthy, 1);
                assert_eq!(status.daemon.slots_available, 4);
                let issue = status
                    .issues
                    .iter()
                    .find(|issue| {
                        issue.worker_id.as_deref() == Some("worker1")
                            && issue.summary.contains("administratively disabled")
                    })
                    .unwrap();
                assert!(issue.summary.contains("operator review required"));
                assert!(issue.summary.contains("stale"));
                assert!(
                    issue
                        .remediation
                        .as_ref()
                        .unwrap()
                        .contains("--verify-disabled")
                );
                assert_eq!(
                    store.lock().await.effective_disable("worker1"),
                    Some(record.clone())
                );
            }
            if persistence_failure {
                assert_eq!(std::fs::read(&parent).unwrap(), b"unrelated file");
            } else {
                assert_eq!(
                    AdminDisableStore::try_load(&path).unwrap().get("worker1"),
                    Some(&record)
                );
            }
        }
    }

    #[tokio::test]
    async fn test_handle_status_slots_available_counts_only_assignable_capacity() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("healthy", 8)).await;
        pool.add_worker(make_test_worker("degraded", 4)).await;
        pool.add_worker(make_test_worker("drained", 6)).await;
        pool.add_worker(make_test_worker("disabled", 10)).await;
        pool.add_worker(make_test_worker("open-circuit", 5)).await;

        let healthy = pool
            .get(&WorkerId::new("healthy"))
            .await
            .expect("healthy worker should exist");
        assert!(healthy.reserve_slots(2).await);

        let degraded = pool
            .get(&WorkerId::new("degraded"))
            .await
            .expect("degraded worker should exist");
        degraded.set_status(WorkerStatus::Degraded).await;
        assert!(degraded.reserve_slots(1).await);

        pool.set_status(&WorkerId::new("drained"), WorkerStatus::Drained)
            .await;
        pool.set_status(&WorkerId::new("disabled"), WorkerStatus::Disabled)
            .await;

        let open_circuit = pool
            .get(&WorkerId::new("open-circuit"))
            .await
            .expect("open-circuit worker should exist");
        open_circuit.open_circuit().await;

        let ctx = make_test_context(pool);
        let status = handle_status(&ctx).await.expect("status should succeed");

        assert_eq!(status.daemon.slots_total, 33);
        assert_eq!(
            status.daemon.slots_available, 9,
            "only healthy/degraded, non-open-circuit capacity should be assignable"
        );
    }

    /// Issue #75: `/status` slots_available, socket `/ready` and HTTP `/ready`
    /// must agree with select-worker, which hard-excludes critical pressure
    /// whichever rule fired (disk floor via the capabilities probe, memory).
    #[tokio::test]
    async fn test_capacity_surfaces_exclude_critical_pressure_workers() {
        use tower::ServiceExt;
        let _guard = test_guard!();

        async fn http_ready_status(pool: &WorkerPool) -> axum::http::StatusCode {
            crate::http_api::create_router(make_test_context(pool.clone()))
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/ready")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }

        for case in ["disk_critical", "memory_critical"] {
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("w1", 8)).await;
            let worker = pool.get(&WorkerId::new("w1")).await.unwrap();
            if case == "disk_critical" {
                // At the default 25 GiB cap and below the 5% ratio: still
                // Critical via the same path the capabilities probe takes.
                // The above-cap positive is covered alongside this test.
                worker
                    .set_capabilities(WorkerCapabilities {
                        disk_free_gb: Some(25.0),
                        disk_total_gb: Some(926.0),
                        ..Default::default()
                    })
                    .await;
            } else {
                worker
                    .set_pressure_assessment(PressureAssessment {
                        state: PressureState::Critical,
                        confidence: PressureConfidence::High,
                        reason_code: "memory_pressure_critical".to_string(),
                        policy_rule: "memory_pressure>=critical_memory_pressure".to_string(),
                        disk_free_gb: Some(500.0),
                        disk_total_gb: Some(926.0),
                        memory_pressure: Some(95.0),
                        telemetry_fresh: true,
                        ..Default::default()
                    })
                    .await;
            }
            assert_eq!(
                worker.pressure_assessment().await.state,
                PressureState::Critical,
                "{case}"
            );

            let ctx = make_test_context(pool.clone());
            let status = handle_status(&ctx).await.unwrap();
            assert_eq!(status.daemon.slots_available, 0, "{case}");
            assert!(status.daemon.slots_total > 0, "{case}");
            let ready = handle_ready(&ctx).await;
            assert_eq!(ready.status, "not_ready", "{case}");
            assert!(!ready.workers_available, "{case}");
            assert_eq!(
                http_ready_status(&pool).await,
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "{case}"
            );

            // A second, unpressured worker restores readiness and contributes
            // exactly its own slots.
            pool.add_worker(make_test_worker("w2", 4)).await;
            let ctx = make_test_context(pool.clone());
            let status = handle_status(&ctx).await.unwrap();
            assert_eq!(status.daemon.slots_available, 4, "{case}");
            assert!(handle_ready(&ctx).await.workers_available, "{case}");
            assert_eq!(
                http_ready_status(&pool).await,
                axum::http::StatusCode::OK,
                "{case}"
            );
        }
    }

    /// bd-lnbuz: removing a percentage-only exclusion must still require a
    /// complete authorized byte budget at the actual API admission boundary.
    #[tokio::test]
    async fn default_large_disk_admission_preserves_budgets_and_recovers_capacity() {
        use tower::ServiceExt;
        let _guard = test_guard!();
        let gib = rch_common::BuildDiskBudget::GIB;
        for total in [774.0, 900.0] {
            let pool = WorkerPool::new();
            pool.add_worker(make_test_worker("large-disk", 8)).await;
            let worker = pool.get(&WorkerId::new("large-disk")).await.unwrap();
            let capabilities = |free| WorkerCapabilities {
                projects_root_ok: Some(true),
                disk_free_gb: Some(free),
                disk_total_gb: Some(total),
                build_disk_free_gb: Some(free),
                build_disk_total_gb: Some(total),
                ..Default::default()
            };
            worker.set_capabilities(capabilities(30.0)).await;
            let mut ctx = make_test_context(pool);
            ctx.worker_selector = Arc::new(crate::daemon_worker_selector(
                &rch_common::RchConfig::default(),
                Arc::clone(&ctx.history),
                None,
            ));

            let status = handle_status(&ctx).await.unwrap();
            assert_eq!(status.daemon.slots_available, 2);
            assert_eq!(status.workers[0].pressure_state, "warning");
            assert!(
                status.workers[0]
                    .pressure_policy_rule
                    .contains("selection.disk_critical_ratio_cap_gb=25")
            );
            assert!(handle_ready(&ctx).await.workers_available);
            let http_ready = crate::http_api::create_router(ctx.clone())
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/ready")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(http_ready.status(), axum::http::StatusCode::OK);

            let ApiRequest::SelectWorker { mut request, .. } = parse_request(
                "GET /select-worker/disk-budget?project=first&command=cargo%20check&cores=1&disk_headroom_gib=21&runtime=none",
            ).unwrap() else { panic!("expected selection") };
            // 21 GiB plus the protected 10 GiB floor cannot fit in 30 GiB.
            let preview = handle_select_worker_dry_run(&ctx, &request).await;
            assert!(preview.worker.is_none());
            let refused = handle_select_worker_with_wrapper(
                &ctx,
                request.clone(),
                false,
                None,
                Some("rchw-too-large".into()),
            )
            .await
            .unwrap();
            assert!(refused.worker.is_none());
            assert!(refused.reason.to_string().contains("disk_headroom"));
            assert!(ctx.history.active_builds().is_empty());
            assert_eq!(worker.used_slots(), 0);

            // At the exact budget boundary, return the authorization that is
            // reserved in history and enforced by the worker disk watchdog.
            request.disk_headroom_gib = 20;
            let admitted = handle_select_worker_with_wrapper(
                &ctx,
                request.clone(),
                false,
                None,
                Some("rchw-large-disk-owner".into()),
            )
            .await
            .unwrap();
            let budget = admitted.worker.unwrap().disk_budget.unwrap();
            assert_eq!(budget.max_growth_bytes, 20 * gib);
            assert_eq!(budget.min_free_bytes, 10 * gib);
            assert!(budget.warm_policy.is_none());
            let build_id = admitted.build_id.unwrap();
            assert_eq!(ctx.history.reserved_disk_headroom_gib("large-disk"), 20);
            assert_eq!(worker.used_slots(), 1);
            assert_eq!(worker.available_slots().await, 1);

            request.project = "second".into();
            request.disk_headroom_gib = 4;
            let blocked = handle_select_worker_with_wrapper(
                &ctx,
                request.clone(),
                false,
                None,
                Some("rchw-second-owner".into()),
            )
            .await
            .unwrap();
            assert!(
                blocked.worker.is_none(),
                "a spare CPU slot cannot spend reserved bytes"
            );
            assert_eq!(blocked.reason, SelectionReason::AllWorkersBusy);
            assert!(
                blocked
                    .diagnostics
                    .as_ref()
                    .unwrap()
                    .workers
                    .iter()
                    .any(|entry| entry.worker_id.as_str() == "large-disk"
                        && entry
                            .reason_codes
                            .iter()
                            .any(|reason| reason == "disk_headroom_reserved"))
            );
            assert_eq!(ctx.history.active_builds().len(), 1);
            assert_eq!(worker.used_slots(), 1);
            assert_eq!(ctx.history.reserved_disk_headroom_gib("large-disk"), 20);

            // Actual exhaustion still closes readiness and retains ownership.
            worker.set_capabilities(capabilities(8.0)).await;
            assert_eq!(handle_status(&ctx).await.unwrap().daemon.slots_available, 0);
            assert!(!handle_ready(&ctx).await.workers_available);
            assert_eq!(
                worker.pressure_assessment().await.state,
                PressureState::Critical
            );
            assert_eq!(worker.used_slots(), 1);
            let ApiRequest::ReleaseWorker(release) = parse_request(&format!(
                "POST /release-worker?worker=large-disk&build_id={build_id}&local_wrapper_id=rchw-large-disk-owner&exit_code=0",
            )).unwrap() else { panic!("expected release") };
            handle_release_worker(&ctx, *release).await.unwrap();
            assert_eq!(worker.used_slots(), 0);

            // Only a new post-completion observation can fund another build.
            worker.set_capabilities(capabilities(30.0)).await;
            assert_eq!(handle_status(&ctx).await.unwrap().daemon.slots_available, 2);
            let recovered = handle_select_worker_with_wrapper(
                &ctx,
                request,
                false,
                None,
                Some("rchw-recovered-owner".into()),
            )
            .await
            .unwrap();
            assert!(recovered.worker.is_some(), "{}", recovered.reason);
            assert_eq!(ctx.history.reserved_disk_headroom_gib("large-disk"), 4);
        }
    }

    #[tokio::test]
    async fn test_disk_slots_status_preserves_usage_after_derating() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("disk-worker", 8)).await;
        let worker = pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        assert!(worker.reserve_slots(4).await);
        worker
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                disk_free_gb: Some(20.0),
                ..Default::default()
            })
            .await;
        let ctx = make_test_context(pool);
        let status = handle_status(&ctx).await.unwrap();
        assert_eq!(status.workers[0].total_slots, 1);
        assert_eq!(status.workers[0].used_slots, 4);
        assert_eq!(status.daemon.slots_total, 1);
        assert_eq!(status.daemon.slots_available, 0);
        let snapshots = crate::ui::workers::WorkerStatusPanel::collect_snapshot(&ctx.pool).await;
        assert_eq!(snapshots[0].total_slots, 1);
        assert_eq!(snapshots[0].used_slots, 4);
    }

    #[tokio::test]
    async fn test_disk_slots_selection_clamps_reservation_to_effective_capacity() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("disk-worker", 8)).await;
        let worker = pool.get(&WorkerId::new("disk-worker")).await.unwrap();
        worker
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                disk_free_gb: Some(40.0),
                ..Default::default()
            })
            .await;
        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "disk-capacity".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(98765),
        };
        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        let selected = response.worker.unwrap();
        assert_eq!(selected.slots_available, 0);
        assert_eq!(selected.reserved_slots, Some(3));
        assert_eq!(worker.used_slots(), 3);
        let build_id = response.build_id.unwrap();
        assert_eq!(ctx.history.active_build(build_id).unwrap().slots, 3);
        worker
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                disk_free_gb: Some(70.0),
                ..Default::default()
            })
            .await;
        assert!(worker.reserve_slots(1).await);
        handle_release_worker(
            &ctx,
            ReleaseRequest {
                worker_source_topology_mismatch: None,
                transfer: None,
                local_wrapper_id: None,
                worker_id: WorkerId::new("disk-worker"),
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                slots: 4,
                build_id: Some(build_id),
                exit_code: Some(0),
                duration_ms: None,
                bytes_transferred: None,
                timing: None,
                worker_fault: false,
                worker_disk_full: false,
                worker_live_checkout_refused: false,
                worker_source_busy: false,
                worker_disk_roots: Vec::new(),
            },
        )
        .await
        .unwrap();
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(worker.available_slots().await, 5);
    }

    /// A worker too small for the estimate is offered while it has ANY free
    /// slot. Clamping the reservation to its total (3) when one slot is already
    /// busy can never succeed, so the capacity-degraded path must reserve what
    /// is free instead of reporting a phantom race and falling back to local.
    #[tokio::test]
    async fn test_degraded_selection_reserves_free_slots_on_partly_busy_worker() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("small-worker", 8)).await;
        let worker = pool.get(&WorkerId::new("small-worker")).await.unwrap();
        worker
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                disk_free_gb: Some(40.0),
                ..Default::default()
            })
            .await;
        assert_eq!(worker.effective_total_slots().await, 3);
        assert!(worker.reserve_slots(1).await);
        let ctx = make_test_context(pool);
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "degraded-busy".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            required_tools: Vec::new(),
            hook_pid: Some(98766),
        };
        let response = handle_select_worker(&ctx, request, false, None)
            .await
            .unwrap();
        assert!(
            response.worker.is_some(),
            "degraded worker with free slots must be admitted: {}",
            response.reason
        );
        assert_eq!(response.worker.unwrap().reserved_slots, Some(2));
        assert_eq!(worker.used_slots(), 3);
        let build_id = response.build_id.unwrap();
        assert_eq!(ctx.history.active_build(build_id).unwrap().slots, 2);
    }

    #[tokio::test]
    async fn test_handle_status_includes_pressure_metadata() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;

        let worker = pool
            .get(&WorkerId::new("worker1"))
            .await
            .expect("worker should exist");
        worker
            .set_pressure_assessment(PressureAssessment {
                state: PressureState::Warning,
                confidence: PressureConfidence::High,
                reason_code: "disk_free_below_warning_gb".to_string(),
                policy_rule: "disk_free_gb<=warning_free_gb".to_string(),
                disk_free_gb: Some(18.0),
                disk_total_gb: Some(120.0),
                disk_free_ratio: Some(0.15),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: Some(72.0),
                memory_pressure: Some(44.0),
                telemetry_age_secs: Some(8),
                telemetry_fresh: true,
                telemetry_received_at_unix_ms: None,
                evaluated_at_unix_ms: 1_700_000_000_000,
            })
            .await;

        let ctx = make_test_context(pool);
        let status = handle_status(&ctx).await.expect("status should succeed");
        let worker = status
            .workers
            .iter()
            .find(|entry| entry.id == "worker1")
            .expect("worker1 status entry should exist");

        assert_eq!(worker.pressure_state, "warning");
        assert_eq!(worker.pressure_confidence, "high");
        assert_eq!(worker.pressure_reason_code, "disk_free_below_warning_gb");
        assert_eq!(worker.pressure_policy_rule, "disk_free_gb<=warning_free_gb");
        assert_eq!(worker.pressure_disk_free_gb, Some(18.0));
        assert_eq!(worker.pressure_disk_total_gb, Some(120.0));
        assert_eq!(worker.pressure_disk_free_ratio, Some(0.15));
        assert_eq!(worker.pressure_disk_io_util_pct, Some(72.0));
        assert_eq!(worker.pressure_memory_pressure, Some(44.0));
        assert_eq!(worker.pressure_telemetry_age_secs, Some(8));
        assert!(worker.pressure_telemetry_fresh);
    }

    #[tokio::test]
    async fn test_handle_status_emits_critical_pressure_issue() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;

        let worker = pool
            .get(&WorkerId::new("worker1"))
            .await
            .expect("worker should exist");
        worker
            .set_pressure_assessment(PressureAssessment {
                state: PressureState::Critical,
                confidence: PressureConfidence::High,
                reason_code: "disk_free_below_critical_gb".to_string(),
                policy_rule: "disk_free_gb<=critical_free_gb".to_string(),
                disk_free_gb: Some(4.0),
                disk_total_gb: Some(120.0),
                disk_free_ratio: Some(0.033),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: Some(91.0),
                memory_pressure: Some(82.0),
                telemetry_age_secs: Some(7),
                telemetry_fresh: true,
                telemetry_received_at_unix_ms: None,
                evaluated_at_unix_ms: 1_700_000_000_000,
            })
            .await;

        let ctx = make_test_context(pool);
        let status = handle_status(&ctx).await.expect("status should succeed");
        assert!(
            status
                .issues
                .iter()
                .any(|issue| issue.summary.contains("critical pressure state")),
            "status issues should include critical pressure signal"
        );
    }

    #[tokio::test]
    async fn test_handle_status_emits_cancellation_cleanup_issue() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let active = ctx.history.start_active_build(
            "test-project".to_string(),
            "worker1".to_string(),
            "cargo test".to_string(),
            0,
            4,
            rch_common::BuildLocation::Remote,
        );
        let cancellation = BuildCancellationMetadata {
            operation_id: "cancel-1".to_string(),
            origin: "timeout".to_string(),
            reason_code: "timeout".to_string(),
            decision_path: vec![
                "requested".to_string(),
                "term_sent".to_string(),
                "remote_kill_sent".to_string(),
                "escalated".to_string(),
                "completed".to_string(),
            ],
            escalation_stage: "sigkill".to_string(),
            escalation_count: 2,
            remote_kill_attempted: true,
            cleanup_ok: false,
            history_cancelled: true,
            final_state: "completed".to_string(),
            worker_health: Some(BuildCancellationWorkerHealth {
                status: "unreachable".to_string(),
                speed_score: 0.0,
                used_slots: 4,
                available_slots: 0,
                pressure_state: "critical".to_string(),
                pressure_reason_code: "disk_free_below_critical_gb".to_string(),
            }),
        };
        let _ = ctx
            .history
            .cancel_active_build(active.id, None, Some(cancellation));

        let status = handle_status(&ctx).await.expect("status should succeed");
        assert!(
            status
                .issues
                .iter()
                .any(|issue| issue.summary.contains("cleanup failures")),
            "status issues should include cancellation cleanup failures"
        );
        assert!(
            status
                .issues
                .iter()
                .any(|issue| issue.summary.contains("SIGKILL")),
            "status issues should include cancellation escalation warnings"
        );
    }

    #[tokio::test]
    async fn test_handle_status_emits_live_hook_progress_stall_issue() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        let active = ctx.history.start_active_build(
            "test-project".to_string(),
            "worker1".to_string(),
            "cargo test".to_string(),
            0,
            4,
            rch_common::BuildLocation::Remote,
        );
        let updated = ctx.history.record_stuck_detector_snapshot(
            active.id,
            crate::history::StuckDetectorSnapshot {
                hook_alive: true,
                heartbeat_stale: false,
                progress_stale: true,
                confidence: 0.25,
                build_age_secs: 240,
                slots_owned: 4,
            },
        );
        assert!(updated.is_some());

        let status = handle_status(&ctx).await.expect("status should succeed");
        let issue = status
            .issues
            .iter()
            .find(|issue| issue.summary.contains("stale progress"))
            .expect("status issues should include live-hook progress stall");

        assert_eq!(issue.severity, "info");
        assert!(issue.summary.contains(&active.id.to_string()));
        assert!(issue.summary.contains("worker1"));
        let remediation = issue
            .remediation
            .as_ref()
            .expect("stall issue should include remediation");
        // A live, heartbeating build is healthy: the advice must never tell an
        // agent to drain the worker or cancel unconditionally.
        assert!(!remediation.contains("rch workers drain"));
        assert!(!remediation.contains("rch cancel"));
        assert!(remediation.contains("rch queue --json"));
    }

    #[tokio::test]
    async fn test_handle_status_with_active_build() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("worker1", 8)).await;
        let ctx = make_test_context(pool);

        // Start a build using the correct API
        let active = ctx.history.start_active_build(
            "test-project".to_string(),
            "worker1".to_string(),
            "cargo build".to_string(),
            12345,
            4,
            rch_common::BuildLocation::Remote,
        );

        let result = handle_status(&ctx).await;
        assert!(result.is_ok());

        let status = result.unwrap();
        assert_eq!(status.active_builds.len(), 1);
        assert_eq!(status.active_builds[0].id, active.id);
        assert_eq!(status.active_builds[0].id_text, active.id.to_string());
        assert_eq!(status.active_builds[0].project_id, "test-project");
        assert_eq!(status.active_builds[0].command, "cargo build");
        assert_eq!(status.active_builds[0].heartbeat_phase, "sync_up");
        assert_eq!(status.active_builds[0].heartbeat_counter, 0);
        assert_eq!(status.active_builds[0].slots, 4);
        assert_eq!(status.active_builds[0].detector_confidence, 0.0);
    }

    // =========================================================================
    // Format wait time tests
    // =========================================================================

    #[test]
    fn test_format_wait_time_edge_cases() {
        let _guard = test_guard!();

        // Exactly 60 seconds
        assert_eq!(format_wait_time(60), "1m");

        // Exactly 1 hour
        assert_eq!(format_wait_time(3600), "1h");

        // 1 hour and 30 minutes
        assert_eq!(format_wait_time(5400), "1h 30m");

        // 2 hours exactly
        assert_eq!(format_wait_time(7200), "2h");

        // Zero seconds
        assert_eq!(format_wait_time(0), "0s");

        // 59 seconds
        assert_eq!(format_wait_time(59), "59s");

        // 61 seconds
        assert_eq!(format_wait_time(61), "1m 1s");
    }

    // =========================================================================
    // Health handler test
    // =========================================================================

    #[test]
    fn test_handle_health() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_health(&ctx);
        assert_eq!(response.status, "healthy");
        assert_eq!(response.version, "0.1.0");
        // Uptime should be small since we just created the context
        assert!(response.uptime_seconds < 10);
    }

    // =========================================================================
    // Budget handler test
    // =========================================================================

    #[test]
    fn test_handle_budget() {
        let _guard = test_guard!();
        let response = handle_budget();
        // Just verify it returns without panic and has expected structure
        // Response has status, budgets, and computed_at fields
        assert!(!response.computed_at.is_empty());
    }

    // =========================================================================
    // Repo Convergence API Tests (bd-vvmd.3.5)
    // =========================================================================

    #[tokio::test]
    async fn test_convergence_status_empty() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let response = handle_repo_convergence_status(&ctx, None).await;
        match response {
            ApiResponse::Ok(status) => {
                assert_eq!(status.workers.len(), 0);
                assert_eq!(status.summary.total_workers, 0);
                assert_eq!(status.status, "unknown");
            }
            ApiResponse::Error(e) => assert!(false, "Expected Ok, got error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_convergence_status_with_workers() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        // Set up convergence state.
        let wid = WorkerId::new("w1");
        ctx.repo_convergence
            .update_required_repos(&wid, vec!["repo-a".into()], vec!["repo-a".into()])
            .await;

        let response = handle_repo_convergence_status(&ctx, None).await;
        match response {
            ApiResponse::Ok(status) => {
                assert_eq!(status.workers.len(), 1);
                assert_eq!(status.workers[0].worker_id, "w1");
                assert_eq!(status.workers[0].drift_state, "ready");
                assert_eq!(status.summary.ready, 1);
                assert_eq!(status.status, "healthy");
            }
            ApiResponse::Error(e) => assert!(false, "Expected Ok, got error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_convergence_status_filtered_by_worker() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let wid1 = WorkerId::new("w1");
        let wid2 = WorkerId::new("w2");
        ctx.repo_convergence
            .update_required_repos(&wid1, vec!["repo-a".into()], vec!["repo-a".into()])
            .await;
        ctx.repo_convergence
            .update_required_repos(&wid2, vec!["repo-b".into()], vec![])
            .await;

        // Filter to w1 only.
        let response = handle_repo_convergence_status(&ctx, Some(&wid1)).await;
        match response {
            ApiResponse::Ok(status) => {
                assert_eq!(status.workers.len(), 1);
                assert_eq!(status.workers[0].worker_id, "w1");
            }
            ApiResponse::Error(e) => assert!(false, "Expected Ok, got error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_convergence_status_unknown_worker() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let wid = WorkerId::new("nonexistent");
        let response = handle_repo_convergence_status(&ctx, Some(&wid)).await;
        match response {
            ApiResponse::Ok(status) => {
                assert_eq!(status.workers.len(), 1);
                assert_eq!(status.workers[0].drift_state, "stale");
                assert!(!status.workers[0].remediation.is_empty());
            }
            ApiResponse::Error(e) => assert!(false, "Expected Ok, got error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_convergence_dry_run_ready_worker() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let wid = WorkerId::new("w1");
        ctx.repo_convergence
            .update_required_repos(&wid, vec!["repo-a".into()], vec!["repo-a".into()])
            .await;

        let response = handle_repo_convergence_dry_run(&ctx, &wid).await;
        match response {
            ApiResponse::Ok(dr) => {
                assert!(!dr.would_attempt, "Ready worker should not attempt sync");
                assert_eq!(dr.current_state, "ready");
            }
            ApiResponse::Error(e) => assert!(false, "Expected Ok, got error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_convergence_dry_run_drifting_worker() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let wid = WorkerId::new("w1");
        ctx.repo_convergence
            .update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        let response = handle_repo_convergence_dry_run(&ctx, &wid).await;
        match response {
            ApiResponse::Ok(dr) => {
                assert!(
                    dr.would_attempt,
                    "Drifting worker with budget should attempt"
                );
                assert_eq!(dr.current_state, "drifting");
                assert!(!dr.missing_repos.is_empty());
                assert!(dr.has_budget);
            }
            ApiResponse::Error(e) => assert!(false, "Expected Ok, got error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_convergence_dry_run_unknown_worker() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let wid = WorkerId::new("nonexistent");
        let response = handle_repo_convergence_dry_run(&ctx, &wid).await;
        match response {
            ApiResponse::Ok(dr) => {
                assert!(dr.would_attempt);
                assert_eq!(dr.current_state, "stale");
            }
            ApiResponse::Error(e) => assert!(false, "Expected Ok, got error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_convergence_repair_resets_to_drifting() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let wid = WorkerId::new("w1");
        // Set to Ready.
        ctx.repo_convergence
            .update_required_repos(&wid, vec!["repo-a".into()], vec!["repo-a".into()])
            .await;

        let response = handle_repo_convergence_repair(&ctx, &wid).await;
        match response {
            ApiResponse::Ok(repair) => {
                assert_eq!(repair.status, "ok");
                assert_eq!(repair.previous_state, "ready");
                assert_eq!(repair.new_state, "drifting");
                assert_eq!(repair.action, "reset_convergence");
            }
            ApiResponse::Error(e) => assert!(false, "Expected Ok, got error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_convergence_repair_no_repos_noop() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let wid = WorkerId::new("unknown");
        let response = handle_repo_convergence_repair(&ctx, &wid).await;
        match response {
            ApiResponse::Ok(repair) => {
                assert_eq!(repair.status, "noop");
                assert_eq!(repair.action, "none");
            }
            ApiResponse::Error(e) => assert!(false, "Expected Ok, got error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_convergence_status_json_serializable() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let ctx = make_test_context(pool);

        let wid = WorkerId::new("w1");
        ctx.repo_convergence
            .update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        let response = handle_repo_convergence_status(&ctx, None).await;
        // Must serialize without error for the API to work.
        let json = serde_json::to_string(&response).expect("Should serialize to JSON");
        assert!(json.contains("drifting"));
        assert!(json.contains("w1"));
    }

    struct TestApiFixtureProber {
        fail_closure_prefix: Option<String>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl crate::repo_convergence::ConvergenceClosureProber for TestApiFixtureProber {
        fn probe_closure<'a>(
            &'a self,
            _worker: &'a rch_common::WorkerConfig,
            closure: &'a crate::repo_convergence::BoundClosure,
            validated_paths: &'a [String],
            _timeout: Duration,
        ) -> crate::repo_convergence::ClosureProbeFuture<'a> {
            Box::pin(async move {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Some(ref prefix) = self.fail_closure_prefix
                    && closure.closure_key.contains(prefix)
                {
                    return Err("simulated partial probe failure".to_string());
                }
                let mut present = Vec::new();
                let mut missing = Vec::new();
                for path in validated_paths {
                    if std::path::Path::new(path).is_dir() {
                        present.push(path.clone());
                    } else {
                        missing.push(path.clone());
                    }
                }
                Ok(crate::repo_convergence::ClosureProbeOutcome {
                    present_repos: present,
                    missing_repos: missing,
                    revisions: std::collections::BTreeMap::new(),
                    duration_ms: 1,
                })
            })
        }
    }

    #[tokio::test]
    async fn test_bd_vvmd_3_5_status_distinguishes_missing_coverage_stale_drift_and_ready() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        for (id, host) in [("w-ready", "10.0.1.1"), ("w-untracked", "10.0.1.2")] {
            pool.add_worker(rch_common::WorkerConfig {
                id: WorkerId::new(id),
                host: host.to_string(),
                user: "ubuntu".to_string(),
                identity_file: "~/.ssh/id_rsa".to_string(),
                total_slots: 4,
                priority: 100,
                tags: vec!["rust".to_string()],
                ..Default::default()
            })
            .await;
        }
        let ctx = make_test_context(pool);

        // 0 tracked workers across a 2-worker pool -> status "unknown", never "healthy".
        match handle_repo_convergence_status(&ctx, None).await {
            ApiResponse::Ok(st) => {
                assert_eq!(st.status, "unknown");
                assert_eq!(st.summary.total_workers, 0);
                assert_eq!(st.untracked_workers, vec!["w-ready", "w-untracked"]);
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }

        // Only 1 of 2 assignable pool workers converged -> status "partial" (missing coverage).
        let wid_ready = WorkerId::new("w-ready");
        ctx.repo_convergence
            .update_required_repos(
                &wid_ready,
                vec!["/data/projects/app".into()],
                vec!["/data/projects/app".into()],
            )
            .await;
        match handle_repo_convergence_status(&ctx, None).await {
            ApiResponse::Ok(st) => {
                assert_eq!(st.status, "partial");
                assert_eq!(st.summary.ready, 1);
                assert_eq!(st.untracked_workers, vec!["w-untracked"]);
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }

        // Once both are Ready -> status "healthy", untracked_workers empty.
        let wid_other = WorkerId::new("w-untracked");
        ctx.repo_convergence
            .update_required_repos(
                &wid_other,
                vec!["/data/projects/app".into()],
                vec!["/data/projects/app".into()],
            )
            .await;
        match handle_repo_convergence_status(&ctx, None).await {
            ApiResponse::Ok(st) => {
                assert_eq!(st.status, "healthy");
                assert_eq!(st.summary.ready, 2);
                assert!(st.untracked_workers.is_empty());
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_bd_vvmd_3_5_denied_unknown_and_active_build_workers_refused_without_writes() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        for (id, host) in [("w-disabled", "10.0.2.1"), ("w-busy", "10.0.2.2")] {
            pool.add_worker(rch_common::WorkerConfig {
                id: WorkerId::new(id),
                host: host.to_string(),
                user: "ubuntu".to_string(),
                identity_file: "~/.ssh/id_rsa".to_string(),
                total_slots: 4,
                priority: 100,
                tags: vec!["rust".to_string()],
                ..Default::default()
            })
            .await;
        }
        pool.set_status(&WorkerId::new("w-disabled"), WorkerStatus::Disabled)
            .await;
        let ctx = make_test_context(pool);

        // Seed both workers Ready so we can assert ZERO writes on refusal.
        for id in ["w-disabled", "w-busy"] {
            ctx.repo_convergence
                .update_required_repos(
                    &WorkerId::new(id),
                    vec!["/data/projects/app".into()],
                    vec!["/data/projects/app".into()],
                )
                .await;
        }

        // Denied (disabled) worker refused in both dry-run and repair with zero mutations.
        match handle_repo_convergence_dry_run(&ctx, &WorkerId::new("w-disabled")).await {
            ApiResponse::Ok(dr) => {
                assert_eq!(dr.status, "refused");
                assert!(!dr.would_attempt);
                assert!(!dr.worker_admissible);
                assert!(dr.preview_only);
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
        match handle_repo_convergence_repair(&ctx, &WorkerId::new("w-disabled")).await {
            ApiResponse::Ok(rep) => {
                assert_eq!(rep.status, "refused");
                assert_eq!(rep.action, "refused_worker_denied");
                assert!(!rep.audit_id.is_empty());
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
        assert_eq!(
            ctx.repo_convergence
                .get_drift_state(&WorkerId::new("w-disabled"))
                .await,
            crate::repo_convergence::ConvergenceDriftState::Ready,
            "refused repair must not mutate worker convergence state"
        );

        // Unknown worker against populated pool refused with zero mutations.
        match handle_repo_convergence_dry_run(&ctx, &WorkerId::new("w-ghost")).await {
            ApiResponse::Ok(dr) => {
                assert_eq!(dr.status, "refused");
                assert!(!dr.would_attempt);
                assert!(!dr.worker_admissible);
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
        match handle_repo_convergence_repair(&ctx, &WorkerId::new("w-ghost")).await {
            ApiResponse::Ok(rep) => {
                assert_eq!(rep.status, "refused");
                assert_eq!(rep.action, "refused_unknown_worker");
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }

        // Active build ownership on w-busy prevents repair with zero writes.
        let _active = ctx.history.start_active_build_with_wrapper(
            "app".to_string(),
            "w-busy".to_string(),
            "cargo test".to_string(),
            4242,
            Some("rchw-active".to_string()),
            1,
            BuildLocation::Remote,
        );
        match handle_repo_convergence_dry_run(&ctx, &WorkerId::new("w-busy")).await {
            ApiResponse::Ok(dr) => {
                assert!(!dr.would_attempt);
                assert_eq!(dr.active_build_count, 1);
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
        match handle_repo_convergence_repair(&ctx, &WorkerId::new("w-busy")).await {
            ApiResponse::Ok(rep) => {
                assert_eq!(rep.status, "refused");
                assert_eq!(rep.action, "refused_active_build_ownership");
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
        assert_eq!(
            ctx.repo_convergence
                .get_drift_state(&WorkerId::new("w-busy"))
                .await,
            crate::repo_convergence::ConvergenceDriftState::Ready
        );
    }

    #[tokio::test]
    async fn test_bd_vvmd_3_5_untrusted_paths_missing_adapter_and_private_fixture_refresh() {
        let _guard = test_guard!();
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("projects");
        let app_dir = root.join("app");
        let dep_dir = root.join("sibling-dep");
        let other_dir = root.join("other-app");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();
        // Omit sibling-dep initially so the fixture starts genuinely drifted.

        let root_str = root.to_string_lossy().to_string();
        let app_str = app_dir.to_string_lossy().to_string();
        let dep_str = dep_dir.to_string_lossy().to_string();
        let other_str = other_dir.to_string_lossy().to_string();

        let pool = WorkerPool::new();
        pool.add_worker(rch_common::WorkerConfig {
            id: WorkerId::new("w-fix"),
            host: "127.0.0.1".to_string(),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 4,
            priority: 100,
            tags: vec!["rust".to_string()],
            ..Default::default()
        })
        .await;
        let ctx = make_test_context(pool);
        ctx.repo_convergence
            .set_allowed_roots(vec![root_str.clone()])
            .await;

        let wid = WorkerId::new("w-fix");
        let now_ms = chrono::Utc::now().timestamp_millis();
        let incarnation = ctx.repo_convergence.daemon_incarnation().to_string();

        // Record an authenticated drifting observation (missing sibling-dep).
        let obs_app = RepoConvergenceObservationRequest {
            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
            worker_id: "w-fix".to_string(),
            build_id: 101,
            local_wrapper_id: "rchw-1".to_string(),
            daemon_incarnation: Some(incarnation.clone()),
            namespace: format!("canonical:{root_str}"),
            closure_key: app_str.clone(),
            closure_version: rch_common::compute_convergence_closure_version(
                &[app_str.clone(), dep_str.clone()],
                None,
            ),
            required_repos: vec![app_str.clone(), dep_str.clone()],
            observed_repos: vec![app_str.clone()],
            missing_repos: vec![dep_str.clone()],
            synced_count: 1,
            skipped_count: 0,
            failed_count: 1,
            duration_ms: 5,
            observed_at_unix_ms: now_ms,
            report_seq: 1,
            failure: Some("missing sibling-dep".to_string()),
        };
        assert!(
            ctx.repo_convergence
                .record_build_observation(&obs_app)
                .await
                .unwrap()
                .accepted
        );

        // 1. Missing adapter: dry-run reports adapter_available=false and exact scoped repos;
        //    repair surfaces degraded + probe_error rather than faking Ready.
        match handle_repo_convergence_dry_run(&ctx, &wid).await {
            ApiResponse::Ok(dr) => {
                assert_eq!(dr.status, "ok");
                assert!(dr.would_attempt);
                assert!(!dr.adapter_available);
                assert!(dr.preview_only);
                assert_eq!(dr.scoped_candidate_repos.len(), 2);
                assert!(dr.scoped_candidate_repos.contains(&app_str));
                assert!(dr.scoped_candidate_repos.contains(&dep_str));
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
        match handle_repo_convergence_repair(&ctx, &wid).await {
            ApiResponse::Ok(rep) => {
                assert_eq!(rep.status, "degraded");
                assert!(!rep.refreshed_from_observation);
                assert!(
                    rep.probe_error
                        .as_deref()
                        .unwrap_or("")
                        .contains("convergence_adapter_unavailable")
                );
                assert_eq!(rep.new_state, "drifting");
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }

        // 2. Wire real fixture prober and restore sibling-dep on disk ->
        //    preview stays strictly read-only (0 prober calls!), then repair refreshes to Ready!
        let prober = Arc::new(TestApiFixtureProber {
            fail_closure_prefix: None,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        ctx.repo_convergence.set_prober(Some(prober.clone())).await;
        std::fs::create_dir_all(&dep_dir).unwrap();

        match handle_repo_convergence_dry_run(&ctx, &wid).await {
            ApiResponse::Ok(dr) => {
                assert_eq!(dr.status, "ok");
                assert!(dr.would_attempt);
                assert!(dr.preview_only);
                assert_eq!(
                    prober.calls.load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "dry-run preview must never invoke mutating or remote actions"
                );
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
        match handle_repo_convergence_repair(&ctx, &wid).await {
            ApiResponse::Ok(rep) => {
                assert_eq!(rep.status, "ok");
                assert_eq!(rep.action, "reset_and_refreshed");
                assert!(rep.refreshed_from_observation);
                assert!(rep.probe_error.is_none());
                assert_eq!(rep.new_state, "ready");
                assert_eq!(prober.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }

        // 3. Partial failure: add a second closure whose probe fails -> repair reports "partial".
        let obs_other = RepoConvergenceObservationRequest {
            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
            worker_id: "w-fix".to_string(),
            build_id: 102,
            local_wrapper_id: "rchw-2".to_string(),
            daemon_incarnation: Some(incarnation.clone()),
            namespace: format!("canonical:{root_str}"),
            closure_key: other_str.clone(),
            closure_version: rch_common::compute_convergence_closure_version(
                std::slice::from_ref(&other_str),
                None,
            ),
            required_repos: vec![other_str.clone()],
            observed_repos: vec![other_str.clone()],
            missing_repos: vec![],
            synced_count: 1,
            skipped_count: 0,
            failed_count: 0,
            duration_ms: 2,
            observed_at_unix_ms: now_ms + 10,
            report_seq: 1,
            failure: None,
        };
        assert!(
            ctx.repo_convergence
                .record_build_observation(&obs_other)
                .await
                .unwrap()
                .accepted
        );
        ctx.repo_convergence
            .set_prober(Some(Arc::new(TestApiFixtureProber {
                fail_closure_prefix: Some("other-app".to_string()),
                calls: std::sync::atomic::AtomicUsize::new(0),
            })))
            .await;
        match handle_repo_convergence_repair(&ctx, &wid).await {
            ApiResponse::Ok(rep) => {
                assert_eq!(rep.status, "partial");
                assert_eq!(rep.action, "reset_and_partial_refresh");
                assert_ne!(
                    rep.new_state, "ready",
                    "partial repair probe failure must never promote worker to ready"
                );
                assert!(rep.refreshed_from_observation);
                assert!(rep.probe_error.is_some());
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }

        // 4. Untrusted path outside allowed_roots is refused locally in both dry-run and repair.
        ctx.repo_convergence
            .update_required_repos(
                &wid,
                vec![app_str.clone(), "/etc/shadow".to_string()],
                vec![app_str.clone()],
            )
            .await;
        match handle_repo_convergence_dry_run(&ctx, &wid).await {
            ApiResponse::Ok(dr) => {
                assert_eq!(dr.status, "refused");
                assert!(!dr.would_attempt);
                assert_eq!(dr.rejected_repos, vec!["/etc/shadow"]);
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
        match handle_repo_convergence_repair(&ctx, &wid).await {
            ApiResponse::Ok(rep) => {
                assert_eq!(rep.status, "refused");
                assert_eq!(rep.action, "refused_untrusted_path");
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }
    }

    #[tokio::test]
    async fn test_audit_regressions_api_incarnation_allowlist_partial_status_and_concurrent_repair()
    {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        for (id, host) in [("w-a", "10.0.9.1"), ("w-b", "10.0.9.2")] {
            pool.add_worker(rch_common::WorkerConfig {
                id: WorkerId::new(id),
                host: host.to_string(),
                user: "ubuntu".to_string(),
                identity_file: "~/.ssh/id_rsa".to_string(),
                total_slots: 4,
                priority: 100,
                tags: vec!["rust".to_string()],
                ..Default::default()
            })
            .await;
        }

        // Persist an active build to disk, then reload into a fresh BuildHistory
        // to simulate a daemon restart (`recovered_from_prior_incarnation = true`).
        let persist_dir = tempfile::tempdir().expect("history tempdir");
        let history_path = persist_dir.path().join("history.json");
        let saved_history = BuildHistory::new(100).with_persistence(history_path.clone());
        let pre_restart_build = saved_history.start_active_build_with_wrapper(
            "app".to_string(),
            "w-a".to_string(),
            "cargo check".to_string(),
            std::process::id(),
            Some("rchw-pre-restart".to_string()),
            1,
            BuildLocation::Remote,
        );
        let reloaded_history =
            Arc::new(BuildHistory::load_from_file(&history_path, 100).expect("reload history"));
        assert!(
            reloaded_history
                .active_build(pre_restart_build.id)
                .expect("recovered active build")
                .recovered_from_prior_incarnation
        );

        let mut ctx = make_test_context(pool.clone());
        ctx.history = reloaded_history;
        ctx.repo_convergence
            .set_allowed_roots(vec!["/data/projects".to_string()])
            .await;

        let now_ms = chrono::Utc::now().timestamp_millis();

        // 1. Pre-restart recovered active build with daemon_incarnation: None MUST be rejected!
        let replayed = RepoConvergenceObservationRequest {
            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
            worker_id: "w-a".to_string(),
            build_id: pre_restart_build.id,
            local_wrapper_id: "rchw-pre-restart".to_string(),
            daemon_incarnation: None,
            namespace: "canonical:/data/projects".to_string(),
            closure_key: "/data/projects/app".to_string(),
            closure_version: rch_common::compute_convergence_closure_version(
                &["/data/projects/app".to_string()],
                None,
            ),
            required_repos: vec!["/data/projects/app".to_string()],
            observed_repos: vec!["/data/projects/app".to_string()],
            missing_repos: vec![],
            synced_count: 1,
            skipped_count: 0,
            failed_count: 0,
            duration_ms: 5,
            observed_at_unix_ms: now_ms,
            report_seq: 1,
            failure: None,
        };
        let replay_resp = handle_repo_convergence_observe(&ctx, replayed).await;
        assert!(!replay_resp.accepted);
        assert_eq!(
            replay_resp.reason.as_deref(),
            Some("daemon_incarnation_mismatch")
        );

        // 2. Live post-restart build with out-of-allowlist canonical path MUST be rejected at ingest!
        let live_build = ctx.history.start_active_build_with_wrapper(
            "app".to_string(),
            "w-b".to_string(),
            "cargo check".to_string(),
            std::process::id(),
            Some("rchw-live".to_string()),
            1,
            BuildLocation::Remote,
        );
        let untrusted_obs = RepoConvergenceObservationRequest {
            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
            worker_id: "w-b".to_string(),
            build_id: live_build.id,
            local_wrapper_id: "rchw-live".to_string(),
            daemon_incarnation: Some(ctx.repo_convergence.daemon_incarnation().to_string()),
            namespace: "canonical:/etc".to_string(),
            closure_key: "/etc/passwd".to_string(),
            closure_version: rch_common::compute_convergence_closure_version(
                &["/etc/passwd".to_string()],
                None,
            ),
            required_repos: vec!["/etc/passwd".to_string()],
            observed_repos: vec!["/etc/passwd".to_string()],
            missing_repos: vec![],
            synced_count: 1,
            skipped_count: 0,
            failed_count: 0,
            duration_ms: 5,
            observed_at_unix_ms: now_ms,
            report_seq: 1,
            failure: None,
        };
        let untrusted_resp = handle_repo_convergence_observe(&ctx, untrusted_obs).await;
        assert!(!untrusted_resp.accepted);
        assert!(
            untrusted_resp
                .reason
                .as_deref()
                .is_some_and(|r| r.starts_with("allowlist_violation")),
            "expected allowlist_violation, got {:?}",
            untrusted_resp.reason
        );
        let _ = ctx
            .history
            .finish_active_build(live_build.id, 0, Some(5), None, None);
        let _ = ctx
            .history
            .finish_active_build(pre_restart_build.id, 0, Some(5), None, None);

        // 3. Mixed ready + stale workers MUST report "partial" (never "healthy").
        let wid_a = WorkerId::new("w-a");
        let wid_b = WorkerId::new("w-b");
        ctx.repo_convergence
            .update_required_repos(
                &wid_a,
                vec!["/data/projects/app".into()],
                vec!["/data/projects/app".into()],
            )
            .await;
        ctx.repo_convergence
            .update_required_repos(
                &wid_b,
                vec!["/data/projects/app".into()],
                vec!["/data/projects/app".into()],
            )
            .await;
        ctx.repo_convergence
            .invalidate_worker(&wid_b, "test_stale")
            .await;
        match handle_repo_convergence_status(&ctx, None).await {
            ApiResponse::Ok(st) => {
                assert_eq!(st.status, "partial");
                assert_eq!(st.summary.ready, 1);
                assert_eq!(st.summary.stale, 1);
                assert!(st.untracked_workers.is_empty());
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }

        // 4. Relative path in tracked_state is refused when allowed_roots is configured.
        ctx.repo_convergence
            .update_required_repos(&wid_b, vec!["relative/repo".into()], vec![])
            .await;
        match handle_repo_convergence_dry_run(&ctx, &wid_b).await {
            ApiResponse::Ok(dr) => {
                assert_eq!(dr.status, "refused");
                assert_eq!(dr.rejected_repos, vec!["relative/repo"]);
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }

        // 5. Concurrent repair while worker is already Converging is refused cleanly.
        ctx.repo_convergence.mark_converging(&wid_a).await;
        match handle_repo_convergence_repair(&ctx, &wid_a).await {
            ApiResponse::Ok(rep) => {
                assert_eq!(rep.status, "refused");
                assert_eq!(rep.action, "refused_repair_in_progress");
            }
            ApiResponse::Error(e) => panic!("unexpected error: {}", e.message),
        }

        // 6. Empty `?worker=` parameter is ignored on /status and rejected on /dry-run & /repair.
        assert!(matches!(
            parse_request("GET /repo-convergence/status?worker=").unwrap(),
            ApiRequest::RepoConvergenceStatus { worker_id: None }
        ));
        assert!(parse_request("GET /repo-convergence/dry-run?worker=").is_err());
        assert!(parse_request("POST /repo-convergence/repair?worker=%20").is_err());
    }

    #[test]
    fn test_parse_convergence_status_route() {
        let _guard = test_guard!();
        let req = parse_request("GET /repo-convergence/status").unwrap();
        assert!(
            matches!(req, ApiRequest::RepoConvergenceStatus { worker_id: None }),
            "Should parse status route without worker filter"
        );
    }

    #[test]
    fn test_parse_convergence_status_with_worker() {
        let _guard = test_guard!();
        let req = parse_request("GET /repo-convergence/status?worker=w1").unwrap();
        match req {
            ApiRequest::RepoConvergenceStatus {
                worker_id: Some(wid),
            } => {
                assert_eq!(wid.as_str(), "w1");
            }
            _ => assert!(false, "Expected RepoConvergenceStatus with worker_id"),
        }
    }

    #[test]
    fn test_parse_convergence_dry_run_route() {
        let _guard = test_guard!();
        let req = parse_request("GET /repo-convergence/dry-run?worker=w1").unwrap();
        match req {
            ApiRequest::RepoConvergenceDryRun { worker_id } => {
                assert_eq!(worker_id.as_str(), "w1");
            }
            _ => assert!(false, "Expected RepoConvergenceDryRun"),
        }
    }

    #[test]
    fn test_parse_convergence_dry_run_missing_worker() {
        let _guard = test_guard!();
        let result = parse_request("GET /repo-convergence/dry-run");
        assert!(result.is_err(), "Should fail without worker parameter");
    }

    #[test]
    fn test_parse_convergence_repair_route() {
        let _guard = test_guard!();
        let req = parse_request("POST /repo-convergence/repair?worker=w1").unwrap();
        match req {
            ApiRequest::RepoConvergenceRepair { worker_id } => {
                assert_eq!(worker_id.as_str(), "w1");
            }
            _ => assert!(false, "Expected RepoConvergenceRepair"),
        }
    }

    #[test]
    fn test_parse_convergence_repair_requires_post() {
        let _guard = test_guard!();
        let result = parse_request("GET /repo-convergence/repair?worker=w1");
        assert!(result.is_err(), "Repair should require POST method");
    }

    #[test]
    fn test_parse_convergence_unknown_subpath() {
        let _guard = test_guard!();
        let result = parse_request("GET /repo-convergence/unknown");
        assert!(result.is_err(), "Unknown subpath should error");
    }

    #[test]
    fn test_parse_convergence_observe_route_requires_post() {
        let _guard = test_guard!();
        assert!(matches!(
            parse_request("POST /repo-convergence/observe").unwrap(),
            ApiRequest::RepoConvergenceObserve
        ));
        assert!(parse_request("GET /repo-convergence/observe").is_err());
    }

    #[tokio::test]
    async fn test_convergence_observe_two_workers_missing_and_valid_and_auth_guards() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        for (id, host) in [("worker-a", "10.0.0.1"), ("worker-b", "10.0.0.2")] {
            pool.add_worker(rch_common::WorkerConfig {
                id: WorkerId::new(id),
                host: host.to_string(),
                user: "ubuntu".to_string(),
                identity_file: "~/.ssh/id_rsa".to_string(),
                total_slots: 4,
                priority: 100,
                tags: vec!["rust".to_string()],
                ..Default::default()
            })
            .await;
        }
        let ctx = make_test_context(pool);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let incarnation = ctx.repo_convergence.daemon_incarnation().to_string();

        // Start two real active remote builds — one on worker-a, one on worker-b.
        let build_a = ctx
            .history
            .start_active_build_with_wrapper(
                "app".to_string(),
                "worker-a".to_string(),
                "cargo check".to_string(),
                1001,
                Some("rchw-owner-a".to_string()),
                1,
                BuildLocation::Remote,
            )
            .id;
        let build_b = ctx
            .history
            .start_active_build_with_wrapper(
                "app".to_string(),
                "worker-b".to_string(),
                "cargo check".to_string(),
                1002,
                Some("rchw-owner-b".to_string()),
                1,
                BuildLocation::Remote,
            )
            .id;

        async fn send_socket_request(ctx: &DaemonContext, payload: &str) -> serde_json::Value {
            let (mut client, server) = UnixStream::pair().unwrap();
            let (shutdown_tx, _) = tokio::sync::mpsc::channel(1);
            let task = tokio::spawn(handle_connection(server, ctx.clone(), shutdown_tx));
            client.write_all(payload.as_bytes()).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut response))
                .await
                .expect("socket response deadline")
                .unwrap();
            task.await.unwrap().unwrap();
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
        }

        let required = vec![
            "/data/projects/app".to_string(),
            "/data/projects/sibling-dep".to_string(),
        ];
        let version = rch_common::compute_convergence_closure_version(&required, None);

        // 1. Unauthenticated / wrong wrapper owner is rejected without mutating state.
        let forged = RepoConvergenceObservationRequest {
            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
            worker_id: "worker-a".to_string(),
            build_id: build_a,
            local_wrapper_id: "rchw-wrong-owner".to_string(),
            daemon_incarnation: Some(incarnation.clone()),
            namespace: "canonical:/data/projects".to_string(),
            closure_key: "/data/projects/app".to_string(),
            closure_version: version.clone(),
            required_repos: required.clone(),
            observed_repos: required.clone(),
            missing_repos: vec![],
            synced_count: 2,
            failed_count: 0,
            skipped_count: 0,
            duration_ms: 25,
            failure: None,
            observed_at_unix_ms: now_ms,
            report_seq: 1,
        };
        let forged_resp = send_socket_request(
            &ctx,
            &format!(
                "POST /repo-convergence/observe\n{}\n",
                serde_json::to_string(&forged).unwrap()
            ),
        )
        .await;
        assert_eq!(forged_resp["accepted"], false);
        assert_eq!(forged_resp["status"], "rejected");

        // 2. Worker-A posts a valid converged observation over the real socket.
        let obs_a = RepoConvergenceObservationRequest {
            local_wrapper_id: "rchw-owner-a".to_string(),
            ..forged.clone()
        };
        let resp_a = send_socket_request(
            &ctx,
            &format!(
                "POST /repo-convergence/observe\n{}\n",
                serde_json::to_string(&obs_a).unwrap()
            ),
        )
        .await;
        assert_eq!(resp_a["accepted"], true);
        assert_eq!(resp_a["drift_state"], "ready");

        // 3. Worker-B posts a partial failure observation missing `/data/projects/sibling-dep`.
        let obs_b = RepoConvergenceObservationRequest {
            worker_id: "worker-b".to_string(),
            build_id: build_b,
            local_wrapper_id: "rchw-owner-b".to_string(),
            observed_repos: vec!["/data/projects/app".to_string()],
            missing_repos: vec!["/data/projects/sibling-dep".to_string()],
            synced_count: 1,
            failed_count: 1,
            failure: Some("sibling sync failed".to_string()),
            ..forged
        };
        let resp_b = send_socket_request(
            &ctx,
            &format!(
                "POST /repo-convergence/observe\n{}\n",
                serde_json::to_string(&obs_b).unwrap()
            ),
        )
        .await;
        assert_eq!(resp_b["accepted"], true);
        assert_eq!(resp_b["drift_state"], "drifting");

        // 4. Two-worker GET /repo-convergence/status reports ready on worker-a and
        // exact missing `/data/projects/sibling-dep` on worker-b.
        let status = send_socket_request(&ctx, "GET /repo-convergence/status\n").await;
        assert_eq!(status["status"], "converging");
        assert_eq!(status["summary"]["total_workers"], 2);
        assert_eq!(status["summary"]["ready"], 1);
        assert_eq!(status["summary"]["drifting"], 1);
        let workers = status["workers"].as_array().unwrap();
        assert_eq!(workers[0]["worker_id"], "worker-a");
        assert_eq!(workers[0]["drift_state"], "ready");
        assert_eq!(workers[0]["missing_repos"].as_array().unwrap().len(), 0);
        assert_eq!(workers[1]["worker_id"], "worker-b");
        assert_eq!(workers[1]["drift_state"], "drifting");
        assert_eq!(
            workers[1]["missing_repos"],
            serde_json::json!(["/data/projects/sibling-dep"])
        );

        // 5. Releasing worker-a with worker_live_checkout_refused invalidates worker-a to stale.
        let release_resp = send_socket_request(
            &ctx,
            &format!(
                "POST /release-worker?worker=worker-a&slots=1&build_id={build_a}&local_wrapper_id=rchw-owner-a&exit_code=1&worker_live_checkout_refused=1\n"
            ),
        )
        .await;
        assert_eq!(release_resp, serde_json::json!({}));
        assert_eq!(
            ctx.repo_convergence
                .get_drift_state(&WorkerId::new("worker-a"))
                .await,
            crate::repo_convergence::ConvergenceDriftState::Stale
        );
    }

    #[tokio::test]
    async fn test_select_worker_convergence_queue_wait_revalidates_divergence_and_deadlines() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        for (name, speed) in [("worker-a", 80.0), ("worker-b", 95.0)] {
            pool.add_worker(rch_common::WorkerConfig {
                id: WorkerId::new(name),
                host: format!("{name}.example.internal"),
                user: "ubuntu".to_string(),
                identity_file: "~/.ssh/id_rsa".to_string(),
                total_slots: 2,
                priority: 100,
                tags: vec!["rust".to_string()],
                ..Default::default()
            })
            .await;
            let w = pool.get(&WorkerId::new(name)).await.unwrap();
            w.set_speed_score(speed);
        }
        let ctx = make_test_context(pool.clone());
        assert!(
            ctx.worker_selector.repo_convergence.is_some(),
            "selector must be wired to repo_convergence"
        );

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let incarnation = ctx.repo_convergence.daemon_incarnation().to_string();
        let required = vec![
            "/data/projects/app".to_string(),
            "/data/projects/sibling-dep".to_string(),
        ];
        let version = rch_common::compute_convergence_closure_version(&required, None);

        // Start two live builds to authenticate convergence reports.
        let build_a = ctx
            .history
            .start_active_build_with_wrapper(
                "app".to_string(),
                "worker-a".to_string(),
                "cargo check".to_string(),
                std::process::id(),
                Some("rchw-auth-a".to_string()),
                1,
                BuildLocation::Remote,
            )
            .id;
        let build_b = ctx
            .history
            .start_active_build_with_wrapper(
                "app".to_string(),
                "worker-b".to_string(),
                "cargo check".to_string(),
                std::process::id(),
                Some("rchw-auth-b".to_string()),
                1,
                BuildLocation::Remote,
            )
            .id;

        // worker-a Ready for /data/projects/app; worker-b Failed (budgets exhausted) for /data/projects/app.
        let obs_a = RepoConvergenceObservationRequest {
            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
            worker_id: "worker-a".to_string(),
            build_id: build_a,
            local_wrapper_id: "rchw-auth-a".to_string(),
            daemon_incarnation: Some(incarnation.clone()),
            namespace: "canonical:/data/projects".to_string(),
            closure_key: "/data/projects/app".to_string(),
            closure_version: version.clone(),
            required_repos: required.clone(),
            observed_repos: required.clone(),
            missing_repos: vec![],
            synced_count: 2,
            failed_count: 0,
            skipped_count: 0,
            duration_ms: 10,
            failure: None,
            observed_at_unix_ms: now_ms,
            report_seq: 1,
        };
        assert!(
            handle_repo_convergence_observe(&ctx, obs_a.clone())
                .await
                .accepted
        );

        let obs_b = RepoConvergenceObservationRequest {
            worker_id: "worker-b".to_string(),
            build_id: build_b,
            local_wrapper_id: "rchw-auth-b".to_string(),
            observed_repos: vec!["/data/projects/app".to_string()],
            missing_repos: vec!["/data/projects/sibling-dep".to_string()],
            synced_count: 1,
            failed_count: 1,
            failure: Some("sibling sync failed".to_string()),
            report_seq: 1,
            ..obs_a.clone()
        };
        assert!(handle_repo_convergence_observe(&ctx, obs_b).await.accepted);
        let wid_b = WorkerId::new("worker-b");
        for _ in 0..3 {
            ctx.repo_convergence
                .record_convergence_attempt(
                    &wid_b,
                    1,
                    1,
                    0,
                    10,
                    Some("worker-level sibling sync failed".to_string()),
                )
                .await
                .unwrap();
        }

        // Complete the seeding builds so project exclusions don't mask slot/convergence checks.
        let _ = ctx
            .history
            .finish_active_build(build_a, 0, Some(10), None, None);
        let _ = ctx
            .history
            .finish_active_build(build_b, 1, Some(10), None, None);

        // 1. Socket-parsed closure-scoped request picks Ready worker-a over Failed worker-b.
        let query = format!(
            "GET /select-worker?project=app&cores=1&runtime=none&dry_run=1&convergence_namespace=canonical%3A%2Fdata%2Fprojects&convergence_closure_key=%2Fdata%2Fprojects%2Fapp&convergence_closure_version={version}\n"
        );
        let ApiRequest::SelectWorker {
            request,
            convergence_scope,
            ..
        } = parse_request(&query).expect("parse closure-scoped select-worker")
        else {
            panic!("expected SelectWorker");
        };
        let scope = convergence_scope.expect("scope must be parsed");
        assert_eq!(scope.namespace, "canonical:/data/projects");
        assert_eq!(scope.closure_key, "/data/projects/app");
        assert_eq!(scope.closure_version.as_deref(), Some(version.as_str()));

        let preview =
            handle_select_worker_dry_run_with_convergence(&ctx, &request, Some(&scope)).await;
        assert_eq!(
            preview.worker.as_ref().map(|w| w.id.as_str()),
            Some("worker-a"),
            "must route around Failed worker-b to Ready worker-a"
        );

        // 2. Digest binds to convergence_scope while None preserves legacy digest.
        let digest_none = queue_selection_digest(&request, Some(10)).unwrap();
        let digest_scoped =
            queue_selection_digest_with_convergence(&request, Some(10), Some(&scope)).unwrap();
        assert_ne!(digest_none, digest_scoped);

        // 3. Queue-wait revalidation: saturate worker-a (2/2 slots), enqueue waiter for app,
        // then drive worker-a to Failed mid-wait -> waiter revalidates and exits immediately
        // with AllWorkersFailedConvergence and zero leaked waiters or slots.
        let worker_a = pool.get(&WorkerId::new("worker-a")).await.unwrap();
        assert!(worker_a.reserve_slots(2).await);

        let ctx_bg = ctx.clone();
        let scope_bg = scope.clone();
        let req_bg = request.clone();
        let waiter_task = tokio::spawn(async move {
            handle_select_worker_request_with_convergence(
                &ctx_bg,
                req_bg,
                false,
                true,
                QueueWait::Standard(Some(10)),
                Some("rchw-queued-reval".to_string()),
                false,
                Some(&scope_bg),
            )
            .await
        });

        // Wait until the waiter is queued, then fail worker-a for this closure.
        tokio::time::timeout(Duration::from_secs(3), async {
            while ctx.history.queue_depth() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("waiter should enter queue while worker-a is full");

        let build_a2 = ctx
            .history
            .start_active_build_with_wrapper(
                "other".to_string(),
                "worker-a".to_string(),
                "cargo check".to_string(),
                std::process::id(),
                Some("rchw-auth-a2".to_string()),
                0,
                BuildLocation::Remote,
            )
            .id;
        let obs_fail = RepoConvergenceObservationRequest {
            worker_id: "worker-a".to_string(),
            build_id: build_a2,
            local_wrapper_id: "rchw-auth-a2".to_string(),
            observed_repos: vec!["/data/projects/app".to_string()],
            missing_repos: vec!["/data/projects/sibling-dep".to_string()],
            synced_count: 1,
            failed_count: 1,
            failure: Some("checkout corrupted mid-wait".to_string()),
            observed_at_unix_ms: now_ms + 5_000,
            report_seq: 1,
            ..obs_a.clone()
        };
        assert!(
            handle_repo_convergence_observe(&ctx, obs_fail)
                .await
                .accepted
        );
        let wid_a = WorkerId::new("worker-a");
        for _ in 0..3 {
            ctx.repo_convergence
                .record_convergence_attempt(
                    &wid_a,
                    1,
                    1,
                    0,
                    10,
                    Some("worker-level checkout corrupted mid-wait".to_string()),
                )
                .await
                .unwrap();
        }
        let _ = ctx
            .history
            .finish_active_build(build_a2, 1, Some(5), None, None);

        let reval_resp = tokio::time::timeout(Duration::from_secs(5), waiter_task)
            .await
            .expect("waiter must exit promptly after worker-a diverges to Failed")
            .expect("join waiter task")
            .expect("select handler ok");
        assert!(reval_resp.worker.is_none());
        assert_eq!(
            reval_resp.reason,
            SelectionReason::AllWorkersFailedConvergence
        );
        assert_eq!(ctx.history.queue_depth(), 0, "no leaked queued waiter");

        // 4. Queue deadline expiration with zero leaked reservations or waiters:
        // recover worker-a to Ready while keeping its slots saturated, wait with 1s timeout.
        let build_a3 = ctx
            .history
            .start_active_build_with_wrapper(
                "other".to_string(),
                "worker-a".to_string(),
                "cargo check".to_string(),
                std::process::id(),
                Some("rchw-auth-a3".to_string()),
                0,
                BuildLocation::Remote,
            )
            .id;
        let obs_recover = RepoConvergenceObservationRequest {
            worker_id: "worker-a".to_string(),
            build_id: build_a3,
            local_wrapper_id: "rchw-auth-a3".to_string(),
            observed_at_unix_ms: now_ms + 10_000,
            report_seq: 1,
            ..obs_a
        };
        assert!(
            handle_repo_convergence_observe(&ctx, obs_recover)
                .await
                .accepted
        );
        let _ = ctx
            .history
            .finish_active_build(build_a3, 0, Some(5), None, None);

        let deadline_resp = handle_select_worker_request_with_convergence(
            &ctx,
            request.clone(),
            false,
            true,
            QueueWait::Standard(Some(1)),
            Some("rchw-queued-deadline".to_string()),
            false,
            Some(&scope),
        )
        .await
        .expect("deadline request ok");
        assert!(deadline_resp.worker.is_none());
        assert_eq!(
            deadline_resp.reason,
            SelectionReason::SelectionError("queue_timeout".to_string())
        );
        assert_eq!(
            ctx.history.queue_depth(),
            0,
            "no leaked queued waiter after deadline"
        );

        // Release our synthetic slot hold and verify slots return cleanly to 2.
        worker_a.release_slots(2).await;
        assert_eq!(worker_a.available_slots().await, 2);

        // 5. Partial convergence params rejected cleanly; legacy request omitting both works.
        assert!(
            parse_request(
                "GET /select-worker?project=app&convergence_namespace=canonical:/data/projects\n"
            )
            .is_err()
        );
        let legacy = parse_request("GET /select-worker?project=app&cores=1\n").unwrap();
        assert!(matches!(
            legacy,
            ApiRequest::SelectWorker {
                convergence_scope: None,
                ..
            }
        ));
    }

    // ------------------------------------------------------------------
    // worker_issue: the admin axis must win over the telemetry gap it causes.
    //
    // Regression for the field incident where `hz3` sat at 0/10 top-priority
    // slots for ~18 h while `rch status` reported only "stale/missing pressure
    // telemetry" with a remediation ("wait for the next poll, or
    // `rch daemon restart`") that could never work: the poller skips
    // Drained/Disabled workers, and an admin disable is persisted and
    // re-applied on startup.
    // ------------------------------------------------------------------

    /// A disabled worker whose telemetry has (inevitably) gone stale must
    /// report the DISABLE, name its reason, and point at `rch workers enable` —
    /// never the unreachable "wait for the next poll" advice.
    #[test]
    fn worker_issue_disabled_beats_the_telemetry_gap_it_causes() {
        let _guard = test_guard!();
        let issue = worker_issue(
            "hz3",
            WorkerStatus::Disabled,
            CircuitState::Closed,
            PressureState::TelemetryGap,
            "telemetry_unavailable",
            Some("e104-timeout-orphan-unverified: remote build process group not verified dead"),
        )
        .expect("a disabled worker must surface an issue");

        assert_eq!(issue.severity, "warning");
        assert!(
            issue.summary.contains("administratively disabled"),
            "summary must name the real cause, got: {}",
            issue.summary
        );
        assert!(
            issue.summary.contains("e104-timeout-orphan-unverified"),
            "summary must carry the recorded disable reason, got: {}",
            issue.summary
        );
        assert!(
            !issue.summary.contains("stale/missing pressure telemetry"),
            "the telemetry gap must not mask the disable, got: {}",
            issue.summary
        );

        let fix = issue.remediation.expect("a disable is actionable");
        assert!(
            fix.contains("rch workers enable hz3"),
            "must point at the only command that clears it, got: {fix}"
        );
        assert!(
            !fix.contains("daemon restart"),
            "a restart re-applies the durable disable; never suggest it here, got: {fix}"
        );
    }

    /// Same bug class on the sibling admin state: `should_poll_worker` skips
    /// `Drained` too, so it would have grown the identical phantom gap.
    #[test]
    fn worker_issue_drained_beats_the_telemetry_gap_it_causes() {
        let _guard = test_guard!();
        let issue = worker_issue(
            "hz4",
            WorkerStatus::Drained,
            CircuitState::Closed,
            PressureState::TelemetryGap,
            "telemetry_unavailable",
            None,
        )
        .expect("a drained worker must surface an issue");

        assert_eq!(issue.severity, "warning");
        assert!(issue.summary.contains("drained"), "got: {}", issue.summary);
        assert!(
            !issue.summary.contains("stale/missing pressure telemetry"),
            "got: {}",
            issue.summary
        );
        assert!(
            issue
                .remediation
                .expect("drain is actionable")
                .contains("rch workers enable hz4")
        );
    }

    /// A disable with no recorded reason must still be reported, and must not
    /// print an empty parenthetical.
    #[test]
    fn worker_issue_disabled_without_a_recorded_reason_is_still_explicit() {
        let _guard = test_guard!();
        let issue = worker_issue(
            "omarchy",
            WorkerStatus::Disabled,
            CircuitState::Closed,
            PressureState::Healthy,
            "pressure_healthy",
            None,
        )
        .expect("a disabled worker must surface an issue");
        assert!(
            issue.summary.contains("no reason recorded"),
            "got: {}",
            issue.summary
        );
    }

    /// The admin axis also dominates an open circuit: probing a worker the
    /// operator disabled cannot bring it back, so `--force` would be the same
    /// confident-wrong advice.
    #[test]
    fn worker_issue_disabled_beats_an_open_circuit() {
        let _guard = test_guard!();
        let issue = worker_issue(
            "wsurf",
            WorkerStatus::Disabled,
            CircuitState::Open,
            PressureState::TelemetryGap,
            "telemetry_unavailable",
            Some("maintenance"),
        )
        .expect("issue expected");
        assert!(
            issue.summary.contains("administratively disabled"),
            "got: {}",
            issue.summary
        );
        assert!(
            !issue.summary.contains("Circuit open"),
            "got: {}",
            issue.summary
        );
    }

    /// The fix must NOT silence real telemetry gaps on workers that are still
    /// in service — those keep the daemon-driven advice, which is correct there.
    #[test]
    fn worker_issue_active_worker_keeps_the_telemetry_gap_warning() {
        let _guard = test_guard!();
        let issue = worker_issue(
            "vmi1264463",
            WorkerStatus::Healthy,
            CircuitState::Closed,
            PressureState::TelemetryGap,
            "disk_metrics_unavailable",
            None,
        )
        .expect("an active worker in a telemetry gap must still warn");
        assert!(
            issue.summary.contains("stale/missing pressure telemetry"),
            "got: {}",
            issue.summary
        );
        assert!(
            issue
                .remediation
                .expect("gap advice retained")
                .contains("daemon-driven")
        );
    }

    /// Untouched arms still behave: an open circuit and a critical-pressure
    /// worker keep their original error-severity issues, and a healthy worker
    /// reports nothing at all.
    #[test]
    fn worker_issue_preserves_the_pre_existing_arms() {
        let _guard = test_guard!();
        let circuit = worker_issue(
            "w1",
            WorkerStatus::Healthy,
            CircuitState::Open,
            PressureState::Healthy,
            "pressure_healthy",
            None,
        )
        .expect("issue expected");
        assert_eq!(circuit.severity, "error");
        assert!(circuit.summary.contains("Circuit open"));
        // Worker-scoped, so `rch check` rates it degraded rather than not ready.
        assert_eq!(circuit.worker_id.as_deref(), Some("w1"));

        let critical = worker_issue(
            "w2",
            WorkerStatus::Healthy,
            CircuitState::Closed,
            PressureState::Critical,
            "disk_ratio_below_critical",
            None,
        )
        .expect("issue expected");
        assert_eq!(critical.severity, "error");
        assert!(critical.summary.contains("critical pressure state"));
        assert_eq!(critical.worker_id.as_deref(), Some("w2"));

        let unreachable = worker_issue(
            "w3",
            WorkerStatus::Unreachable,
            CircuitState::Closed,
            PressureState::Healthy,
            "pressure_healthy",
            None,
        )
        .expect("issue expected");
        assert_eq!(unreachable.severity, "error");
        assert!(unreachable.summary.contains("is unreachable"));

        let degraded = worker_issue(
            "w4",
            WorkerStatus::Degraded,
            CircuitState::Closed,
            PressureState::Healthy,
            "pressure_healthy",
            None,
        )
        .expect("issue expected");
        assert_eq!(degraded.severity, "warning");
        assert!(degraded.remediation.is_none());

        assert!(
            worker_issue(
                "w5",
                WorkerStatus::Healthy,
                CircuitState::Closed,
                PressureState::Healthy,
                "pressure_healthy",
                None,
            )
            .is_none(),
            "a healthy worker must report no issue"
        );
    }

    #[test]
    fn classify_selection_admission_covers_all_outcomes_without_other_collapse() {
        use rch_telemetry::remediation::{AdmissionDecision, normalize_fallback_reason};

        let sample_worker = SelectedWorker {
            id: WorkerId::new("w1"),
            host: "127.0.0.1".to_string(),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/id_ed25519".to_string(),
            remote_base: None,
            slots_available: 2,
            reserved_slots: Some(2),
            speed_score: 50.0,
            declared_os: Some("linux".to_string()),
            project_lane: 0,
            disk_budget: None,
        };

        let remote_cases = [
            (SelectionReason::Success, "success"),
            (SelectionReason::AffinityPinned, "affinity_pinned"),
            (SelectionReason::AffinityFallback, "affinity_fallback"),
        ];
        for (reason, expected_label) in remote_cases {
            let response = SelectionResponse {
                worker: Some(sample_worker.clone()),
                reason,
                build_id: Some(1),
                diagnostics: None,
            };
            let (decision, label) = classify_selection_admission(&response);
            assert_eq!(decision, AdmissionDecision::Remote);
            assert_eq!(label, expected_label);
            assert_eq!(normalize_fallback_reason(label), label);
        }

        let refused_cases = [
            (
                SelectionReason::SourceTopologyIncompatible,
                "source_topology_incompatible",
            ),
            (
                SelectionReason::SelectionError("restart_admission_barrier_active".to_string()),
                "admission_closed",
            ),
            (
                SelectionReason::SelectionError("durable_ownership_uncertain".to_string()),
                "admission_closed",
            ),
            (cancelled_selection().reason, "cancelled"),
            (
                SelectionReason::SelectionError("hook_exited".to_string()),
                "hook_exited",
            ),
        ];
        for (reason, expected_label) in refused_cases {
            let response = SelectionResponse {
                worker: None,
                reason,
                build_id: None,
                diagnostics: None,
            };
            let (decision, label) = classify_selection_admission(&response);
            assert_eq!(decision, AdmissionDecision::Refused);
            assert_eq!(label, expected_label);
            assert_eq!(normalize_fallback_reason(label), label);
        }

        let local_cases = [
            (
                SelectionReason::NoWorkersConfigured,
                "no_workers_configured",
            ),
            (
                SelectionReason::AllWorkersUnreachable,
                "all_workers_unreachable",
            ),
            (SelectionReason::AllCircuitsOpen, "all_circuits_open"),
            (SelectionReason::AllWorkersBusy, "all_workers_busy"),
            (
                SelectionReason::NoWorkersPassedHealth,
                "no_workers_passed_health",
            ),
            (
                SelectionReason::AllWorkersFailedPreflight,
                "all_workers_failed_preflight",
            ),
            (
                SelectionReason::AllWorkersFailedConvergence,
                "all_workers_failed_convergence",
            ),
            (
                SelectionReason::NoAdmissibleWorkers("disk".to_string()),
                "no_admissible_workers",
            ),
            (SelectionReason::NoMatchingWorkers, "no_matching_workers"),
            (
                SelectionReason::NoWorkersWithRuntime("Go".to_string()),
                "no_workers_with_runtime",
            ),
            (
                SelectionReason::SelectionError("queue_timeout".to_string()),
                "queue_timeout",
            ),
            (
                SelectionReason::SelectionError("unexpected".to_string()),
                "selection_error",
            ),
        ];
        for (reason, expected_label) in local_cases {
            let response = SelectionResponse {
                worker: None,
                reason,
                build_id: None,
                diagnostics: None,
            };
            let (decision, label) = classify_selection_admission(&response);
            assert_eq!(decision, AdmissionDecision::Local);
            assert_eq!(label, expected_label);
            assert_eq!(normalize_fallback_reason(label), label);
        }
    }

    #[tokio::test]
    async fn handle_select_worker_records_remote_refused_queued_and_local_remediation_metrics() {
        use rch_common::queue_contract::QueueContractOutcome;
        use rch_telemetry::remediation::{AdmissionDecision, RemediationMetrics};

        let metrics = rch_telemetry::remediation::init_global(
            RemediationMetrics::new().expect("construct remediation metrics"),
        );
        let base_remote = metrics.admission_count(AdmissionDecision::Remote, "success");
        let base_refused = metrics.admission_count(AdmissionDecision::Refused, "admission_closed");
        let base_local_empty =
            metrics.admission_count(AdmissionDecision::Local, "no_workers_configured");
        let base_queued = metrics.admission_count(AdmissionDecision::Queued, "all_workers_busy");
        let base_waiting_streamed =
            metrics.queue_outcome_count(&QueueContractOutcome::WaitingStreamed);
        let base_wait_samples = metrics.queue_wait_sample_count();

        let make_req = || SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            job_mode: false,
            project: "bd-vw8ld-metrics".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: Vec::new(),
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        // 1. Local fallback when no workers are configured.
        let empty_ctx = make_test_context(WorkerPool::new());
        let empty_resp = handle_select_worker(&empty_ctx, make_req(), false, None)
            .await
            .unwrap();
        assert!(empty_resp.worker.is_none());
        assert!(
            metrics.admission_count(AdmissionDecision::Local, "no_workers_configured")
                > base_local_empty
        );

        // 2. Refused when admission barrier is closed.
        let closed_ctx = make_test_context(WorkerPool::new());
        closed_ctx.admission_barrier.write().await.begin_shutdown();
        let closed_resp = handle_select_worker(&closed_ctx, make_req(), false, None)
            .await
            .unwrap();
        assert!(closed_resp.worker.is_none());
        assert!(
            metrics.admission_count(AdmissionDecision::Refused, "admission_closed") > base_refused
        );

        // 3. Remote admission on a healthy idle worker.
        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("w-metrics", 4)).await;
        let ctx = make_test_context(pool.clone());
        let remote_resp = handle_select_worker(&ctx, make_req(), false, None)
            .await
            .unwrap();
        assert!(remote_resp.worker.is_some());
        assert!(metrics.admission_count(AdmissionDecision::Remote, "success") > base_remote);

        // 4. Queued while saturated, then promoted to Remote + StartedRunning.
        let worker = pool.get(&WorkerId::new("w-metrics")).await.unwrap();
        assert!(worker.reserve_slots(2).await);
        let releaser = worker.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            releaser.release_slots(2).await;
        });
        let mut queued_req = make_req();
        queued_req.project = "bd-vw8ld-queued".to_string();
        let queued_resp = handle_select_worker(&ctx, queued_req, true, Some(3))
            .await
            .unwrap();
        assert!(queued_resp.worker.is_some());
        assert!(
            metrics.admission_count(AdmissionDecision::Queued, "all_workers_busy") > base_queued
        );
        assert!(
            metrics.queue_outcome_count(&QueueContractOutcome::WaitingStreamed)
                > base_waiting_streamed
        );
        assert!(metrics.queue_wait_sample_count() > base_wait_samples);
    }

    #[test]
    fn prelaunch_release_requires_explicit_consistent_evidence() {
        let owned = "POST /release-worker?worker=wk&build_id=9&local_wrapper_id=wrap";
        let ordinary = format!("{owned}&exit_code=120");
        assert!(matches!(
            parse_request(&ordinary),
            Ok(ApiRequest::ReleaseWorker(_))
        ));
        let tagged = format!("{ordinary}&prelaunch_refused_v1=1");
        assert!(matches!(
            parse_request(&tagged),
            Ok(ApiRequest::ReleaseBeforeLaunch(_))
        ));
        for line in [
            format!("{owned}&exit_code=0&prelaunch_refused_v1=1"),
            format!("{tagged}&disk_peak_output_bytes=1"),
            format!("{tagged}&prelaunch_refused_v1=1"),
            format!("{ordinary}&prelaunch_refused_v1=yes"),
            "POST /release-worker?worker=wk&exit_code=120&prelaunch_refused_v1=1".into(),
        ] {
            assert!(parse_request(&line).is_err(), "{line}");
        }
    }

    #[tokio::test]
    async fn prelaunch_e330_release_invalidates_worker_disk_capacity_without_quarantine() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};

        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("w-e330", 4)).await;
        let worker = pool.get(&WorkerId::new("w-e330")).await.unwrap();
        let caps = rch_common::WorkerCapabilities {
            disk_free_gb: Some(75.0),
            disk_total_gb: Some(900.0),
            build_disk_free_gb: Some(75.0),
            build_disk_total_gb: Some(900.0),
            ..Default::default()
        };
        worker.set_capabilities(caps.clone()).await;
        let ctx = make_test_context(pool.clone());

        // Control: ordinary build failure (exit 101) preserves cached disk capacity.
        let before_normal = worker.disk_capacity_observation().await.unwrap();
        let normal_build = ctx
            .history
            .try_start_active_build_with_waiter(
                "proj-normal".into(),
                "w-e330".into(),
                "cargo test -p rch-hook".into(),
                0,
                Some("wrap-normal".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                DiskHeadroomAdmission {
                    requested_gib: 13,
                    floor_gib: 10,
                    capacity: Some(before_normal.clone()),
                    warm_policy: None,
                },
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        assert!(worker.reserve_slots(1).await);
        handle_release_worker(
            &ctx,
            ReleaseRequest {
                worker_id: WorkerId::new("w-e330"),
                slots: 1,
                build_id: Some(normal_build.id),
                exit_code: Some(101),
                duration_ms: Some(250),
                bytes_transferred: None,
                transfer: None,
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                local_wrapper_id: Some("wrap-normal".into()),
                timing: None,
                worker_fault: false,
                worker_disk_full: false,
                worker_disk_roots: Vec::new(),
                worker_live_checkout_refused: false,
                worker_source_busy: false,
                worker_source_topology_mismatch: None,
            },
        )
        .await
        .unwrap();
        assert!(
            worker.disk_capacity_observation().await.is_some(),
            "normal test failure must not discard fresh disk telemetry"
        );

        // Refresh capabilities before starting the second build (the first
        // completion fenced the prior sample in BuildHistory).
        worker.set_capabilities(caps.clone()).await;

        // Prelaunch RCH-E330 admission refusal (exit 120 + worker_fault, not disk-full)
        // invalidates cached disk capacity without quarantining or tripping the circuit.
        let before_e330 = worker.disk_capacity_observation().await.unwrap();
        let stale_token = DiskHeadroomAdmission {
            requested_gib: 13,
            floor_gib: 10,
            capacity: Some(before_e330),
            warm_policy: None,
        };
        assert!(stale_token.check("w-e330", 0).is_ok());

        let e330_build = ctx
            .history
            .try_start_active_build_with_waiter(
                "proj-e330".into(),
                "w-e330".into(),
                "cargo test -p rch-hook".into(),
                0,
                Some("wrap-e330".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                stale_token.clone(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        assert!(worker.reserve_slots(1).await);
        handle_release_worker(
            &ctx,
            ReleaseRequest {
                worker_id: WorkerId::new("w-e330"),
                slots: 1,
                build_id: Some(e330_build.id),
                exit_code: Some(120),
                duration_ms: Some(150),
                bytes_transferred: None,
                transfer: None,
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                local_wrapper_id: Some("wrap-e330".into()),
                timing: None,
                worker_fault: true,
                worker_disk_full: false,
                worker_disk_roots: Vec::new(),
                worker_live_checkout_refused: false,
                worker_source_busy: false,
                worker_source_topology_mismatch: None,
            },
        )
        .await
        .unwrap();

        assert!(
            worker.disk_capacity_observation().await.is_none(),
            "prelaunch E330 release must clear cached disk capacity"
        );
        assert_eq!(
            stale_token.check("w-e330", 0),
            Err(DiskHeadroomRejection::Stale),
            "previously captured disk capacity token must be fenced stale"
        );
        assert!(
            worker.lifecycle().await.bypass_cause.is_none(),
            "prelaunch E330 contention must not quarantine the worker"
        );
        assert_eq!(worker.status().await, WorkerStatus::Healthy);
        assert_eq!(worker.used_slots(), 0);

        // Fresh capability publication restores admission cleanly.
        worker.set_capabilities(caps).await;
        assert!(worker.disk_capacity_observation().await.is_some());
    }

    /// bd-yeb9u: releasing a disk-budgeted build spawns a background capability
    /// refresh so subsequent selections find a fresh sample without stalling on
    /// inline SSH, while still refusing admission on the fenced pre-completion
    /// sample until that fresh probe lands (planted negative).
    #[tokio::test]
    async fn release_with_disk_budget_refreshes_background_while_fencing_immediate_selection() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};

        let _guard = test_guard!();
        struct MockProbeGuard;
        impl Drop for MockProbeGuard {
            fn drop(&mut self) {
                rch_common::mock::clear_thread_mock_override();
            }
        }
        rch_common::mock::set_thread_mock_override(Some(true));
        let _mock = MockProbeGuard;

        let pool = WorkerPool::new();
        pool.add_worker(make_test_worker("w-bg-refresh", 4)).await;
        let worker = pool.get(&WorkerId::new("w-bg-refresh")).await.unwrap();
        let initial_caps = rch_common::WorkerCapabilities {
            rustc_version: Some("rustc 1.96.0-nightly (mock)".to_string()),
            disk_free_gb: Some(75.0),
            disk_total_gb: Some(900.0),
            build_disk_free_gb: Some(75.0),
            build_disk_total_gb: Some(900.0),
            ..Default::default()
        };
        worker.set_capabilities(initial_caps).await;

        let mut ctx = make_test_context(pool.clone());
        let mut selector = WorkerSelector::new();
        selector.set_build_history(ctx.history.clone());
        selector.set_ssh_pool(Some(Arc::new(rch_common::SshPool::new(
            rch_common::SshOptions::default(),
        ))));
        ctx.worker_selector = Arc::new(selector);

        let initial_obs = worker.disk_capacity_observation().await.unwrap();
        let build = ctx
            .history
            .try_start_active_build_with_waiter(
                "proj-bg".into(),
                "w-bg-refresh".into(),
                "cargo build".into(),
                0,
                Some("wrap-bg".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                DiskHeadroomAdmission {
                    requested_gib: 6,
                    floor_gib: 10,
                    capacity: Some(initial_obs),
                    warm_policy: None,
                },
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        assert!(worker.reserve_slots(1).await);

        let selection_req = SelectionRequest {
            project: "proj-bg-next".into(),
            command: Some("cargo build".into()),
            command_priority: rch_common::CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 6,
            disk_observation_version: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: rch_common::RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            job_mode: false,
            required_tools: vec![],
            source_topology: None,
            isolated_source: false,
        };

        // Hold the probe mutex to simulate an overlapping pre-completion probe
        // and verify the planted negative: right after budget release, admission
        // MUST still see DiskHeadroomRejection::Stale until a fresh probe lands.
        let held_probe = worker.try_capability_probe().unwrap();
        handle_release_worker(
            &ctx,
            ReleaseRequest {
                worker_id: WorkerId::new("w-bg-refresh"),
                slots: 1,
                build_id: Some(build.id),
                exit_code: Some(0),
                duration_ms: Some(1500),
                bytes_transferred: None,
                transfer: None,
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                local_wrapper_id: Some("wrap-bg".into()),
                timing: None,
                worker_fault: false,
                worker_disk_full: false,
                worker_disk_roots: Vec::new(),
                worker_live_checkout_refused: false,
                worker_source_busy: false,
                worker_source_topology_mismatch: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(
            ctx.worker_selector
                .disk_headroom_failure(&worker, "w-bg-refresh", &selection_req)
                .await,
            Some(DiskHeadroomRejection::Stale),
            "planted negative: immediate selection after release must still refuse stale disk sample"
        );

        // Release the held probe: the background refresh spawned by
        // handle_release_worker completes automatically without any inline
        // selection probe.
        drop(held_probe);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while ctx
            .worker_selector
            .disk_headroom_failure(&worker, "w-bg-refresh", &selection_req)
            .await
            .is_some()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "background refresh after release must clear DiskHeadroomRejection::Stale"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            worker.capabilities().await.build_disk_free_gb,
            Some(1024.0),
            "background refresh must have published the fresh post-release sample"
        );
    }

    #[test]
    fn parse_self_test_load_canary_route_validates_method_and_params() {
        let _guard = test_guard!();
        let req = parse_request(
            "POST /self-test/load-canary?submission_id=rchw-load-42&worker=w1&slots=2&timeout=45",
        )
        .expect("valid POST load-canary route");
        match req {
            ApiRequest::SelfTestLoadCanary(parsed) => {
                assert_eq!(parsed.submission_id, "rchw-load-42");
                assert_eq!(parsed.worker_id.as_deref(), Some("w1"));
                assert_eq!(parsed.slots, 2);
                assert_eq!(parsed.timeout_secs, 45);
            }
            other => panic!("expected SelfTestLoadCanary, got {other:?}"),
        }
        assert!(parse_request("GET /self-test/load-canary?submission_id=rchw-1").is_err());
        assert!(parse_request("POST /self-test/load-canary?slots=1").is_err());
    }

    /// bd-tx1bf: real daemon scheduler issues unique BuildHistory receipts for
    /// concurrent load canaries, releases all slots, never selects an
    /// admin-disabled worker, and satisfies all 5 storm-control invariants.
    #[tokio::test]
    async fn handle_self_test_load_canary_issues_real_receipts_and_upholds_storm_invariants() {
        use rch_common::storm_control::{
            DEFAULT_LIVE_FAIRNESS_TOLERANCE, DEFAULT_LIVE_MAX_FALLBACK_RATIO, LiveDisposition,
            StormConfig, StormWorker, WorkerEligibility, all_passed, build_live_storm_run,
            check_all_invariants,
        };

        let _guard = test_guard!();
        struct MockProbeGuard;
        impl Drop for MockProbeGuard {
            fn drop(&mut self) {
                rch_common::mock::clear_thread_mock_override();
            }
        }
        rch_common::mock::set_thread_mock_override(Some(true));
        let _mock = MockProbeGuard;

        let pool = WorkerPool::new();
        for id in ["w-load-1", "w-load-2", "w-load-disabled"] {
            pool.add_worker(make_test_worker(id, 2)).await;
            let worker = pool.get(&WorkerId::new(id)).await.unwrap();
            let mut caps = rch_common::WorkerCapabilities::mock_with_rust();
            caps.disk_free_gb = Some(100.0);
            caps.disk_total_gb = Some(200.0);
            caps.build_disk_free_gb = Some(100.0);
            caps.build_disk_total_gb = Some(200.0);
            worker.set_capabilities(caps).await;
        }
        let disabled = pool.get(&WorkerId::new("w-load-disabled")).await.unwrap();
        disabled.disable(Some("maintenance".into())).await;

        let mut ctx = make_test_context(pool.clone());
        let mut selector = WorkerSelector::new();
        selector.set_build_history(ctx.history.clone());
        ctx.worker_selector = Arc::new(selector);

        let run_one = |idx: usize| {
            let ctx = &ctx;
            async move {
                let submission_id = format!("rchw-load-test-{idx}");
                let receipt = handle_self_test_load_canary(
                    ctx,
                    LoadCanaryRequest {
                        submission_id: submission_id.clone(),
                        worker_id: None,
                        slots: 1,
                        timeout_secs: 15,
                    },
                )
                .await
                .expect("load canary receipt");
                receipt
                    .validate_for(&submission_id)
                    .expect("receipt must pass strict contract validation");
                assert_eq!(
                    receipt.disposition,
                    LiveDisposition::Remote,
                    "unexpected load canary receipt: {receipt:?}"
                );
                assert!(receipt.canary_verified);
                assert_ne!(receipt.selected_worker.as_deref(), Some("w-load-disabled"));
                receipt
            }
        };
        let (r0, r1, r2, r3, r4, r5) = tokio::join!(
            run_one(0),
            run_one(1),
            run_one(2),
            run_one(3),
            run_one(4),
            run_one(5)
        );
        let receipts = vec![r0, r1, r2, r3, r4, r5];
        assert!(
            receipts.iter().any(|r| r.queued),
            "6 concurrent 1-slot canaries across 4 total slots must observe real daemon queueing: {receipts:?}"
        );

        // All admitted slots must be released back to zero.
        for id in ["w-load-1", "w-load-2", "w-load-disabled"] {
            let worker = pool.get(&WorkerId::new(id)).await.unwrap();
            assert_eq!(
                worker.used_slots(),
                0,
                "worker {id} must not leak slots after load canary"
            );
        }

        let workers = vec![
            StormWorker::healthy("w-load-1", 2, 100.0),
            StormWorker::healthy("w-load-2", 2, 100.0),
            StormWorker::healthy("w-load-disabled", 2, 100.0)
                .with_eligibility(WorkerEligibility::AdminDisabled),
        ];
        let outcomes: Vec<_> = receipts
            .iter()
            .map(rch_common::storm_control::LoadCanaryReceipt::to_live_job_outcome)
            .collect();
        let cfg = StormConfig::new("live-load-test", "bd-tx1bf");
        let run = build_live_storm_run(&cfg, &workers, &outcomes);
        let reports = check_all_invariants(
            &run,
            &workers,
            DEFAULT_LIVE_FAIRNESS_TOLERANCE,
            DEFAULT_LIVE_MAX_FALLBACK_RATIO,
        );
        assert!(
            all_passed(&reports),
            "daemon-issued receipts must satisfy all 5 invariants: {reports:?}"
        );
        assert_eq!(run.summary.remote_successes, 6);

        // Planted refusal case: disabling every worker yields a strict ProofRefused receipt.
        for id in ["w-load-1", "w-load-2"] {
            pool.get(&WorkerId::new(id))
                .await
                .unwrap()
                .disable(Some("offline".into()))
                .await;
        }
        let refused = handle_self_test_load_canary(
            &ctx,
            LoadCanaryRequest {
                submission_id: "rchw-load-refused".to_string(),
                worker_id: None,
                slots: 1,
                timeout_secs: 5,
            },
        )
        .await
        .expect("refused receipt");
        refused
            .validate_for("rchw-load-refused")
            .expect("refused receipt must validate cleanly");
        assert_eq!(refused.disposition, LiveDisposition::ProofRefused);
        assert!(refused.remote_job_id.is_none());
        assert!(refused.selected_worker.is_none());
        assert!(!refused.canary_verified);
    }
}
