//! Types for the enhanced status command.
//!
//! These types mirror the response structures from rchd's /status API endpoint.

use rch_common::remediation_view::RemediationView;
use rch_common::{
    BuildCancellationMetadata, BypassRecord, CommandTimingBreakdown, SavedTimeStats,
    WorkerCapabilities,
};
use rch_telemetry::TestRunStats;
use serde::{Deserialize, Serialize};

// An older daemon can omit the observation. An explicit null or malformed
// observation must never be treated as permission to infer a green result.
fn present_readiness<'de, D>(
    deserializer: D,
) -> Result<Option<rch_common::readiness::PoolReadiness>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    rch_common::readiness::PoolReadiness::deserialize(deserializer).map(Some)
}

/// Full status response from daemon's GET /status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonFullStatusResponse {
    pub daemon: DaemonInfoFromApi,
    /// Authoritative admission state, including fencing and recovery evidence.
    #[serde(default)]
    pub admission: Option<rch_common::RestartAdmissionResponse>,
    /// Omitted by daemons predating versioned pool observations.
    #[serde(
        default,
        deserialize_with = "present_readiness",
        skip_serializing_if = "Option::is_none"
    )]
    pub readiness: Option<rch_common::readiness::PoolReadiness>,
    pub workers: Vec<WorkerStatusFromApi>,
    pub active_builds: Vec<ActiveBuildFromApi>,
    #[serde(default)]
    pub queued_builds: Vec<QueuedBuildFromApi>,
    pub recent_builds: Vec<BuildRecordFromApi>,
    pub issues: Vec<IssueFromApi>,
    /// Active alerts from the daemon (worker health, circuits, etc.).
    #[serde(default)]
    pub alerts: Vec<AlertInfoFromApi>,
    pub stats: BuildStatsFromApi,
    #[serde(default)]
    pub test_stats: Option<TestRunStats>,
    /// Saved time statistics from remote builds.
    #[serde(default)]
    pub saved_time: Option<SavedTimeStats>,
    /// Operator-facing remediation view assembled by the daemon
    /// (bd-session-history-remediation-ocv9i.14.4). `None` when talking to a
    /// daemon that predates the field; otherwise always present.
    #[serde(default)]
    pub remediation: Option<RemediationView>,
}

/// Daemon metadata from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfoFromApi {
    pub pid: u32,
    pub uptime_secs: u64,
    pub version: String,
    pub socket_path: String,
    pub started_at: String,
    pub workers_total: usize,
    pub workers_healthy: usize,
    pub slots_total: u32,
    pub slots_available: u32,
}

/// Worker status information from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerStatusFromApi {
    pub id: String,
    pub host: String,
    pub user: String,
    pub status: String,
    pub circuit_state: String,
    pub used_slots: u32,
    pub total_slots: u32,
    /// CPU slots that other dispatchers' builds held at the worker's last
    /// capacity report. Absent if the worker or the daemon does not report them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots_held_elsewhere: Option<u32>,
    pub speed_score: f64,
    /// Last measured health-check latency in milliseconds, if reported by daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    /// Missing on older daemons. Explicit empty times mean no observation yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_times: Option<rch_common::readiness::WorkerProbeTimes>,
    pub last_error: Option<String>,
    /// Confirmed exclusions for particular source-root mappings. Other
    /// topologies can still use this worker's healthy capacity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_topology_mismatches: Vec<rch_common::SourceTopologyMismatch>,
    /// Consecutive failure count.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// Seconds until circuit auto-recovers (None if not open or cooldown elapsed).
    #[serde(default)]
    pub recovery_in_secs: Option<u64>,
    /// Recent health check results (true=success, false=failure).
    #[serde(default)]
    pub failure_history: Vec<bool>,
    /// Normalized storage pressure state (healthy, warning, critical, telemetry_gap).
    #[serde(default)]
    pub pressure_state: Option<String>,
    /// Confidence level for the pressure decision (high, medium, low).
    #[serde(default)]
    pub pressure_confidence: Option<String>,
    /// Stable pressure reason code for diagnostics.
    #[serde(default)]
    pub pressure_reason_code: Option<String>,
    /// Policy rule provenance for pressure classification.
    #[serde(default)]
    pub pressure_policy_rule: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "rch_common::types::PressureMounts::is_empty"
    )]
    pub pressure_mounts_v1: rch_common::types::PressureMounts,
    /// Measured free disk (GB), if available.
    #[serde(default)]
    pub pressure_disk_free_gb: Option<f64>,
    /// Measured total disk (GB), if available.
    #[serde(default)]
    pub pressure_disk_total_gb: Option<f64>,
    /// Measured free-disk ratio, if available.
    #[serde(default)]
    pub pressure_disk_free_ratio: Option<f64>,
    /// Free space (GB) on the filesystem holding build trees, which sizes
    /// slots; absent when the worker reports no separate build-disk sample.
    #[serde(default)]
    pub pressure_build_disk_free_gb: Option<f64>,
    /// Total size (GB) of the build-disk filesystem, if reported.
    #[serde(default)]
    pub pressure_build_disk_total_gb: Option<f64>,
    /// Last disk I/O utilization sample, if available.
    #[serde(default)]
    pub pressure_disk_io_util_pct: Option<f64>,
    /// Last memory pressure sample, if available.
    #[serde(default)]
    pub pressure_memory_pressure: Option<f64>,
    /// RAM of the machine, if the worker has sent telemetry. Older daemons do
    /// not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_total_gib: Option<f64>,
    /// Age of latest telemetry sample in seconds, if available.
    #[serde(default)]
    pub pressure_telemetry_age_secs: Option<u64>,
    /// Whether the latest telemetry sample is fresh enough for high-confidence decisions.
    #[serde(default)]
    pub pressure_telemetry_fresh: Option<bool>,
    /// Active temporary-bypass record, if this worker is currently quarantined
    /// on the transient-eligibility axis (bd-session-history-remediation-ocv9i.1.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass: Option<BypassRecord>,
    /// Persistent administrative intent, independent of observed connectivity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_disable: Option<rch_common::bypass_record::AdminDisableRecord>,
}

impl WorkerStatusFromApi {
    /// The free-space number belongs to the lowest ratio, even when another
    /// filesystem caused the refusal.
    pub(crate) fn pressure_disk_summary(&self) -> String {
        let free = self
            .pressure_disk_free_gb
            .map(|gb| format!("{gb:.1} GB free"))
            .unwrap_or_else(|| "free space unknown".to_string());
        let mounts = &self.pressure_mounts_v1;
        let trigger = mounts.trigger.as_deref().filter(|mount| mount.is_valid());
        let tightest = mounts.tightest.as_deref().filter(|mount| mount.is_valid());
        match (trigger, tightest) {
            (Some(cause), Some(measured)) if cause != measured => {
                format!("on {cause}, lowest free ratio on {measured} with {free}")
            }
            (Some(cause), None) => format!("on {cause}"),
            (_, Some(measured)) => format!("{free} on {measured}"),
            _ => free,
        }
    }

    pub(crate) fn disk_inspection_command(&self, fallback: &'static str) -> String {
        // The user may paste this into a local shell. Quote the mount once
        // for the remote shell, then the command and endpoint for the caller.
        let user = shell_escape::escape(self.user.as_str().into());
        let host = shell_escape::escape(self.host.as_str().into());
        let remote = match self.pressure_mounts_v1.trigger.as_deref() {
            Some(mount) if mount.is_valid() => {
                let path = shell_escape::unix::escape(mount.mount_point.as_str().into());
                shell_escape::escape(format!("df -h {path} && du -x -h -d 1 {path}").into())
            }
            _ => shell_escape::escape(fallback.into()),
        };
        format!("ssh {user}@{host} {remote}")
    }
}

/// Worker capabilities information from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerCapabilitiesFromApi {
    pub id: String,
    pub host: String,
    pub user: String,
    pub capabilities: WorkerCapabilities,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_topology_mismatches: Vec<rch_common::SourceTopologyMismatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<WorkerCapabilitiesRefreshFromApi>,
}

/// Freshness metadata for worker capabilities returned by the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerCapabilitiesRefreshFromApi {
    #[serde(default)]
    pub attempted: bool,
    #[serde(default)]
    pub live: bool,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Worker capabilities response from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerCapabilitiesResponseFromApi {
    pub workers: Vec<WorkerCapabilitiesFromApi>,
}

// Queue hints include this value in copyable commands. Ignore invalid optional
// metadata without losing the build or the rest of an older daemon's status.
fn deserialize_wrapper_id<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(id) if rch_common::job_identity::canonical_wrapper(&id) => {
            Some(id)
        }
        _ => None,
    })
}

/// Active build information from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveBuildFromApi {
    pub id: u64,
    /// Preserve the daemon's exact identifier through `rch status --json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_text: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_wrapper_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub local_wrapper_id: Option<String>,
    pub project_id: String,
    pub worker_id: String,
    pub command: String,
    pub started_at: String,
    #[serde(default)]
    pub last_heartbeat_at: Option<String>,
    #[serde(default)]
    pub heartbeat_age_secs: Option<u64>,
    #[serde(default)]
    pub last_progress_at: Option<String>,
    #[serde(default)]
    pub progress_age_secs: Option<u64>,
    #[serde(default)]
    pub heartbeat_phase: Option<String>,
    #[serde(default)]
    pub heartbeat_detail: Option<String>,
    #[serde(default)]
    pub heartbeat_counter: Option<u64>,
    #[serde(default)]
    pub heartbeat_percent: Option<f64>,
    #[serde(default)]
    pub slots: Option<u32>,
    #[serde(default)]
    pub detector_hook_alive: Option<bool>,
    #[serde(default)]
    pub detector_heartbeat_stale: Option<bool>,
    #[serde(default)]
    pub detector_progress_stale: Option<bool>,
    #[serde(default)]
    pub detector_confidence: Option<f64>,
    #[serde(default)]
    pub detector_build_age_secs: Option<u64>,
    #[serde(default)]
    pub detector_slots_owned: Option<u32>,
    #[serde(default)]
    pub detector_last_evaluated_at: Option<String>,
}

/// Queued build information from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedBuildFromApi {
    pub id: u64,
    /// Preserve the daemon's exact identifier through `rch status --json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_text: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_wrapper_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub local_wrapper_id: Option<String>,
    pub project_id: String,
    pub command: String,
    pub queued_at: String,
    pub position: usize,
    pub slots_needed: u32,
    pub estimated_start: Option<String>,
    pub wait_time: String,
    /// What stopped the build in its latest selection round. An older daemon
    /// does not say, and a build that has just started to wait has none yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<rch_common::SelectionBlocker>,
}

/// Build record from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildRecordFromApi {
    pub id: u64,
    pub started_at: String,
    pub completed_at: String,
    pub project_id: String,
    pub worker_id: Option<String>,
    pub command: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub location: String,
    pub bytes_transferred: Option<u64>,
    #[serde(default)]
    pub timing: Option<CommandTimingBreakdown>,
    #[serde(default)]
    pub cancellation: Option<BuildCancellationMetadata>,
}

/// Issue from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueFromApi {
    pub severity: String,
    pub summary: String,
    pub remediation: Option<String>,
    /// Set when the issue concerns one worker rather than the daemon. Older
    /// daemons omit it, so `serde(default)` keeps them parsing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
}

/// Alert information from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertInfoFromApi {
    pub id: String,
    pub kind: String,
    pub severity: String,
    pub message: String,
    #[serde(default)]
    pub worker_id: Option<String>,
    pub created_at: String,
    /// First time the alert was raised. `serde(default)` so older daemons
    /// that don't emit this field still parse.
    #[serde(default)]
    pub first_seen: String,
    /// Last time the underlying condition was observed.
    #[serde(default)]
    pub last_seen: String,
    /// Populated only when the alert is in the `cleared_pending_clean` state.
    #[serde(default)]
    pub cleared_at: Option<String>,
    /// Lifecycle state: `active` or `cleared_pending_clean`. Defaults to
    /// `active` for compatibility with daemons that don't emit this field.
    #[serde(default = "default_alert_state_active")]
    pub state: String,
}

fn default_alert_state_active() -> String {
    "active".to_string()
}

/// Build statistics from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildStatsFromApi {
    pub total_builds: usize,
    pub success_count: usize,
    pub failure_count: usize,
    pub remote_count: usize,
    pub local_count: usize,
    pub avg_duration_ms: u64,
}

// ============================================================================
// Convergence API Types
// ============================================================================

/// Worker convergence view from the /repo-convergence/status endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceWorkerViewFromApi {
    pub worker_id: String,
    pub drift_state: String,
    #[serde(default)]
    pub drift_confidence: f64,
    #[serde(default)]
    pub required_repos: Vec<String>,
    #[serde(default)]
    pub synced_repos: Vec<String>,
    #[serde(default)]
    pub missing_repos: Vec<String>,
    #[serde(default)]
    pub attempt_budget_remaining: u32,
    #[serde(default)]
    pub time_budget_remaining_ms: u64,
    #[serde(default)]
    pub last_status_check_unix_ms: i64,
    #[serde(default)]
    pub remediation: Vec<String>,
}

/// Summary statistics for convergence status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceSummaryFromApi {
    pub total_workers: usize,
    pub ready: usize,
    pub drifting: usize,
    pub converging: usize,
    pub failed: usize,
    pub stale: usize,
}

/// Full convergence status response from /repo-convergence/status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoConvergenceStatusFromApi {
    pub status: String,
    pub workers: Vec<ConvergenceWorkerViewFromApi>,
    pub summary: ConvergenceSummaryFromApi,
    /// Assignable pool workers with no convergence observations yet (missing coverage).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untracked_workers: Vec<String>,
}

// ============================================================================
// CLI Status Surface Types (bd-vvmd.6.3)
// ============================================================================

/// Schema version for the CLI status JSON envelope.
///
/// Sourced from the central [`rch_common::schema_versions`] registry so
/// cross-component drift is caught by the registry's pinned-snapshot test.
pub const STATUS_SCHEMA_VERSION: &str =
    rch_common::schema_version(rch_common::SchemaComponent::Status);

/// System-level posture summarizing whether builds go remote or fall back local.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SystemPosture {
    /// All workers healthy, remote compilation fully available.
    RemoteReady,
    /// Some workers degraded; partial remote capability.
    Degraded,
    /// No workers are configured, healthy, or admissible for remote work.
    LocalOnly,
    /// Daemon admission is closed, regardless of available worker capacity.
    AdmissionClosed,
    /// Explicit observation is stale or conflicts with the admission snapshot.
    ReadinessUnknown,
}

impl SystemPosture {
    /// Compute posture from daemon status response.
    pub fn from_status(status: &DaemonFullStatusResponse) -> Self {
        let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
        Self::at(status, now_ms)
    }

    pub(crate) fn at(status: &DaemonFullStatusResponse, now_ms: u64) -> Self {
        if status.admission.as_ref().is_some_and(|gate| {
            gate.admission_closed
                || gate.maintenance_closed
                || gate.ownership_failed
                || gate.shutdown_committed
                || gate.maintenance_owner.is_some()
        }) {
            return Self::AdmissionClosed;
        }
        if status.daemon.workers_healthy > status.daemon.workers_total
            || status.daemon.slots_available > status.daemon.slots_total
        {
            return Self::ReadinessUnknown;
        }
        let available = if let Some(sample) = &status.readiness {
            if !status
                .admission
                .as_ref()
                .is_some_and(|gate| sample.is_current(gate, now_ms))
                || sample.total_available_slots != status.daemon.slots_available
                || sample.available_workers > status.daemon.workers_total
            {
                return Self::ReadinessUnknown;
            }
            sample.workers_available
        } else {
            // Older daemons only report the summary and, optionally, worker rows.
            if status.admission.as_ref().is_some_and(|gate| {
                !gate.success
                    || !matches!(gate.status.as_str(), "open" | "admission_open")
                    || gate.daemon_incarnation.is_empty()
            }) {
                return Self::ReadinessUnknown;
            }
            status.daemon.slots_available > 0
                && if status.workers.is_empty() {
                    status.daemon.workers_healthy > 0
                } else {
                    remote_admissible_worker_count(&status.workers) > 0
                }
        };
        if status.daemon.workers_total == 0 || !available {
            Self::LocalOnly
        } else if status.daemon.workers_healthy < status.daemon.workers_total
            || critical_pressure_worker_count(&status.workers) > 0
        {
            Self::Degraded
        } else {
            Self::RemoteReady
        }
    }

    #[allow(dead_code)]
    pub fn label(&self) -> &'static str {
        match self {
            Self::RemoteReady => "remote-ready",
            Self::Degraded => "degraded",
            Self::LocalOnly => "local-only",
            Self::AdmissionClosed => "admission-closed",
            Self::ReadinessUnknown => "readiness-unknown",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::RemoteReady => "All workers healthy, remote compilation available",
            Self::Degraded => {
                "Some workers unavailable or pressure-blocked, partial remote capability"
            }
            Self::LocalOnly => "No workers available for automatic remote placement",
            Self::AdmissionClosed => {
                "Daemon admission is closed; new remote builds are waiting or refused"
            }
            Self::ReadinessUnknown => "Daemon readiness is stale or inconsistent. Refresh status.",
        }
    }
}

/// Explain the daemon's actual admission blocker without assuming that every
/// closed barrier is a restart. Shared by status, doctor, and recovery output.
pub(crate) fn admission_diagnostic_lines(
    admission: &rch_common::RestartAdmissionResponse,
) -> Vec<String> {
    let mut lines = vec![format!(
        "Admission: {}; daemon incarnation {}",
        if admission.admission_closed {
            "CLOSED"
        } else {
            "open"
        },
        admission.daemon_incarnation
    )];
    if let Some(owner) = &admission.maintenance_owner {
        lines.push(format!(
            "Maintenance: {} (PID {}, owner {}, generation {}, token {})",
            owner.purpose, owner.pid, owner.owner_presence, owner.generation, owner.token
        ));
        if !admission.shutdown_committed {
            lines.push(format!(
                "Recovery deadline: {} Unix ms ({} ms remaining; bounded by the daemon's monotonic clock)",
                owner.deadline_unix_ms, owner.remaining_ms
            ));
            lines.push("Recovery: rch daemon admission recover (only an absent or expired owner can be recovered)".into());
        }
        lines.push(format!("Process identity: {:?}", owner.process_identity));
    }
    if admission.ownership_failed {
        lines.push(format!(
            "Durable ownership failure: {}",
            admission
                .ownership_error
                .as_deref()
                .unwrap_or("daemon did not provide the storage error")
        ));
        lines.push("Repair the reported ownership storage error and inspect `rch daemon logs`. This fault is latched until daemon process restart; maintenance recovery and `rch daemon restart --force` cannot clear it.".into());
        lines.push("The daemon requests automatic shutdown for a latched ownership fault. Verify its exit and open admission on a replacement; if no replacement starts, use the matching supervisor, or `rch daemon start` after the original process has exited. See the daemon-restart runbook's supervisor recovery procedure.".into());
    }
    if admission.shutdown_committed {
        lines.push("Shutdown is committed; expiry and maintenance recovery cannot reopen admission. Wait for daemon exit/restart and verify admission on the new daemon incarnation.".into());
    }
    if !admission.active_build_ids.is_empty() || !admission.queued_build_ids.is_empty() {
        lines.push(format!(
            "Daemon workload: {} active builds, {} queued builds; inspect `rch queue`.",
            admission.active_build_ids.len(),
            admission.queued_build_ids.len()
        ));
    }
    // The inexpensive snapshot nested in /status does not scan durable leases.
    // An empty lease list therefore cannot establish that there are none.
    if !admission.client_lease_ids.is_empty() {
        lines.push(format!(
            "Durable restart blockers: {} client leases reported; inspect `rch jobs`.",
            admission.client_lease_ids.len()
        ));
    }
    if let Some(error) = &admission.client_lease_scan_error {
        lines.push(format!(
            "Restart readiness unknown: durable client leases could not be inspected: {error}"
        ));
    }
    if let Some(recovery) = &admission.last_recovery {
        lines.push(format!(
            "Last recovery: {} (PID {}, token {}, at {} Unix ms)",
            recovery.reason, recovery.pid, recovery.token, recovery.recovered_unix_ms
        ));
    }
    if let Some(message) = &admission.message {
        lines.push(message.clone());
    }
    lines
}

#[cfg(test)]
pub(crate) fn admission_test_snapshot(closed: bool) -> rch_common::RestartAdmissionResponse {
    rch_common::RestartAdmissionResponse {
        success: true,
        status: if closed {
            "maintenance_active"
        } else {
            "admission_open"
        }
        .into(),
        daemon_incarnation: "e97bc294-4bc6-4c5c-a5e6-8c486398ec98".into(),
        admission_closed: closed,
        maintenance_closed: closed,
        maintenance_owner: closed.then(|| rch_common::MaintenanceOwner {
            token: "1d8233f0-9cad-40da-85f8-47c6c4cc3d22".into(),
            pid: 4242,
            process_identity: rch_common::process_identity::ProcessIdentity {
                boot_id: "d942b936-8764-4926-ab0d-ee11d56e6d71".into(),
                start: rch_common::process_identity::ProcessStart::Linux { ticks: 12345 },
            },
            purpose: "restart".into(),
            generation: 3,
            acquired_unix_ms: 10_000,
            deadline_unix_ms: 40_000,
            remaining_ms: 20_000,
            owner_presence: "live".into(),
        }),
        restart_permitted: !closed,
        ..Default::default()
    }
}

/// Whether a worker can currently accept remote work according to status-level
/// signals that mirror the daemon's hard admission blockers.
pub fn worker_has_remote_admission_capacity(worker: &WorkerStatusFromApi) -> bool {
    worker.admin_disable.is_none()
        && matches!(worker.status.as_str(), "healthy" | "degraded")
        && matches!(worker.circuit_state.as_str(), "closed" | "half_open")
        && worker.used_slots < worker.total_slots
        && worker.pressure_state.as_deref() != Some("critical")
}

/// Count workers that should be eligible for remote admission from the status surface.
pub fn remote_admissible_worker_count(workers: &[WorkerStatusFromApi]) -> usize {
    workers
        .iter()
        .filter(|worker| worker_has_remote_admission_capacity(worker))
        .count()
}

/// Count workers blocked by critical storage pressure.
pub fn critical_pressure_worker_count(workers: &[WorkerStatusFromApi]) -> usize {
    workers
        .iter()
        .filter(|worker| worker.pressure_state.as_deref() == Some("critical"))
        .count()
}

/// Structured remediation hint with reason code and actionable guidance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationHint {
    /// Stable reason code for programmatic matching (e.g., "circuit_open", "pressure_critical").
    pub reason_code: String,
    /// Severity: "critical", "warning", "info".
    pub severity: String,
    /// Human-readable explanation of the issue.
    pub message: String,
    /// Actionable command or step to resolve the issue.
    pub suggested_action: String,
    /// Optional worker ID this hint applies to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
}

/// Describe a mapping-specific exclusion without changing global worker health.
pub fn source_topology_remediation(
    worker_id: &str,
    mismatch: &rch_common::SourceTopologyMismatch,
) -> RemediationHint {
    RemediationHint {
        reason_code: "source_topology_incompatible".into(),
        severity: "warning".into(),
        message: format!(
            "Worker {} is excluded for source topology (canonical {:?}, alias {:?}): {}",
            worker_id.escape_debug(),
            mismatch.topology.canonical_root,
            mismatch.topology.alias_root,
            mismatch.detail.escape_debug(),
        ),
        suggested_action: "Choose a compatible worker, or safely correct the reported mapping and run `rch workers capabilities --refresh`; existing aliases and source directories must be preserved".into(),
        worker_id: Some(worker_id.to_owned()),
    }
}

/// Generate remediation hints for worker health and mapping-specific exclusions.
pub fn generate_worker_remediations(workers: &[WorkerStatusFromApi]) -> Vec<RemediationHint> {
    let now_unix_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    generate_worker_remediations_at(workers, now_unix_ms)
}

fn generate_worker_remediations_at(
    workers: &[WorkerStatusFromApi],
    now_unix_ms: u64,
) -> Vec<RemediationHint> {
    let mut hints = Vec::new();

    for w in workers {
        if w.status == "disabled" || w.admin_disable.is_some() {
            let stale = w
                .admin_disable
                .as_ref()
                .is_some_and(|record| record.is_stale(now_unix_ms));
            let detail = w.admin_disable.as_ref().map_or_else(
                || {
                    "disable age and reason unavailable; inspect the daemon's administrative state"
                        .to_string()
                },
                |record| record.describe(now_unix_ms),
            );
            hints.push(RemediationHint {
                reason_code: if stale {
                    "admin_disable_stale"
                } else {
                    "admin_disabled"
                }
                .into(),
                severity: "warning".into(),
                message: format!("Worker {} is administratively disabled: {detail}", w.id),
                suggested_action: format!(
                    "Review the recorded reason; rch workers probe {} --verify-disabled <connectivity|cpu-v3|disk> checks a selected condition without enabling the worker",
                    w.id
                ),
                worker_id: Some(w.id.clone()),
            });
            // Administrative disables stop telemetry polling. Stale pressure
            // and circuit history cannot be repaired by waiting or restarting
            // the daemon and must not obscure the operator's actual decision.
            continue;
        }
        hints.extend(
            w.source_topology_mismatches
                .iter()
                .map(|mismatch| source_topology_remediation(&w.id, mismatch)),
        );
        // Circuit breaker issues
        match w.circuit_state.as_str() {
            "open" => {
                let msg = if w.consecutive_failures > 0 {
                    format!(
                        "Worker {} circuit open after {} consecutive failures",
                        w.id, w.consecutive_failures
                    )
                } else {
                    format!("Worker {} circuit open due to repeated failures", w.id)
                };
                hints.push(RemediationHint {
                    reason_code: "circuit_open".into(),
                    severity: "critical".into(),
                    message: msg,
                    suggested_action: format!("rch workers probe {}", w.id),
                    worker_id: Some(w.id.clone()),
                });
            }
            "half_open" => {
                hints.push(RemediationHint {
                    reason_code: "circuit_half_open".into(),
                    severity: "warning".into(),
                    message: format!("Worker {} circuit is testing recovery", w.id),
                    suggested_action: format!("rch workers probe {}", w.id),
                    worker_id: Some(w.id.clone()),
                });
            }
            _ => {}
        }

        // Pressure issues
        if let Some(ref pressure) = w.pressure_state {
            match pressure.as_str() {
                "critical" => {
                    hints.push(RemediationHint {
                        reason_code: "pressure_critical".into(),
                        severity: "critical".into(),
                        message: format!(
                            "Worker {} under critical storage pressure ({})",
                            w.id, w.pressure_disk_summary()
                        ),
                        suggested_action: w.disk_inspection_command(
                            "df -h / /tmp && du -sh /tmp/rch-* /tmp/rch_target_* /data/projects/*/.rch-target-* /data/projects/*/target* 2>/dev/null",
                        ),
                        worker_id: Some(w.id.clone()),
                    });
                }
                "warning" => {
                    hints.push(RemediationHint {
                        reason_code: "pressure_warning".into(),
                        severity: "warning".into(),
                        message: format!(
                            "Worker {} storage pressure elevated ({})",
                            w.id, w.pressure_disk_summary()
                        ),
                        suggested_action: w.disk_inspection_command(
                            "df -h / /tmp && du -sh /tmp/rch-* /tmp/rch_target_* /data/projects/*/.rch-target-* 2>/dev/null",
                        ),
                        worker_id: Some(w.id.clone()),
                    });
                }
                "telemetry_gap" => {
                    hints.push(RemediationHint {
                        reason_code: "pressure_telemetry_gap".into(),
                        severity: "warning".into(),
                        message: format!("Worker {} storage telemetry stale or missing", w.id),
                        // Telemetry ingest is daemon-driven (TelemetryPoller /
                        // piggyback POST /telemetry/ingest). `rch workers probe`
                        // is an SSH connectivity check and does not call
                        // TelemetryStore::ingest(). Pointing agents at it
                        // produced confident-wrong runs (issue #16).
                        suggested_action:
                            "wait for next telemetry poll, or run `rch daemon restart` to force a fresh poll cycle"
                                .to_string(),
                        worker_id: Some(w.id.clone()),
                    });
                }
                _ => {}
            }
        }

        // Unreachable workers
        if (w.status == "unreachable" || w.status == "unhealthy") && w.circuit_state != "open" {
            // Only add if not already covered by circuit_open hint
            hints.push(RemediationHint {
                reason_code: "worker_unreachable".into(),
                severity: "critical".into(),
                message: format!(
                    "Worker {} is unreachable{}",
                    w.id,
                    w.last_error
                        .as_ref()
                        .map(|e| format!(": {}", e))
                        .unwrap_or_default()
                ),
                suggested_action: format!(
                    "ssh {}@{} 'echo ok' to verify connectivity",
                    w.user, w.host
                ),
                worker_id: Some(w.id.clone()),
            });
        }
    }

    hints
}

/// Generate convergence remediation hints.
pub fn generate_convergence_remediations(
    convergence: &RepoConvergenceStatusFromApi,
) -> Vec<RemediationHint> {
    let mut hints = Vec::new();

    if convergence.summary.total_workers == 0 || convergence.status == "unknown" {
        hints.push(RemediationHint {
            reason_code: "convergence_missing_coverage".into(),
            severity: "warning".into(),
            message: "No repo convergence observations recorded yet (coverage unknown)".into(),
            suggested_action: "rch convergence status".into(),
            worker_id: None,
        });
    } else if !convergence.untracked_workers.is_empty() || convergence.status == "partial" {
        let message = if !convergence.untracked_workers.is_empty() {
            format!(
                "{} assignable worker(s) lack repo convergence coverage: {}",
                convergence.untracked_workers.len(),
                convergence.untracked_workers.join(", ")
            )
        } else {
            format!(
                "Partial repo convergence coverage ({} ready, {} stale)",
                convergence.summary.ready, convergence.summary.stale
            )
        };
        hints.push(RemediationHint {
            reason_code: "convergence_missing_coverage".into(),
            severity: "warning".into(),
            message,
            suggested_action: "rch convergence status".into(),
            worker_id: None,
        });
    }

    for w in &convergence.workers {
        match w.drift_state.as_str() {
            "drifting" => {
                let missing = if w.missing_repos.is_empty() {
                    String::new()
                } else {
                    format!(" (missing: {})", w.missing_repos.join(", "))
                };
                hints.push(RemediationHint {
                    reason_code: "convergence_drifting".into(),
                    severity: "warning".into(),
                    message: format!("Worker {} repos drifting{}", w.worker_id, missing),
                    suggested_action: format!("rch convergence dry-run {}", w.worker_id),
                    worker_id: Some(w.worker_id.clone()),
                });
            }
            "failed" => {
                hints.push(RemediationHint {
                    reason_code: "convergence_failed".into(),
                    severity: "critical".into(),
                    message: format!(
                        "Worker {} convergence failed (budget: {} attempts, {}ms remaining)",
                        w.worker_id, w.attempt_budget_remaining, w.time_budget_remaining_ms
                    ),
                    suggested_action: format!("rch convergence repair {}", w.worker_id),
                    worker_id: Some(w.worker_id.clone()),
                });
            }
            "stale" => {
                hints.push(RemediationHint {
                    reason_code: "convergence_stale".into(),
                    severity: "info".into(),
                    message: format!("Worker {} convergence data stale", w.worker_id),
                    suggested_action: format!("rch convergence dry-run {}", w.worker_id),
                    worker_id: Some(w.worker_id.clone()),
                });
            }
            _ => {} // "ready" and "converging" are fine
        }

        // Include per-worker remediation from the convergence endpoint
        for rem in &w.remediation {
            if !rem.is_empty() {
                hints.push(RemediationHint {
                    reason_code: "convergence_hint".into(),
                    severity: "info".into(),
                    message: rem.clone(),
                    suggested_action: String::new(),
                    worker_id: Some(w.worker_id.clone()),
                });
            }
        }
    }

    hints
}

/// CLI status surface response for JSON output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliStatusResponse {
    /// Schema version for forward compatibility.
    pub schema_version: String,
    /// System-level posture.
    pub posture: SystemPosture,
    /// Posture description.
    pub posture_description: String,
    /// Core daemon and worker status.
    pub daemon: DaemonFullStatusResponse,
    /// What became of this machine's recent commands. The build statistics under
    /// `daemon` count attempts instead. None before the first command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commands: Option<crate::command_ledger::CommandCounts>,
    /// Convergence status (None if endpoint unreachable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub convergence: Option<RepoConvergenceStatusFromApi>,
    /// Aggregated remediation hints across all signals.
    pub remediation_hints: Vec<RemediationHint>,
}

// ============================================================================
// Self-Test API Types
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SelfTestRunRecordFromApi {
    pub id: u64,
    pub run_type: String,
    pub started_at: String,
    pub completed_at: String,
    pub workers_tested: usize,
    pub workers_passed: usize,
    pub workers_failed: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SelfTestResultRecordFromApi {
    pub run_id: u64,
    pub worker_id: String,
    pub passed: bool,
    pub local_hash: Option<String>,
    pub remote_hash: Option<String>,
    pub local_time_ms: Option<u64>,
    pub remote_time_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SelfTestStatusResponseFromApi {
    pub enabled: bool,
    pub schedule: Option<String>,
    pub interval: Option<String>,
    pub last_run: Option<SelfTestRunRecordFromApi>,
    pub next_run: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SelfTestHistoryResponseFromApi {
    pub runs: Vec<SelfTestRunRecordFromApi>,
    pub results: Vec<SelfTestResultRecordFromApi>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SelfTestRunResponseFromApi {
    pub run: SelfTestRunRecordFromApi,
    pub results: Vec<SelfTestResultRecordFromApi>,
}

// ============================================================================
// SpeedScore API Types
// ============================================================================

/// SpeedScore view from API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedScoreViewFromApi {
    pub total: f64,
    pub cpu_score: f64,
    pub memory_score: f64,
    pub disk_score: f64,
    pub network_score: f64,
    pub compilation_score: f64,
    pub measured_at: String,
    pub version: u32,
}

impl SpeedScoreViewFromApi {
    /// Get rating based on total score.
    pub fn rating(&self) -> &'static str {
        match self.total {
            x if x >= 90.0 => "Excellent",
            x if x >= 75.0 => "Very Good",
            x if x >= 60.0 => "Good",
            x if x >= 45.0 => "Average",
            x if x >= 30.0 => "Below Average",
            _ => "Poor",
        }
    }
}

/// SpeedScore response for single worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedScoreResponseFromApi {
    pub worker_id: String,
    pub speedscore: Option<SpeedScoreViewFromApi>,
    pub message: Option<String>,
}

/// Pagination info.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaginationInfoFromApi {
    pub total: u64,
    pub offset: usize,
    pub limit: usize,
    pub has_more: bool,
}

/// SpeedScore history response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedScoreHistoryResponseFromApi {
    pub worker_id: String,
    pub history: Vec<SpeedScoreViewFromApi>,
    pub pagination: PaginationInfoFromApi,
}

/// Worker status for SpeedScore list.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerStatusFromSpeedScoreApi {
    pub status: String,
    pub circuit_state: String,
}

fn default_speedscore_circuit_state() -> String {
    "unknown".to_string()
}

impl<'de> Deserialize<'de> for WorkerStatusFromSpeedScoreApi {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum WireStatus {
            Text(String),
            Object {
                status: String,
                #[serde(default = "default_speedscore_circuit_state")]
                circuit_state: String,
            },
        }

        match WireStatus::deserialize(deserializer)? {
            WireStatus::Text(status) => Ok(Self {
                status,
                circuit_state: default_speedscore_circuit_state(),
            }),
            WireStatus::Object {
                status,
                circuit_state,
            } => Ok(Self {
                status,
                circuit_state,
            }),
        }
    }
}

/// SpeedScore list entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedScoreWorkerFromApi {
    pub worker_id: String,
    pub speedscore: Option<SpeedScoreViewFromApi>,
    pub status: WorkerStatusFromSpeedScoreApi,
}

/// SpeedScore list response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedScoreListResponseFromApi {
    pub workers: Vec<SpeedScoreWorkerFromApi>,
}

/// Helper to format duration in human-readable form.
pub fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        format!("{}h {}m", hours, mins)
    }
}

/// Helper to format bytes in human-readable form.
#[allow(dead_code)]
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

/// Extract JSON body from HTTP response.
pub fn extract_json_body(response: &str) -> Option<&str> {
    // Find the blank line that separates headers from body
    if let Some(pos) = response.find("\r\n\r\n") {
        Some(&response[pos + 4..])
    } else if let Some(pos) = response.find("\n\n") {
        Some(&response[pos + 2..])
    } else {
        // No headers, assume raw JSON
        Some(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;
    use rch_telemetry::TestRunStatsScope;

    fn assert_golden_json(
        actual: serde_json::Value,
        expected: &serde_json::Value,
        fixture_path: &str,
    ) {
        if &actual == expected {
            return;
        }

        let actual_json = serde_json::to_string_pretty(&actual).expect("actual JSON renders");
        let expected_json = serde_json::to_string_pretty(expected).expect("expected JSON renders");
        panic!(
            "golden mismatch in {fixture_path}\n\
             expected_blake3={}\n\
             actual_blake3={}\n\
             bless path: review the semantic diff, update the fixture expected_* field, \
             and record both hashes in the Beads closeout.\n\
             expected:\n{expected_json}\n\
             actual:\n{actual_json}",
            blake3::hash(expected_json.as_bytes()),
            blake3::hash(actual_json.as_bytes())
        );
    }

    #[test]
    fn test_format_duration() {
        let _guard = test_guard!();
        assert_eq!(format_duration(30), "30s");
        assert_eq!(format_duration(90), "1m 30s");
        assert_eq!(format_duration(3661), "1h 1m");
    }

    #[test]
    fn test_format_bytes() {
        let _guard = test_guard!();
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(1500), "1.5 KB");
        assert_eq!(format_bytes(1_500_000), "1.4 MB");
        assert_eq!(format_bytes(1_500_000_000), "1.4 GB");
    }

    #[test]
    fn test_extract_json_body() {
        let _guard = test_guard!();
        let response = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"test\": 1}";
        assert_eq!(extract_json_body(response), Some("{\"test\": 1}"));
    }

    #[test]
    fn test_speedscore_list_accepts_string_worker_status() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "workers": [
                {
                    "worker_id": "linux-builder-1",
                    "speedscore": null,
                    "status": "healthy"
                }
            ]
        });

        let response: SpeedScoreListResponseFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(response.workers.len(), 1);
        assert_eq!(response.workers[0].status.status, "healthy");
        assert_eq!(response.workers[0].status.circuit_state, "unknown");
    }

    #[test]
    fn test_speedscore_list_still_accepts_object_worker_status() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "workers": [
                {
                    "worker_id": "linux-builder-1",
                    "speedscore": null,
                    "status": {
                        "status": "degraded",
                        "circuit_state": "half_open"
                    }
                }
            ]
        });

        let response: SpeedScoreListResponseFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(response.workers.len(), 1);
        assert_eq!(response.workers[0].status.status, "degraded");
        assert_eq!(response.workers[0].status.circuit_state, "half_open");
    }

    #[test]
    fn golden_speedscore_list_accepts_current_and_legacy_status_shapes() {
        let _guard = test_guard!();
        const FIXTURE_PATH: &str =
            "../../tests/goldens/ft_4tp7g/speedscore_list_status_shapes.json";
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/goldens/ft_4tp7g/speedscore_list_status_shapes.json"
        ))
        .expect("speedscore status-shape golden parses");
        assert_eq!(
            fixture["schema_version"],
            "rch.golden.speedscore_list_status_shapes.v1"
        );

        let response: SpeedScoreListResponseFromApi =
            serde_json::from_value(fixture["raw_response"].clone())
                .expect("speedscore list parses from golden raw response");
        let actual_statuses = response
            .workers
            .iter()
            .map(|worker| {
                serde_json::json!({
                    "worker_id": worker.worker_id.as_str(),
                    "status": worker.status.status.as_str(),
                    "circuit_state": worker.status.circuit_state.as_str(),
                })
            })
            .collect::<Vec<_>>();

        assert_golden_json(
            serde_json::Value::Array(actual_statuses),
            &fixture["expected_statuses"],
            FIXTURE_PATH,
        );

        let unsupported = serde_json::from_value::<SpeedScoreListResponseFromApi>(
            fixture["unsupported_raw_response"].clone(),
        )
        .expect_err("unsupported worker status shape should fail to deserialize");
        let unsupported_error = unsupported.to_string();
        assert!(
            unsupported_error.contains(
                fixture["expected_unsupported_error_contains"]
                    .as_str()
                    .expect("expected unsupported error substring")
            ),
            "unsupported status error changed: {unsupported_error}"
        );
    }

    #[test]
    fn test_deserialize_daemon_status() {
        let _guard = test_guard!();
        let socket_path = rch_common::default_socket_path();
        let json = serde_json::json!({
            "daemon": {
                "pid": 1234,
                "uptime_secs": 3600,
                "version": "0.1.0",
                "socket_path": socket_path,
                "started_at": "2026-01-16T12:00:00Z",
                "workers_total": 2,
                "workers_healthy": 2,
                "slots_total": 32,
                "slots_available": 28
            },
            "workers": [],
            "active_builds": [],
            "recent_builds": [],
            "issues": [],
            "stats": {
                "total_builds": 10,
                "success_count": 9,
                "failure_count": 1,
                "remote_count": 10,
                "local_count": 0,
                "avg_duration_ms": 45000
            }
        });

        let status: DaemonFullStatusResponse = serde_json::from_value(json).unwrap();
        assert_eq!(status.daemon.pid, 1234);
        assert_eq!(status.stats.total_builds, 10);
    }

    // ==================== Additional Coverage Tests ====================

    #[test]
    fn test_format_duration_zero() {
        let _guard = test_guard!();
        assert_eq!(format_duration(0), "0s");
    }

    #[test]
    fn test_format_duration_exactly_one_minute() {
        let _guard = test_guard!();
        assert_eq!(format_duration(60), "1m 0s");
    }

    #[test]
    fn test_format_duration_exactly_one_hour() {
        let _guard = test_guard!();
        assert_eq!(format_duration(3600), "1h 0m");
    }

    #[test]
    fn test_format_duration_multiple_hours() {
        let _guard = test_guard!();
        assert_eq!(format_duration(7200), "2h 0m");
        assert_eq!(format_duration(7320), "2h 2m"); // 2h 2m
        assert_eq!(format_duration(86400), "24h 0m"); // 24 hours
    }

    #[test]
    fn test_format_bytes_zero() {
        let _guard = test_guard!();
        assert_eq!(format_bytes(0), "0 B");
    }

    #[test]
    fn test_format_bytes_exact_boundaries() {
        let _guard = test_guard!();
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GB");
    }

    #[test]
    fn test_format_bytes_just_under_kb() {
        let _guard = test_guard!();
        assert_eq!(format_bytes(1023), "1023 B");
    }

    #[test]
    fn test_extract_json_body_unix_newlines() {
        let _guard = test_guard!();
        let response = "HTTP/1.0 200 OK\nContent-Type: application/json\n\n{\"test\": 2}";
        assert_eq!(extract_json_body(response), Some("{\"test\": 2}"));
    }

    #[test]
    fn test_extract_json_body_no_headers() {
        let _guard = test_guard!();
        let response = "{\"direct\": \"json\"}";
        assert_eq!(extract_json_body(response), Some("{\"direct\": \"json\"}"));
    }

    #[test]
    fn test_extract_json_body_empty() {
        let _guard = test_guard!();
        assert_eq!(extract_json_body(""), Some(""));
    }

    #[test]
    fn test_speed_score_rating_excellent() {
        let _guard = test_guard!();
        let score = SpeedScoreViewFromApi {
            total: 95.0,
            cpu_score: 95.0,
            memory_score: 95.0,
            disk_score: 95.0,
            network_score: 95.0,
            compilation_score: 95.0,
            measured_at: "2026-01-16T12:00:00Z".to_string(),
            version: 1,
        };
        assert_eq!(score.rating(), "Excellent");
    }

    #[test]
    fn test_speed_score_rating_very_good() {
        let _guard = test_guard!();
        let score = SpeedScoreViewFromApi {
            total: 80.0,
            cpu_score: 80.0,
            memory_score: 80.0,
            disk_score: 80.0,
            network_score: 80.0,
            compilation_score: 80.0,
            measured_at: "2026-01-16T12:00:00Z".to_string(),
            version: 1,
        };
        assert_eq!(score.rating(), "Very Good");
    }

    #[test]
    fn test_speed_score_rating_good() {
        let _guard = test_guard!();
        let score = SpeedScoreViewFromApi {
            total: 65.0,
            cpu_score: 65.0,
            memory_score: 65.0,
            disk_score: 65.0,
            network_score: 65.0,
            compilation_score: 65.0,
            measured_at: "2026-01-16T12:00:00Z".to_string(),
            version: 1,
        };
        assert_eq!(score.rating(), "Good");
    }

    #[test]
    fn test_speed_score_rating_average() {
        let _guard = test_guard!();
        let score = SpeedScoreViewFromApi {
            total: 50.0,
            cpu_score: 50.0,
            memory_score: 50.0,
            disk_score: 50.0,
            network_score: 50.0,
            compilation_score: 50.0,
            measured_at: "2026-01-16T12:00:00Z".to_string(),
            version: 1,
        };
        assert_eq!(score.rating(), "Average");
    }

    #[test]
    fn test_speed_score_rating_below_average() {
        let _guard = test_guard!();
        let score = SpeedScoreViewFromApi {
            total: 35.0,
            cpu_score: 35.0,
            memory_score: 35.0,
            disk_score: 35.0,
            network_score: 35.0,
            compilation_score: 35.0,
            measured_at: "2026-01-16T12:00:00Z".to_string(),
            version: 1,
        };
        assert_eq!(score.rating(), "Below Average");
    }

    #[test]
    fn test_speed_score_rating_poor() {
        let _guard = test_guard!();
        let score = SpeedScoreViewFromApi {
            total: 20.0,
            cpu_score: 20.0,
            memory_score: 20.0,
            disk_score: 20.0,
            network_score: 20.0,
            compilation_score: 20.0,
            measured_at: "2026-01-16T12:00:00Z".to_string(),
            version: 1,
        };
        assert_eq!(score.rating(), "Poor");
    }

    #[test]
    fn test_speed_score_rating_boundaries() {
        let _guard = test_guard!();
        // Exactly at boundary values
        let mut score = SpeedScoreViewFromApi {
            total: 90.0,
            cpu_score: 90.0,
            memory_score: 90.0,
            disk_score: 90.0,
            network_score: 90.0,
            compilation_score: 90.0,
            measured_at: "2026-01-16T12:00:00Z".to_string(),
            version: 1,
        };
        assert_eq!(score.rating(), "Excellent");

        score.total = 89.99;
        assert_eq!(score.rating(), "Very Good");

        score.total = 75.0;
        assert_eq!(score.rating(), "Very Good");

        score.total = 74.99;
        assert_eq!(score.rating(), "Good");

        score.total = 60.0;
        assert_eq!(score.rating(), "Good");

        score.total = 59.99;
        assert_eq!(score.rating(), "Average");

        score.total = 45.0;
        assert_eq!(score.rating(), "Average");

        score.total = 44.99;
        assert_eq!(score.rating(), "Below Average");

        score.total = 30.0;
        assert_eq!(score.rating(), "Below Average");

        score.total = 29.99;
        assert_eq!(score.rating(), "Poor");
    }

    #[test]
    fn test_deserialize_worker_status() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "id": "worker-1",
            "host": "192.168.1.100",
            "user": "ubuntu",
            "status": "Healthy",
            "circuit_state": "Closed",
            "used_slots": 4,
            "total_slots": 16,
            "speed_score": 85.5,
            "last_error": null
        });

        let worker: WorkerStatusFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(worker.id, "worker-1");
        assert_eq!(worker.total_slots, 16);
        assert_eq!(worker.speed_score, 85.5);
        assert!(worker.last_error.is_none());
        assert!(worker.admin_disable.is_none());
    }

    #[test]
    fn test_deserialize_worker_status_with_error() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "id": "worker-2",
            "host": "192.168.1.101",
            "user": "ubuntu",
            "status": "Unreachable",
            "circuit_state": "Open",
            "used_slots": 0,
            "total_slots": 8,
            "speed_score": 0.0,
            "last_error": "Connection refused",
            "consecutive_failures": 5,
            "recovery_in_secs": 300
        });

        let worker: WorkerStatusFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(worker.last_error, Some("Connection refused".to_string()));
        assert_eq!(worker.consecutive_failures, 5);
        assert_eq!(worker.recovery_in_secs, Some(300));
    }

    #[test]
    fn test_deserialize_active_build() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "id": 12345,
            "project_id": "rch",
            "worker_id": "worker-1",
            "command": "cargo build --release",
            "started_at": "2026-01-16T12:00:00Z",
            "last_heartbeat_at": "2026-01-16T12:00:04Z",
            "heartbeat_age_secs": 3,
            "last_progress_at": "2026-01-16T12:00:03Z",
            "progress_age_secs": 4,
            "heartbeat_phase": "execute",
            "heartbeat_detail": "Compiling",
            "heartbeat_counter": 12,
            "heartbeat_percent": 66.0,
            "slots": 4,
            "detector_hook_alive": false,
            "detector_heartbeat_stale": true,
            "detector_progress_stale": true,
            "detector_confidence": 0.91,
            "detector_build_age_secs": 120,
            "detector_slots_owned": 4,
            "detector_last_evaluated_at": "2026-01-16T12:00:05Z"
        });

        let build: ActiveBuildFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(build.id, 12345);
        assert!(build.id_text.is_none());
        assert_eq!(build.project_id, "rch");
        assert_eq!(build.command, "cargo build --release");
        assert_eq!(build.heartbeat_phase, Some("execute".to_string()));
        assert_eq!(build.heartbeat_counter, Some(12));
        assert_eq!(build.heartbeat_percent, Some(66.0));
        assert_eq!(build.slots, Some(4));
        assert_eq!(build.detector_confidence, Some(0.91));
        assert_eq!(build.detector_hook_alive, Some(false));

        // Older daemons omit id_text. A current daemon's exact ID must also
        // survive the CLI projection before a JavaScript dashboard parses it.
        let mut json = serde_json::to_value(build).unwrap();
        assert!(json.get("id_text").is_none());
        json["id"] = serde_json::json!(30_071_436_022_382_747_u64);
        json["id_text"] = serde_json::json!("30071436022382747");
        let build: ActiveBuildFromApi = serde_json::from_value(json).unwrap();
        let projected = serde_json::to_value(build).unwrap();
        assert_eq!(projected["id"].as_u64(), Some(30_071_436_022_382_747));
        assert_eq!(projected["id_text"], "30071436022382747");
    }

    #[test]
    fn test_deserialize_queued_build() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "id": 12346,
            "project_id": "rch",
            "command": "cargo test",
            "queued_at": "2026-01-16T12:01:00Z",
            "position": 3,
            "slots_needed": 4,
            "estimated_start": "2026-01-16T12:05:00Z",
            "wait_time": "4m"
        });

        let build: QueuedBuildFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(build.position, 3);
        assert_eq!(build.slots_needed, 4);
        assert!(build.id_text.is_none());
        assert_eq!(
            build.estimated_start,
            Some("2026-01-16T12:05:00Z".to_string())
        );
        let mut json = serde_json::to_value(build).unwrap();
        json["id"] = serde_json::json!((1_u64 << 63) + 1);
        json["id_text"] = serde_json::json!("9223372036854775809");
        let build: QueuedBuildFromApi = serde_json::from_value(json).unwrap();
        let projected = serde_json::to_value(build).unwrap();
        assert_eq!(projected["id"].as_u64(), Some((1_u64 << 63) + 1));
        assert_eq!(projected["id_text"], "9223372036854775809");
    }

    #[test]
    fn test_deserialize_build_record() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "id": 100,
            "started_at": "2026-01-16T12:00:00Z",
            "completed_at": "2026-01-16T12:01:30Z",
            "project_id": "rch",
            "worker_id": "worker-1",
            "command": "cargo build",
            "exit_code": 0,
            "duration_ms": 90000,
            "location": "remote",
            "bytes_transferred": 1024000
        });

        let build: BuildRecordFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(build.exit_code, 0);
        assert_eq!(build.duration_ms, 90000);
        assert_eq!(build.bytes_transferred, Some(1024000));
    }

    #[test]
    fn test_deserialize_issue() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "severity": "warning",
            "summary": "Worker worker-1 has high latency",
            "remediation": "Check network connection"
        });

        let issue: IssueFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(issue.severity, "warning");
        assert_eq!(
            issue.remediation,
            Some("Check network connection".to_string())
        );
        // Daemons older than the worker_id field still parse.
        assert_eq!(issue.worker_id, None);
    }

    #[test]
    fn test_deserialize_alert_info() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "id": "alert-123",
            "kind": "worker_degraded",
            "severity": "warning",
            "message": "Worker performance degraded",
            "worker_id": "worker-1",
            "created_at": "2026-01-16T12:00:00Z"
        });

        let alert: AlertInfoFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(alert.kind, "worker_degraded");
        assert_eq!(alert.worker_id, Some("worker-1".to_string()));
    }

    #[test]
    fn test_deserialize_build_stats() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "total_builds": 100,
            "success_count": 95,
            "failure_count": 5,
            "remote_count": 80,
            "local_count": 20,
            "avg_duration_ms": 45000
        });

        let stats: BuildStatsFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(stats.total_builds, 100);
        assert_eq!(stats.success_count, 95);
        assert_eq!(stats.avg_duration_ms, 45000);
    }

    #[test]
    fn test_deserialize_test_run_stats() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "total_runs": 50,
            "passed_runs": 45,
            "failed_runs": 5,
            "avg_duration_ms": 30000,
            "runs_by_kind": {
                "unit": 30,
                "integration": 20
            }
        });

        let stats: TestRunStats = serde_json::from_value(json).unwrap();
        assert!(stats.failures_by_reason.is_empty());
        assert!(
            serde_json::to_value(&stats)
                .unwrap()
                .get("failures_by_reason")
                .is_none()
        );
        assert_eq!(stats.total_runs, 50);
        assert_eq!(stats.passed_runs, 45);
        assert_eq!(stats.failed_runs, 5);
        assert_eq!(stats.runs_by_kind.get("unit"), Some(&30));
        assert_eq!(stats.scope, TestRunStatsScope::Unknown);
    }

    #[test]
    fn test_deserialize_test_run_stats_known_scope() {
        for (scope_json, expected) in [
            (
                serde_json::json!({"source": "stored_history"}),
                TestRunStatsScope::StoredHistory,
            ),
            (
                serde_json::json!({"source": "recent_memory", "max_records": 200}),
                TestRunStatsScope::RecentMemory { max_records: 200 },
            ),
        ] {
            let stats: TestRunStats = serde_json::from_value(serde_json::json!({
                "scope": scope_json,
                "total_runs": 0,
                "passed_runs": 0,
                "failed_runs": 0,
                "avg_duration_ms": 0
            }))
            .expect("deserialize known statistics scope");
            assert_eq!(stats.scope, expected);
        }
    }

    #[test]
    fn test_deserialize_self_test_status_from_api() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "enabled": true,
            "schedule": "0 */6 * * *",
            "interval": "6h",
            "last_run": null,
            "next_run": "2026-01-16T18:00:00Z"
        });

        let status: SelfTestStatusResponseFromApi = serde_json::from_value(json).unwrap();
        assert!(status.enabled);
        assert_eq!(status.schedule, Some("0 */6 * * *".to_string()));
        assert!(status.last_run.is_none());
    }

    #[test]
    fn test_self_test_api_response_type_names_are_explicit() {
        let _guard = test_guard!();
        assert!(std::any::type_name::<SelfTestStatusResponseFromApi>().contains("FromApi"));
        assert!(std::any::type_name::<SelfTestHistoryResponseFromApi>().contains("FromApi"));
        assert!(std::any::type_name::<SelfTestRunResponseFromApi>().contains("FromApi"));
    }

    #[test]
    fn test_deserialize_pagination_info() {
        let _guard = test_guard!();
        let json = serde_json::json!({
            "total": 100,
            "offset": 20,
            "limit": 10,
            "has_more": true
        });

        let pagination: PaginationInfoFromApi = serde_json::from_value(json).unwrap();
        assert_eq!(pagination.total, 100);
        assert!(pagination.has_more);
    }

    // ── SystemPosture tests ──

    fn make_daemon_status(
        workers_total: usize,
        workers_healthy: usize,
    ) -> DaemonFullStatusResponse {
        DaemonFullStatusResponse {
            admission: None,
            readiness: None,
            daemon: DaemonInfoFromApi {
                pid: 1,
                uptime_secs: 100,
                version: "test".to_string(),
                socket_path: "/tmp/test.sock".to_string(),
                started_at: "2026-01-01T00:00:00Z".to_string(),
                workers_total,
                workers_healthy,
                slots_total: 16,
                slots_available: 8,
            },
            workers: vec![],
            active_builds: vec![],
            queued_builds: vec![],
            recent_builds: vec![],
            issues: vec![],
            alerts: vec![],
            stats: BuildStatsFromApi {
                total_builds: 0,
                success_count: 0,
                failure_count: 0,
                remote_count: 0,
                local_count: 0,
                avg_duration_ms: 0,
            },
            test_stats: None,
            saved_time: None,
            remediation: None,
        }
    }

    #[test]
    fn test_system_posture_remote_ready() {
        let _guard = test_guard!();
        let status = make_daemon_status(2, 2);
        assert_eq!(
            SystemPosture::from_status(&status),
            SystemPosture::RemoteReady
        );
    }

    #[test]
    fn admission_closure_overrides_a_healthy_fleet_and_survives_json() {
        let mut status = make_daemon_status(2, 2);
        let mut admission = admission_test_snapshot(true);
        admission.maintenance_owner.as_mut().unwrap().owner_presence = "unknown".into();
        status.admission = Some(admission);
        assert_eq!(
            SystemPosture::from_status(&status),
            SystemPosture::AdmissionClosed
        );
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["admission"]["admission_closed"], true);
        assert_eq!(
            json["admission"]["maintenance_owner"]["owner_presence"],
            "unknown"
        );
        assert_eq!(
            json["admission"]["maintenance_owner"]["deadline_unix_ms"],
            40_000
        );
        let parsed: DaemonFullStatusResponse = serde_json::from_value(json).unwrap();
        let lines = admission_diagnostic_lines(parsed.admission.as_ref().unwrap()).join("\n");
        assert!(lines.contains("owner unknown"));
        assert!(lines.contains("generation 3"));
        assert!(lines.contains("20000 ms remaining"));
        assert!(lines.contains("rch daemon admission recover"));

        let mut committed = admission_test_snapshot(true);
        committed.shutdown_committed = true;
        committed.maintenance_owner.as_mut().unwrap().remaining_ms = 0;
        let lines = admission_diagnostic_lines(&committed).join("\n");
        assert!(lines.contains("Shutdown is committed"));
        assert!(lines.contains("new daemon incarnation"));
        assert!(!lines.contains("Recovery deadline:"));
        assert!(!lines.contains("rch daemon admission recover"));

        let mut fault = admission_test_snapshot(false);
        fault.admission_closed = true;
        fault.ownership_failed = true;
        fault.ownership_error = Some("No space left on device while persisting ownership".into());
        status.admission = Some(fault);
        assert_eq!(
            SystemPosture::from_status(&status),
            SystemPosture::AdmissionClosed
        );
        let lines = admission_diagnostic_lines(status.admission.as_ref().unwrap()).join("\n");
        assert!(lines.contains("No space left on device"));
        assert!(lines.contains("latched until daemon process restart"));
        assert!(lines.contains("matching supervisor"));
        assert!(!lines.contains("Maintenance:"));
        status.admission.as_mut().unwrap().client_lease_scan_error =
            Some("lease directory unreadable".into());
        let lines = admission_diagnostic_lines(status.admission.as_ref().unwrap()).join("\n");
        assert!(lines.contains("Restart readiness unknown"));
        assert!(lines.contains("lease directory unreadable"));
    }

    #[test]
    fn admission_diagnostics_do_not_treat_unscanned_leases_as_zero_blockers() {
        let mut admission = admission_test_snapshot(true);
        admission.active_build_ids = vec![41];
        admission.queued_build_ids = vec![42];
        admission.restart_permitted = false;

        let lines = admission_diagnostic_lines(&admission).join("\n");
        assert!(lines.contains("1 active builds, 1 queued builds"));
        assert!(lines.contains("rch queue"));
        assert!(!lines.contains("client leases"));
        assert!(!lines.contains("restart permitted"));

        admission.client_lease_ids = vec!["lease-43".into()];
        let lines = admission_diagnostic_lines(&admission).join("\n");
        assert!(lines.contains("1 client leases reported"));
        assert!(lines.contains("rch jobs"));

        admission.client_lease_ids.clear();
        admission.client_lease_scan_error = Some("lease directory unreadable".into());
        let lines = admission_diagnostic_lines(&admission).join("\n");
        assert!(lines.contains("Restart readiness unknown"));
        assert!(lines.contains("lease directory unreadable"));
        assert!(!lines.contains("0 durable"));
    }

    #[test]
    fn posture_rejects_stale_or_mismatched_pool_data_and_preserves_legacy_status() {
        use rch_common::readiness::PoolReadiness;
        let mut full = make_daemon_status(1, 1);
        let mut gate = admission_test_snapshot(false);
        gate.status = "open".into();
        full.readiness = Some(PoolReadiness::observe(&gate, 1, 8, 100_000));
        let posture = |full: &DaemonFullStatusResponse| SystemPosture::at(full, 100_000);
        assert_eq!(posture(&full), SystemPosture::ReadinessUnknown);
        full.admission = Some(gate.clone());
        assert_eq!(posture(&full), SystemPosture::RemoteReady);
        assert_eq!(
            SystemPosture::at(&full, 130_001),
            SystemPosture::ReadinessUnknown
        );
        full.daemon.slots_available = 1;
        assert_eq!(posture(&full), SystemPosture::ReadinessUnknown);
        full.daemon.slots_available = 8;
        full.admission = Some(admission_test_snapshot(true));
        assert_eq!(posture(&full), SystemPosture::AdmissionClosed);
        full.admission = Some(gate);
        full.readiness = None;
        let mut legacy = serde_json::to_value(&full).unwrap();
        assert!(legacy.get("readiness").is_none());
        let mut malformed = legacy.clone();
        malformed["readiness"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<DaemonFullStatusResponse>(malformed).is_err());
        legacy["admission"]
            .as_object_mut()
            .unwrap()
            .remove("maintenance_generation");
        let mut legacy: DaemonFullStatusResponse = serde_json::from_value(legacy).unwrap();
        assert_eq!(posture(&legacy), SystemPosture::RemoteReady);
        legacy.daemon.workers_healthy = 0;
        legacy.workers = vec![make_worker("one", "degraded", "half_open")];
        assert_eq!(posture(&legacy), SystemPosture::Degraded);
        legacy.workers[0].circuit_state = "open".into();
        assert_eq!(posture(&legacy), SystemPosture::LocalOnly);
        legacy.workers[0].circuit_state = "closed".into();
        legacy.workers[0].used_slots = legacy.workers[0].total_slots;
        assert_eq!(posture(&legacy), SystemPosture::LocalOnly);
    }

    #[test]
    fn test_system_posture_degraded() {
        let _guard = test_guard!();
        let status = make_daemon_status(3, 1);
        assert_eq!(SystemPosture::from_status(&status), SystemPosture::Degraded);
    }

    #[test]
    fn test_system_posture_local_only_no_workers() {
        let _guard = test_guard!();
        let status = make_daemon_status(0, 0);
        assert_eq!(
            SystemPosture::from_status(&status),
            SystemPosture::LocalOnly
        );
    }

    #[test]
    fn test_system_posture_local_only_no_healthy() {
        let _guard = test_guard!();
        let status = make_daemon_status(2, 0);
        assert_eq!(
            SystemPosture::from_status(&status),
            SystemPosture::LocalOnly
        );
    }

    #[test]
    fn test_system_posture_label_and_description() {
        let _guard = test_guard!();
        assert_eq!(SystemPosture::RemoteReady.label(), "remote-ready");
        assert_eq!(SystemPosture::Degraded.label(), "degraded");
        assert_eq!(SystemPosture::LocalOnly.label(), "local-only");
        assert_eq!(SystemPosture::AdmissionClosed.label(), "admission-closed");

        assert!(!SystemPosture::RemoteReady.description().is_empty());
        assert!(!SystemPosture::Degraded.description().is_empty());
        assert!(!SystemPosture::LocalOnly.description().is_empty());
        assert!(!SystemPosture::AdmissionClosed.description().is_empty());
    }

    #[test]
    fn test_system_posture_serialization_round_trip() {
        let _guard = test_guard!();
        for posture in [
            SystemPosture::RemoteReady,
            SystemPosture::Degraded,
            SystemPosture::LocalOnly,
            SystemPosture::AdmissionClosed,
        ] {
            let json = serde_json::to_string(&posture).unwrap();
            let deserialized: SystemPosture = serde_json::from_str(&json).unwrap();
            assert_eq!(posture, deserialized);
        }
    }

    // ── Worker remediation tests ──

    fn make_worker(id: &str, status: &str, circuit: &str) -> WorkerStatusFromApi {
        WorkerStatusFromApi {
            source_topology_mismatches: Vec::new(),
            id: id.to_string(),
            host: "10.0.0.1".to_string(),
            user: "ubuntu".to_string(),
            status: status.to_string(),
            circuit_state: circuit.to_string(),
            used_slots: 0,
            total_slots: 8,
            slots_held_elsewhere: None,
            speed_score: 50.0,
            latency_ms: None,
            probe_times: None,
            last_error: None,
            consecutive_failures: 0,
            recovery_in_secs: None,
            failure_history: vec![],
            pressure_state: None,
            pressure_confidence: None,
            pressure_reason_code: None,
            pressure_policy_rule: None,
            pressure_mounts_v1: Default::default(),
            pressure_disk_free_gb: None,
            pressure_disk_total_gb: None,
            pressure_disk_free_ratio: None,
            pressure_build_disk_free_gb: None,
            pressure_build_disk_total_gb: None,
            pressure_disk_io_util_pct: None,
            pressure_memory_pressure: None,
            memory_total_gib: None,
            pressure_telemetry_age_secs: None,
            pressure_telemetry_fresh: None,
            bypass: None,
            admin_disable: None,
        }
    }

    #[test]
    fn admin_disable_remediation_keeps_intent_ahead_of_stale_health() {
        use rch_common::bypass_record::{ADMIN_DISABLE_STALE_AFTER_SECS, AdminDisableRecord};

        let mut worker = make_worker("held", "disabled", "open");
        worker.pressure_state = Some("telemetry_gap".into());
        worker.admin_disable = Some(AdminDisableRecord {
            worker_id: worker.id.clone(),
            reason: Some("CPU capability needs review".into()),
            disabled_unix_ms: 1_000,
            expires_unix_ms: None,
        });
        let stale_at = 1_000 + ADMIN_DISABLE_STALE_AFTER_SECS * 1_000;
        for (now, code) in [
            (stale_at - 1, "admin_disabled"),
            (stale_at, "admin_disable_stale"),
        ] {
            let hints = generate_worker_remediations_at(std::slice::from_ref(&worker), now);
            assert_eq!(hints.len(), 1);
            assert_eq!(hints[0].reason_code, code);
            assert!(hints[0].message.contains("CPU capability needs review"));
            assert!(hints[0].suggested_action.contains("--verify-disabled"));
            assert!(!hints[0].suggested_action.contains("restart"));
        }
        let encoded = serde_json::to_value(&worker).unwrap();
        let decoded: WorkerStatusFromApi = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.admin_disable, worker.admin_disable);

        // A retained disable wins even if an older lifecycle snapshot says
        // healthy; status cannot count the worker as available capacity.
        worker.status = "healthy".into();
        assert!(!worker_has_remote_admission_capacity(&worker));
        assert_eq!(remote_admissible_worker_count(&[worker]), 0);
    }

    #[test]
    fn legacy_disabled_status_does_not_suggest_impossible_telemetry_recovery() {
        let mut worker = make_worker("held", "disabled", "half_open");
        worker.pressure_state = Some("telemetry_gap".into());
        let hints = generate_worker_remediations_at(&[worker], 1_000);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].reason_code, "admin_disabled");
        assert!(hints[0].message.contains("age and reason unavailable"));
    }

    #[test]
    fn test_system_posture_local_only_when_all_healthy_workers_pressure_critical() {
        let _guard = test_guard!();
        let mut status = make_daemon_status(2, 2);
        let mut first = make_worker("w1", "healthy", "closed");
        first.pressure_state = Some("critical".to_string());
        let mut second = make_worker("w2", "healthy", "closed");
        second.pressure_state = Some("critical".to_string());
        status.workers = vec![first, second];

        assert_eq!(critical_pressure_worker_count(&status.workers), 2);
        assert_eq!(remote_admissible_worker_count(&status.workers), 0);
        assert_eq!(
            SystemPosture::from_status(&status),
            SystemPosture::LocalOnly
        );
    }

    #[test]
    fn test_system_posture_degraded_when_some_workers_pressure_critical() {
        let _guard = test_guard!();
        let mut status = make_daemon_status(2, 2);
        let ready = make_worker("w1", "healthy", "closed");
        let mut blocked = make_worker("w2", "healthy", "closed");
        blocked.pressure_state = Some("critical".to_string());
        status.workers = vec![ready, blocked];

        assert_eq!(critical_pressure_worker_count(&status.workers), 1);
        assert_eq!(remote_admissible_worker_count(&status.workers), 1);
        assert_eq!(SystemPosture::from_status(&status), SystemPosture::Degraded);
    }

    #[test]
    fn test_remediation_circuit_open() {
        let _guard = test_guard!();
        let mut w = make_worker("w1", "unhealthy", "open");
        w.consecutive_failures = 5;
        let hints = generate_worker_remediations(&[w]);

        let circuit_hints: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "circuit_open")
            .collect();
        assert_eq!(circuit_hints.len(), 1);
        assert_eq!(circuit_hints[0].severity, "critical");
        assert!(circuit_hints[0].message.contains("5 consecutive failures"));
        // `workers probe` takes no `--force` flag (#126).
        assert_eq!(circuit_hints[0].suggested_action, "rch workers probe w1");
        assert_eq!(circuit_hints[0].worker_id.as_deref(), Some("w1"));
    }

    #[test]
    fn test_remediation_circuit_half_open() {
        let _guard = test_guard!();
        let w = make_worker("w2", "healthy", "half_open");
        let hints = generate_worker_remediations(&[w]);

        let half_open: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "circuit_half_open")
            .collect();
        assert_eq!(half_open.len(), 1);
        assert_eq!(half_open[0].severity, "warning");
    }

    #[test]
    fn disk_mount_remediation_targets_the_trigger_only_when_valid() {
        let mut worker = make_worker("w3", "healthy", "closed");
        worker.pressure_state = Some("warning".into());
        worker.pressure_mounts_v1 = serde_json::from_value(serde_json::json!({
            "trigger":{"mount_point":"/scratch","fs_type":"xfs"}
        }))
        .unwrap();
        let action = |worker| {
            generate_worker_remediations(&[worker])
                .into_iter()
                .find(|hint| hint.reason_code == "pressure_warning")
                .unwrap()
        };
        let hint = action(worker.clone());
        assert!(hint.message.contains("\"/scratch\" (xfs)"));
        assert!(hint.suggested_action.contains("df -h /scratch"));
        let mount = worker.pressure_mounts_v1.trigger.as_mut().unwrap();
        mount.mount_point = "/bad\nname".into();
        let hint = action(worker);
        assert!(!hint.message.contains("/bad"));
        assert!(hint.suggested_action.contains("df -h / /tmp"));
    }

    #[test]
    fn test_remediation_pressure_critical() {
        let _guard = test_guard!();
        let mut w = make_worker("w3", "healthy", "closed");
        w.pressure_state = Some("critical".to_string());
        w.pressure_disk_free_gb = Some(1.2);
        let hints = generate_worker_remediations(&[w]);

        let pressure: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "pressure_critical")
            .collect();
        assert_eq!(pressure.len(), 1);
        assert_eq!(pressure[0].severity, "critical");
        assert!(pressure[0].message.contains("1.2 GB free"));
        assert!(pressure[0].suggested_action.contains("df -h / /tmp"));
        assert!(pressure[0].suggested_action.contains(".rch-target-*"));
    }

    #[test]
    fn test_remediation_pressure_warning() {
        let _guard = test_guard!();
        let mut w = make_worker("w4", "healthy", "closed");
        w.pressure_state = Some("warning".to_string());
        let hints = generate_worker_remediations(&[w]);

        let pressure: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "pressure_warning")
            .collect();
        assert_eq!(pressure.len(), 1);
        assert_eq!(pressure[0].severity, "warning");
        assert!(pressure[0].suggested_action.contains("df -h / /tmp"));
        assert!(pressure[0].suggested_action.contains(".rch-target-*"));
    }

    #[test]
    fn test_remediation_pressure_telemetry_gap() {
        let _guard = test_guard!();
        let mut w = make_worker("w5", "healthy", "closed");
        w.pressure_state = Some("telemetry_gap".to_string());
        let hints = generate_worker_remediations(&[w]);

        let gap: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "pressure_telemetry_gap")
            .collect();
        assert_eq!(gap.len(), 1);
        assert_eq!(gap[0].severity, "warning");
    }

    #[test]
    fn test_remediation_worker_unreachable() {
        let _guard = test_guard!();
        let mut w = make_worker("w6", "unreachable", "closed");
        w.last_error = Some("Connection refused".to_string());
        let hints = generate_worker_remediations(&[w]);

        let unreach: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "worker_unreachable")
            .collect();
        assert_eq!(unreach.len(), 1);
        assert_eq!(unreach[0].severity, "critical");
        assert!(unreach[0].message.contains("Connection refused"));
        assert!(unreach[0].suggested_action.contains("ssh"));
    }

    #[test]
    fn test_remediation_healthy_workers_no_hints() {
        let _guard = test_guard!();
        let w = make_worker("w7", "healthy", "closed");
        let hints = generate_worker_remediations(&[w]);
        assert!(hints.is_empty(), "healthy worker should produce no hints");
    }

    #[test]
    fn source_topology_status_retains_mapping_and_action_without_global_disable() {
        let mismatch = serde_json::json!({
            "topology": {
                "canonical_root": "/Users/dispatcher/projects",
                "alias_root": "/dp"
            },
            "detail": "canonical resolves to /Users/dispatcher/projects; alias resolves to /data/projects"
        });
        let worker: WorkerStatusFromApi = serde_json::from_value(serde_json::json!({
            "id": "different-layout",
            "host": "worker.example",
            "user": "builder",
            "status": "healthy",
            "circuit_state": "closed",
            "used_slots": 0,
            "total_slots": 8,
            "speed_score": 1.0,
            "last_error": null,
            "source_topology_mismatches": [mismatch.clone()]
        }))
        .unwrap();
        let json = serde_json::to_value(&worker).unwrap();
        assert_eq!(json["source_topology_mismatches"][0], mismatch);
        assert!(worker_has_remote_admission_capacity(&worker));
        let hints = generate_worker_remediations(&[worker]);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].worker_id.as_deref(), Some("different-layout"));
        assert_eq!(hints[0].reason_code, "source_topology_incompatible");
        for path in ["/Users/dispatcher/projects", "/dp", "/data/projects"] {
            assert!(hints[0].message.contains(path));
        }
        assert!(hints[0].message.contains("is excluded for source topology"));
        assert!(
            hints[0]
                .suggested_action
                .contains("Choose a compatible worker")
        );
        assert!(
            hints[0]
                .suggested_action
                .contains("rch workers capabilities --refresh")
        );
        assert!(hints[0].suggested_action.contains("must be preserved"));
    }

    #[test]
    fn source_topology_capabilities_roundtrip_and_older_response_default() {
        let mut wire = serde_json::json!({
            "id": "different-layout", "host": "worker.example", "user": "builder",
            "capabilities": {}
        });
        let older: WorkerCapabilitiesFromApi = serde_json::from_value(wire.clone()).unwrap();
        assert!(older.source_topology_mismatches.is_empty());
        wire["source_topology_mismatches"] = serde_json::json!([{
            "topology": {"canonical_root": "/Users/dispatcher/projects", "alias_root": "/dp"},
            "detail": "conflicting physical directories"
        }]);
        let current: WorkerCapabilitiesFromApi = serde_json::from_value(wire.clone()).unwrap();
        let rendered = serde_json::to_value(current).unwrap();
        assert_eq!(
            rendered["source_topology_mismatches"],
            wire["source_topology_mismatches"]
        );
    }

    #[test]
    fn source_topology_remediation_escapes_terminal_controls() {
        let mismatch = rch_common::SourceTopologyMismatch {
            topology: rch_common::SourceTopology {
                canonical_root: "/Users/dispatcher/projects".into(),
                alias_root: "/dp".into(),
            },
            detail: "path diagnostic\n\u{1b}[31m".into(),
        };
        let hint = source_topology_remediation("worker\u{1b}[31m", &mismatch);
        assert!(!hint.message.chars().any(char::is_control));
        assert!(hint.message.contains("path diagnostic\\n"));
    }

    #[test]
    fn test_remediation_open_circuit_does_not_duplicate_unreachable() {
        let _guard = test_guard!();
        // Worker with open circuit + unreachable should NOT get worker_unreachable hint
        // (the circuit_open hint covers it)
        let w = make_worker("w8", "unreachable", "open");
        let hints = generate_worker_remediations(&[w]);

        let circuit: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "circuit_open")
            .collect();
        let unreach: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "worker_unreachable")
            .collect();
        assert_eq!(circuit.len(), 1);
        assert_eq!(
            unreach.len(),
            0,
            "open circuit should suppress worker_unreachable"
        );
    }

    // ── Convergence remediation tests ──

    #[test]
    fn test_convergence_remediation_drifting() {
        let _guard = test_guard!();
        let conv = RepoConvergenceStatusFromApi {
            status: "degraded".to_string(),
            workers: vec![ConvergenceWorkerViewFromApi {
                worker_id: "w1".to_string(),
                drift_state: "drifting".to_string(),
                drift_confidence: 0.8,
                required_repos: vec!["repo-a".to_string()],
                synced_repos: vec![],
                missing_repos: vec!["repo-a".to_string()],
                attempt_budget_remaining: 3,
                time_budget_remaining_ms: 60000,
                last_status_check_unix_ms: 0,
                remediation: vec![],
            }],
            summary: ConvergenceSummaryFromApi {
                total_workers: 1,
                ready: 0,
                drifting: 1,
                converging: 0,
                failed: 0,
                stale: 0,
            },
            untracked_workers: vec![],
        };
        let hints = generate_convergence_remediations(&conv);

        let drift: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "convergence_drifting")
            .collect();
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].severity, "warning");
        assert!(drift[0].message.contains("repo-a"));
        assert_eq!(drift[0].suggested_action, "rch convergence dry-run w1");
    }

    #[test]
    fn test_convergence_remediation_failed() {
        let _guard = test_guard!();
        let conv = RepoConvergenceStatusFromApi {
            status: "failed".to_string(),
            workers: vec![ConvergenceWorkerViewFromApi {
                worker_id: "w2".to_string(),
                drift_state: "failed".to_string(),
                drift_confidence: 0.0,
                required_repos: vec![],
                synced_repos: vec![],
                missing_repos: vec![],
                attempt_budget_remaining: 0,
                time_budget_remaining_ms: 0,
                last_status_check_unix_ms: 0,
                remediation: vec![],
            }],
            summary: ConvergenceSummaryFromApi {
                total_workers: 1,
                ready: 0,
                drifting: 0,
                converging: 0,
                failed: 1,
                stale: 0,
            },
            untracked_workers: vec![],
        };
        let hints = generate_convergence_remediations(&conv);

        let failed: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "convergence_failed")
            .collect();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].severity, "critical");
        assert_eq!(failed[0].suggested_action, "rch convergence repair w2");
    }

    #[test]
    fn test_convergence_remediation_stale() {
        let _guard = test_guard!();
        let conv = RepoConvergenceStatusFromApi {
            status: "stale".to_string(),
            workers: vec![ConvergenceWorkerViewFromApi {
                worker_id: "w3".to_string(),
                drift_state: "stale".to_string(),
                drift_confidence: 0.0,
                required_repos: vec![],
                synced_repos: vec![],
                missing_repos: vec![],
                attempt_budget_remaining: 5,
                time_budget_remaining_ms: 30000,
                last_status_check_unix_ms: 0,
                remediation: vec![],
            }],
            summary: ConvergenceSummaryFromApi {
                total_workers: 1,
                ready: 0,
                drifting: 0,
                converging: 0,
                failed: 0,
                stale: 1,
            },
            untracked_workers: vec![],
        };
        let hints = generate_convergence_remediations(&conv);

        let stale: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "convergence_stale")
            .collect();
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].severity, "info");
        assert_eq!(stale[0].suggested_action, "rch convergence dry-run w3");
    }

    #[test]
    fn test_convergence_remediation_ready_produces_no_hints() {
        let _guard = test_guard!();
        let conv = RepoConvergenceStatusFromApi {
            status: "ready".to_string(),
            workers: vec![ConvergenceWorkerViewFromApi {
                worker_id: "w4".to_string(),
                drift_state: "ready".to_string(),
                drift_confidence: 1.0,
                required_repos: vec![],
                synced_repos: vec![],
                missing_repos: vec![],
                attempt_budget_remaining: 5,
                time_budget_remaining_ms: 30000,
                last_status_check_unix_ms: 0,
                remediation: vec![],
            }],
            summary: ConvergenceSummaryFromApi {
                total_workers: 1,
                ready: 1,
                drifting: 0,
                converging: 0,
                failed: 0,
                stale: 0,
            },
            untracked_workers: vec![],
        };
        let hints = generate_convergence_remediations(&conv);
        assert!(
            hints.is_empty(),
            "ready convergence should produce no hints"
        );
    }

    #[test]
    fn test_convergence_remediation_missing_coverage_warns() {
        let _guard = test_guard!();
        let conv = RepoConvergenceStatusFromApi {
            status: "unknown".to_string(),
            workers: vec![],
            summary: ConvergenceSummaryFromApi {
                total_workers: 0,
                ready: 0,
                drifting: 0,
                converging: 0,
                failed: 0,
                stale: 0,
            },
            untracked_workers: vec!["w1".to_string()],
        };
        let hints = generate_convergence_remediations(&conv);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].reason_code, "convergence_missing_coverage");
        assert_eq!(hints[0].severity, "warning");
        assert_eq!(hints[0].suggested_action, "rch convergence status");

        // Partial status with mixed ready + stale and empty untracked_workers must
        // render clean coverage counts (never "0 assignable worker(s)...: ").
        let mixed_partial = RepoConvergenceStatusFromApi {
            status: "partial".to_string(),
            workers: vec![],
            summary: ConvergenceSummaryFromApi {
                total_workers: 2,
                ready: 1,
                drifting: 0,
                converging: 0,
                failed: 0,
                stale: 1,
            },
            untracked_workers: vec![],
        };
        let mixed_hints = generate_convergence_remediations(&mixed_partial);
        assert_eq!(mixed_hints.len(), 1);
        assert!(mixed_hints[0].message.contains("1 ready, 1 stale"));
        assert!(!mixed_hints[0].message.contains("0 assignable"));
    }

    #[test]
    fn test_convergence_per_worker_remediation_forwarded() {
        let _guard = test_guard!();
        let conv = RepoConvergenceStatusFromApi {
            status: "degraded".to_string(),
            workers: vec![ConvergenceWorkerViewFromApi {
                worker_id: "w5".to_string(),
                drift_state: "drifting".to_string(),
                drift_confidence: 0.5,
                required_repos: vec![],
                synced_repos: vec![],
                missing_repos: vec![],
                attempt_budget_remaining: 3,
                time_budget_remaining_ms: 60000,
                last_status_check_unix_ms: 0,
                remediation: vec!["run git fetch on worker".to_string()],
            }],
            summary: ConvergenceSummaryFromApi {
                total_workers: 1,
                ready: 0,
                drifting: 1,
                converging: 0,
                failed: 0,
                stale: 0,
            },
            untracked_workers: vec![],
        };
        let hints = generate_convergence_remediations(&conv);

        let forwarded: Vec<_> = hints
            .iter()
            .filter(|h| h.reason_code == "convergence_hint")
            .collect();
        assert_eq!(forwarded.len(), 1);
        assert!(forwarded[0].message.contains("git fetch"));
    }

    // ── CliStatusResponse tests ──

    #[test]
    fn test_cli_status_response_serialization() {
        let _guard = test_guard!();
        let status = make_daemon_status(2, 2);
        let cli_status = CliStatusResponse {
            schema_version: STATUS_SCHEMA_VERSION.to_string(),
            posture: SystemPosture::RemoteReady,
            posture_description: SystemPosture::RemoteReady.description().to_string(),
            daemon: status,
            commands: Some(crate::command_ledger::CommandCounts {
                answered: 3,
                client_lost: 1,
                ..Default::default()
            }),
            convergence: None,
            remediation_hints: vec![RemediationHint {
                reason_code: "test_hint".to_string(),
                severity: "info".to_string(),
                message: "test message".to_string(),
                suggested_action: "do something".to_string(),
                worker_id: None,
            }],
        };

        let json = serde_json::to_string(&cli_status).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed["schema_version"], STATUS_SCHEMA_VERSION);
        assert_eq!(parsed["posture"], "remote_ready");
        assert_eq!(parsed["commands"]["answered"], 3);
        assert_eq!(parsed["commands"]["client_lost"], 1);
        assert_eq!(parsed["remediation_hints"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["remediation_hints"][0]["reason_code"], "test_hint");
    }

    #[test]
    fn test_cli_status_schema_version_constant() {
        let _guard = test_guard!();
        assert_eq!(STATUS_SCHEMA_VERSION, "1.4.0");
    }

    #[test]
    fn test_cli_status_response_type_name_is_explicit() {
        let _guard = test_guard!();
        assert!(std::any::type_name::<CliStatusResponse>().ends_with("CliStatusResponse"));
    }

    #[test]
    fn test_remediation_hint_serialization_skips_none_worker() {
        let _guard = test_guard!();
        let hint = RemediationHint {
            reason_code: "test".to_string(),
            severity: "info".to_string(),
            message: "msg".to_string(),
            suggested_action: "act".to_string(),
            worker_id: None,
        };
        let json = serde_json::to_string(&hint).unwrap();
        assert!(
            !json.contains("worker_id"),
            "None worker_id should be skipped"
        );

        let hint_with_worker = RemediationHint {
            worker_id: Some("w1".to_string()),
            ..hint
        };
        let json2 = serde_json::to_string(&hint_with_worker).unwrap();
        assert!(
            json2.contains("worker_id"),
            "Some worker_id should be included"
        );
    }
}
