//! Response types for CLI command outputs.
//!
//! This module contains all JSON-serializable response types used by CLI commands.
//! These types are separated from the command implementations to improve code organization
//! and enable easier testing.

use rch_common::{
    Classification, ClassificationTier, PlacementPlan, RequiredRuntime, SelectedWorker,
    SelectionDiagnostics, SelectionReason, WorkerCapabilities, WorkerConfig, WorkerId,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::status_types::{WorkerCapabilitiesFromApi, WorkerCapabilitiesRefreshFromApi};

// =============================================================================
// Worker Response Types
// =============================================================================

/// Disk measurements and the daemon's independently cached pressure assessment.
/// Unknown values remain explicit nulls in both JSON and TOON output.
#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct WorkerDiskInfo {
    pub disk_free_gb: Option<f64>,
    pub disk_free_ratio: Option<f64>,
    /// Free space on the filesystem holding build trees, which sizes slots.
    /// Null when the worker reports no sample separate from `disk_free_gb`.
    pub build_disk_free_gb: Option<f64>,
    /// `probe` for fresh capability measurements, `daemon` for cached status.
    pub disk_measurement_source: Option<&'static str>,
    pub disk_pressure_state: Option<String>,
    pub disk_pressure_reason: Option<String>,
    #[serde(skip_serializing_if = "rch_common::types::PressureMounts::is_empty")]
    pub pressure_mounts_v1: rch_common::types::PressureMounts,
    /// Pressure policy is evaluated by the daemon, never reconstructed by the CLI.
    pub disk_pressure_source: Option<&'static str>,
}

/// Worker information for JSON output.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct WorkerInfo {
    pub id: String,
    pub host: String,
    pub user: String,
    pub total_slots: u32,
    pub priority: u32,
    pub tags: Vec<String>,
    /// Per-build growth limit from workers.toml. The daemon may need a reload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_build_growth_gib: Option<std::num::NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speedscore: Option<f64>,
    #[serde(flatten)]
    pub disk: WorkerDiskInfo,
    /// Source-root pairs this worker has refused; not a global health failure.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_topology_mismatches: Vec<rch_common::SourceTopologyMismatch>,
    /// Current durable administrative intent, independent of worker health.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_disable: Option<rch_common::bypass_record::AdminDisableRecord>,
}

impl From<&WorkerConfig> for WorkerInfo {
    fn from(w: &WorkerConfig) -> Self {
        Self {
            id: w.id.as_str().to_string(),
            host: w.host.clone(),
            user: w.user.clone(),
            total_slots: w.total_slots,
            priority: w.priority,
            tags: w.tags.clone(),
            max_build_growth_gib: rch_common::types::worker_growth_cap(&w.tags),
            speedscore: None,
            disk: WorkerDiskInfo::default(),
            source_topology_mismatches: Vec::new(),
            admin_disable: None,
        }
    }
}

/// Workers list response.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct WorkersListResponse {
    pub workers: Vec<WorkerInfo>,
    pub count: usize,
}

/// Snapshot from the tracked launcher before it changes process attributes.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WorkerPolicy {
    Absent,
    Refused {
        reason: String,
    },
    Configured {
        source: &'static str,
        nice: Option<i8>,
        systemd_slice: Option<String>,
        systemd_manager: Option<&'static str>,
    },
}

/// Read-only placement and policy evidence. This report never grants admission.
#[cfg(unix)]
#[derive(Debug, Serialize, JsonSchema)]
pub struct WorkerPolicyReport {
    pub id: String,
    /// Configured per-build limit, independent of any daemon reservation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_build_growth_gib: Option<std::num::NonZeroU32>,
    pub execution_policy: WorkerPolicy,
    pub applies_to: &'static str,
    pub enforcement_verified: bool,
    pub ordinary_placement: &'static str,
    pub mirror_root: std::path::PathBuf,
    pub staging_base: String,
    pub source_topology: crate::source_topology_probe::SourceTopologyProbe,
    pub checkout_isolation_verified: bool,
}

/// An explicit observation requested by the operator, never inferred from prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum DisabledWorkerCheck {
    /// Check that SSH and the worker health command answer now.
    Connectivity,
    /// Check the complete x86-64-v3 CPU baseline, including AVX2.
    CpuV3,
    /// Check fresh free space on the tightest, project, temporary and configured staging filesystems.
    Disk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DisableReviewOutcome {
    ConditionPresent,
    ConditionCleared,
    Unknown,
    NotDisabled,
}

/// Fresh evidence for one chosen criterion. This never changes admission intent.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerDisableReview {
    pub check: DisabledWorkerCheck,
    pub outcome: DisableReviewOutcome,
    pub reviewed_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_free_gib: Option<f64>,
    pub detail: String,
}

/// Worker probe result.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerProbeResult {
    pub id: String,
    pub host: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Structured error code (e.g. `"RCH-E100"`). Present when `error` is set
    /// and the underlying failure maps to a catalog entry. Lets auto-recovery
    /// agents branch on a stable identifier instead of substring-matching the
    /// human-readable `error` field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Exact runtime/toolchain capability inventory returned by `rch-wkr`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<WorkerCapabilities>,
    /// Separate daemon-owned refresh after a successful direct probe. A live
    /// refresh invalidates old preflight verdicts; it never authorizes a build
    /// without the daemon's subsequent concrete-toolchain execution check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_refresh: Option<WorkerCapabilitiesRefreshFromApi>,
    /// Fresh check of this dispatcher's canonical/alias roots, independent of
    /// the worker-default topology in its capability inventory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_topology: Option<crate::source_topology_probe::SourceTopologyProbe>,
    /// Project-declared rustup components absent from this worker's matching
    /// toolchain. Non-empty means connectivity succeeded but command admission
    /// must not report the worker as ready.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_components: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_disable: Option<rch_common::bypass_record::AdminDisableRecord>,
    /// A matching daemon snapshot was obtained after the direct probe.
    pub admin_disable_status_known: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_review: Option<WorkerDisableReview>,
    #[serde(flatten)]
    pub disk: WorkerDiskInfo,
}

/// Per-error-code tally for a batch probe.
#[derive(Debug, Clone, Serialize, Default)]
pub struct WorkerProbeSummary {
    /// Total workers probed.
    pub total: usize,
    /// Workers that passed connectivity, runtime and applicable namespace checks.
    pub healthy: usize,
    /// Workers that pass direct checks but remain administratively held.
    pub admin_disabled: usize,
    /// Workers that pass direct checks without a current administrative snapshot.
    pub admin_unknown: usize,
    /// Reachable workers that failed health or dispatcher namespace checks.
    pub unhealthy: usize,
    /// Reachable workers missing a project-declared toolchain component.
    pub capability_missing: usize,
    /// Workers that failed to connect / errored.
    pub failed: usize,
    /// Error-code tally, keyed by `"RCH-Exxx"`. Errors without a mapped code
    /// are counted under `"other"`.
    pub by_error_code: std::collections::BTreeMap<String, usize>,
}

/// Workers probe response envelope.
#[derive(Debug, Clone, Serialize)]
pub struct WorkersProbeResponse {
    pub results: Vec<WorkerProbeResult>,
    pub summary: WorkerProbeSummary,
}

/// Worker capabilities report for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct WorkersCapabilitiesReport {
    pub workers: Vec<WorkerCapabilitiesFromApi>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<WorkerCapabilities>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_runtime: Option<RequiredRuntime>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub warnings: Vec<String>,
}

/// Worker benchmark result for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerBenchmarkResult {
    pub id: String,
    pub host: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Worker action response for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerActionResponse {
    pub worker_id: String,
    pub action: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Confirmed durable deadline for a timed worker disable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_unix_ms: Option<u64>,
}

// =============================================================================
// Daemon Response Types
// =============================================================================

/// Daemon status response.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DaemonStatusResponse {
    pub running: bool,
    pub socket_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    /// Complete fenced admission snapshot; null when it could not be queried.
    pub admission: Option<serde_json::Value>,
}

/// System overview response.
///
/// Named `SystemOverview` to distinguish from daemon's `DaemonFullStatus` type.
#[derive(Debug, Clone, Serialize)]
#[allow(dead_code)]
pub struct SystemOverview {
    pub daemon_running: bool,
    pub hook_installed: bool,
    pub workers_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workers: Option<Vec<WorkerInfo>>,
}

/// Daemon action response for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct DaemonActionResponse {
    pub action: String,
    pub success: bool,
    pub socket_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Set by `rch daemon restart --handoff`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff: Option<super::daemon::handoff::HandoffReport>,
}

/// Daemon reload response for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct DaemonReloadResponse {
    pub success: bool,
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub disk_policy_changed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Daemon logs response for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct DaemonLogsResponse {
    pub newest_line_at: Option<String>,
    pub daemon_pid: Option<u32>,
    pub daemon_started_at: Option<String>,
    /// Whether the daemon that runs now wrote the newest lines. `null` when no
    /// daemon answers.
    pub current: Option<bool>,
    /// Why the lines are not current.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_file: Option<String>,
    pub lines: Vec<String>,
    pub found: bool,
}

// =============================================================================
// Configuration Response Types
// =============================================================================

/// Configuration show response for JSON output.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigShowResponse {
    pub general: ConfigGeneralSection,
    pub timeouts: ConfigTimeoutsSection,
    pub compilation: ConfigCompilationSection,
    pub transfer: ConfigTransferSection,
    pub environment: ConfigEnvironmentSection,
    pub circuit: ConfigCircuitSection,
    pub output: ConfigOutputSection,
    pub self_healing: ConfigSelfHealingSection,
    /// Layer 0 profile pack knobs (bd-bqu38, bd-hoxgn).
    pub layer0: rch_common::types::Layer0Config,
    pub sources: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_sources: Option<Vec<ConfigValueSourceInfo>>,
}

/// Source information for a single configuration value.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigValueSourceInfo {
    pub key: String,
    pub value: String,
    pub source: String,
}

/// Configuration get response for JSON output.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigGetResponse {
    pub key: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Configuration export response for JSON output.
#[derive(Debug, Clone, Serialize)]
#[allow(dead_code)]
pub struct ConfigExportResponse {
    pub format: String,
    pub content: String,
}

/// General configuration section.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigGeneralSection {
    pub enabled: bool,
    pub force_local: bool,
    pub force_remote: bool,
    pub log_level: String,
    pub socket_path: String,
}

/// Bounded slow-path timeout policy.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigTimeoutsSection {
    pub scale: f64,
}

/// Compilation configuration section.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigCompilationSection {
    pub confidence_threshold: f64,
    pub min_local_time_ms: u64,
    pub remote_speedup_threshold: f64,
    pub local_slots: u32,
    pub build_slots: u32,
    pub test_slots: u32,
    pub check_slots: u32,
    pub build_timeout_sec: u64,
    pub test_timeout_sec: u64,
    pub bun_timeout_sec: u64,
    pub external_timeout_enabled: bool,
    pub allow_local_fallback: bool,
    pub cargo_run_local: bool,
    /// `auto`, `off`, or a fixed job count (see `compilation.remote_build_jobs`).
    pub remote_build_jobs: String,
    /// `slots`, `off`, or a fixed default capped by the admitted CPU slots.
    pub remote_test_threads: String,
}

/// Transfer configuration section.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigTransferSection {
    /// None selects automatic per-dispatch sharing. Zero disables sharing.
    pub ssh_control_persist_secs: Option<u64>,
    /// None selects the build default. Zero inherits OpenSSH configuration.
    pub ssh_server_alive_interval_secs: Option<u64>,
    pub retrieval_staging_dir: Option<std::path::PathBuf>,
    pub retrieval_min_free_bytes: u64,
    pub upload_staging_dir: Option<std::path::PathBuf>,
    pub upload_min_free_bytes: u64,
    pub compression_level: u32,
    pub exclude_patterns: Vec<String>,
    pub cargo_retrieval_exclude_dirs: Vec<String>,
    pub remote_base: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_timeout_ms: Option<u64>,
    // Transfer optimization (bd-3hho)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_transfer_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_transfer_time_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bwlimit_kbps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_bandwidth_bps: Option<u64>,
    /// Explicit rsync binary (issue #66); unset lets rch resolve one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rsync_bin: Option<String>,
    // Adaptive compression (bd-243w)
    pub adaptive_compression: bool,
    pub min_compression_level: u32,
    pub max_compression_level: u32,
    // Artifact verification (bd-377q)
    pub verify_artifacts: bool,
    #[serde(skip_serializing_if = "is_default_verify_size")]
    pub verify_max_size_bytes: u64,
}

/// Helper function for serialization: returns true if value is the default verify size (100 MB).
pub fn is_default_verify_size(val: &u64) -> bool {
    *val == 100 * 1024 * 1024 // 100 MB default
}

/// Environment configuration section.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigEnvironmentSection {
    pub allowlist: Vec<String>,
    pub forward_cargo_profile_settings: bool,
}

/// Circuit breaker configuration section.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigCircuitSection {
    pub failure_threshold: u32,
    pub success_threshold: u32,
    pub error_rate_threshold: f64,
    pub window_secs: u64,
    pub open_cooldown_secs: u64,
    pub half_open_max_probes: u32,
    pub command_failure_threshold: u32,
    pub open_cooldown_max_secs: u64,
    pub recovery_probe_interval_secs: u64,
}

/// Output configuration section.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigOutputSection {
    pub visibility: rch_common::OutputVisibility,
    pub first_run_complete: bool,
}

/// Self-healing configuration section.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigSelfHealingSection {
    pub hook_starts_daemon: bool,
    pub daemon_installs_hooks: bool,
    pub auto_start_cooldown_secs: u64,
    pub auto_start_timeout_secs: u64,
}

/// Configuration init response for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigInitResponse {
    pub created: Vec<String>,
    pub already_existed: Vec<String>,
}

/// Configuration validation response for JSON output.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigValidationResponse {
    pub errors: Vec<ConfigValidationIssue>,
    pub warnings: Vec<ConfigValidationIssue>,
    pub valid: bool,
}

/// A single validation issue.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigValidationIssue {
    pub file: String,
    pub message: String,
}

/// Configuration set response for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigSetResponse {
    pub key: String,
    pub value: String,
    pub config_path: String,
}

/// Configuration reset response for JSON output.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigResetResponse {
    pub key: String,
    pub value: String,
    pub config_path: String,
}

/// Issue severity for config lint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LintSeverity {
    Error,
    Warning,
    Info,
}

/// A single lint issue.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct LintIssue {
    pub severity: LintSeverity,
    pub code: String,
    pub message: String,
    pub remediation: String,
}

/// Response for config lint command.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigLintResponse {
    pub issues: Vec<LintIssue>,
    pub error_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
}

/// A single diff entry showing a non-default value.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigDiffEntry {
    pub key: String,
    pub current: String,
    pub default: String,
    pub source: String,
}

/// Response for config diff command.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfigDiffResponse {
    pub entries: Vec<ConfigDiffEntry>,
    pub total_changes: usize,
}

// =============================================================================
// Diagnose Response Types
// =============================================================================

/// The resolved contract of one explicitly configured automatic job rule.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ConfiguredJobRule {
    pub name: String,
    pub result_dirs: Vec<std::path::PathBuf>,
    /// Retain previous worker outputs and create empty replacements before launch.
    pub fresh_result_dirs: bool,
    /// Effective named-tool requirements, including project-wide job policy.
    pub required_tools: Vec<String>,
}

/// Diagnose command response for JSON output.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DiagnoseResponse {
    pub classification: Classification,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_rule: Option<ConfiguredJobRule>,
    pub tiers: Vec<ClassificationTier>,
    pub command: String,
    pub normalized_command: String,
    /// What the hook makes of a command line with shell operators, such as
    /// `cd app && rch exec -- cargo build`. Present when it offloads one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_runs: Option<String>,
    pub decision: DiagnoseDecision,
    pub threshold: DiagnoseThreshold,
    pub daemon: DiagnoseDaemonStatus,
    pub required_runtime: RequiredRuntime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_capabilities: Option<WorkerCapabilities>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub capabilities_warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_selection: Option<DiagnoseWorkerSelection>,
    /// Canonical placement control plan resolved from the environment: the
    /// requested/effective worker, strict-remote/queue/visibility/wait-timeout
    /// /target-dir policies, the requested-worker admissibility outcome, and any
    /// control diagnostics. This is the surface agents should read before
    /// forcing local/remote behavior (bd-...remediation-ocv9i.13.5).
    pub placement: PlacementPlan,
    /// bd-2spi4: the speed gate's view of this build (intercepted builds only):
    /// measured local/remote medians, the threshold and the decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_gate: Option<crate::hook::SpeedGateDiagnosis>,
    /// Dry-run summary showing the full pipeline (only present when --dry-run is used).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<DryRunSummary>,
    /// Command-level readiness split, decisive blocker, and bounded recent
    /// incident-chain replay (`bd-session-history-remediation-ocv9i.4.3`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readiness: Option<rch_common::readiness::ReadinessReport>,
    /// Observation provenance and historical-vs-current evidence accompanying
    /// `readiness` (`bd-session-history-remediation-ocv9i.4.3`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readiness_evidence: Option<DiagnoseReadinessEvidence>,
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

/// Observation provenance and historical-vs-current evidence accompanying
/// [`DiagnoseResponse::readiness`] (`bd-session-history-remediation-ocv9i.4.3`).
///
/// Keeps unobserved evidence (for example when local policy decided before
/// contacting the daemon, when a worker's health probe has not yet succeeded,
/// or when a pool readiness sample is stale) distinct from confirmed zeros or
/// failures, and surfaces incident-chain truncation/ambiguity transparently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DiagnoseReadinessEvidence {
    /// How the daemon was observed: `observed`, `unreachable`, `not_queried`, or `error`.
    pub daemon_observation: String,
    /// How worker health was observed: `verified`, `unverified`, `stale`, `selection_only`, or `not_queried`.
    pub health_observation: String,
    /// How command admission was observed: `observed`, `not_queried`, or `error`.
    pub admission_observation: String,
    /// Pool readiness status from `GET /status` (`bd-eh0nw.11`), when observed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_readiness_status: Option<String>,
    /// Pool readiness blocker reason from `GET /status`, when not ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_readiness_reason: Option<String>,
    /// Total matching historical incidents found before bounding the chain.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub incident_chain_total_matched: usize,
    /// Whether the replayed incident chain was bounded to the newest window.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incident_chain_truncated: bool,
    /// Ledger events skipped because project/command identity was missing or ambiguous.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub incident_ambiguous_skipped: usize,
    /// Corrupt/unparseable JSONL lines skipped when reading the incident ledger.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub incident_ledger_skipped_lines: usize,
    /// Historical observations in the same window as the incident chain.
    /// Read the original wrapper's journal to determine its present state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_incidents: Vec<DiagnoseOwnershipIncident>,
    /// Current live readiness summary (`ready`, `not_ready:<blocker>`, `local_policy`, `unobserved`).
    pub current_status: String,
    /// Historical incident summary (`none`, `latest_artifact_miss`, `recent_incidents`).
    pub historical_status: String,
}

/// Identity of an attempt that lacked a completion or release acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DiagnoseOwnershipIncident {
    pub occurred_at_unix_ms: u64,
    pub worker_id: String,
    /// Decimal text, like `rch jobs show`, to preserve the full daemon ID.
    pub remote_build_id: String,
    pub local_wrapper_id: String,
    pub reason: OwnershipIncidentReason,
    /// The worker's report alone cannot authorize another execution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_refusal: Option<ReportedAdmissionRefusal>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OwnershipIncidentReason {
    RemoteCompletionUnconfirmed,
    DaemonReleaseUnconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub enum ReportedAdmissionRefusal {
    #[serde(rename = "cpu_admission_refused")]
    Cpu,
    #[serde(rename = "disk_admission_refused")]
    Disk,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DiagnoseDecision {
    pub would_intercept: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DiagnoseThreshold {
    pub value: f64,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DiagnoseDaemonStatus {
    pub socket_path: String,
    pub socket_exists: bool,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DiagnoseWorkerSelection {
    pub estimated_cores: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cargo_jobs: Option<u32>,
    pub worker: Option<SelectedWorker>,
    pub reason: SelectionReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<SelectionDiagnostics>,
    /// Every worker the daemon considered: the selected one, and why each
    /// other one was not chosen (GH #125). Absent when the daemon reported
    /// no per-worker diagnostics (an rchd older than this rch).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory: Option<Vec<DiagnoseWorkerInventoryEntry>>,
}

/// One worker's place in a simulated selection.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct DiagnoseWorkerInventoryEntry {
    pub worker_id: WorkerId,
    pub outcome: DiagnoseWorkerOutcome,
    /// The selector's reason, e.g. `available slots 2 < 4`.
    pub reason: String,
    /// The selector's stable reason codes, e.g. `slots.insufficient`.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiagnoseWorkerOutcome {
    /// The worker this build would get.
    Selected,
    /// Passed every gate; another eligible worker ranked higher.
    Eligible,
    /// Usable only if no eligible worker exists (fail-open fallback).
    FallbackCandidate,
    /// Denied by a gate; `reason` says which.
    Excluded,
}

/// Pipeline step for dry-run output.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DryRunPipelineStep {
    /// Step number (1-based).
    pub step: u32,
    /// Step name (e.g., "classify", "select", "sync_up", "exec", "sync_down").
    pub name: String,
    /// Human-readable description of what would happen.
    pub description: String,
    /// Whether this step would be skipped.
    pub skipped: bool,
    /// Reason for skipping (if skipped).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    /// Estimated duration in milliseconds (if available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_duration_ms: Option<u64>,
}

/// Transfer size estimation for dry-run.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DryRunTransferEstimate {
    /// Estimated bytes to transfer.
    pub bytes: u64,
    /// Human-readable size (e.g., "12.5 MB").
    pub human_size: String,
    /// Estimated number of files.
    pub files: u32,
    /// Estimated transfer time in milliseconds.
    pub estimated_time_ms: u64,
    /// Whether transfer would be skipped due to size limits.
    pub would_skip: bool,
    /// Reason for skipping (if would_skip is true).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
}

/// Dry-run summary showing the full pipeline.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DryRunSummary {
    /// Whether the command would be offloaded remotely.
    pub would_offload: bool,
    /// Reason for the offload decision.
    pub reason: String,
    /// Pipeline steps that would be executed.
    pub pipeline_steps: Vec<DryRunPipelineStep>,
    /// Transfer size estimation (if available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer_estimate: Option<DryRunTransferEstimate>,
    /// Total estimated time in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_estimated_ms: Option<u64>,
}

// =============================================================================
// Hook Response Types
// =============================================================================

/// Hook install/uninstall response for JSON output.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct HookActionResponse {
    pub action: String,
    pub success: bool,
    pub settings_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Hook test response for JSON output.
#[derive(Debug, Clone, Serialize)]
#[allow(dead_code)]
pub struct HookTestResponse {
    pub classification_tests: Vec<ClassificationTestResult>,
    pub daemon_connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_response: Option<String>,
    pub workers_configured: usize,
    pub workers: Vec<WorkerInfo>,
}

/// Classification test result.
#[derive(Debug, Clone, Serialize)]
#[allow(dead_code)]
pub struct ClassificationTestResult {
    pub command: String,
    pub is_compilation: bool,
    pub confidence: f64,
    pub expected_intercept: bool,
    pub passed: bool,
}

// =============================================================================
// Doctor Command Response Types
// =============================================================================

/// Status of a diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DoctorCheckStatus {
    Pass,
    Warning,
    Fail,
    Skipped,
}

/// Result of a single diagnostic check.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DoctorCheck {
    pub category: String,
    pub name: String,
    pub status: DoctorCheckStatus,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    /// Whether this issue can be auto-fixed.
    #[serde(default)]
    pub fixable: bool,
    /// Whether a fix was applied during this run.
    #[serde(default)]
    pub fix_applied: bool,
    /// Message about the fix that was applied (if any).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_message: Option<String>,
}

/// Summary of all doctor checks.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DoctorSummary {
    pub total: usize,
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
    pub fixed: usize,
    pub would_fix: usize,
}

/// A fix that was applied during doctor run.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DoctorFixApplied {
    pub check_name: String,
    pub action: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Overall doctor command response for JSON output.
///
/// **t05 — envelope harmonization:** carries `schema_version` matching
/// the reliability-mode response. Sourced from the central schema-
/// versions registry so cross-component drift is caught by the
/// registry's pinned-snapshot test.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DoctorResponse {
    pub schema_version: String,
    pub checks: Vec<DoctorCheck>,
    pub summary: DoctorSummary,
    pub fixes_applied: Vec<DoctorFixApplied>,
    /// Complete admission state, including owner identity and recovery deadline.
    pub admission: Option<serde_json::Value>,
}
