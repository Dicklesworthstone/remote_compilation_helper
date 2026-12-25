//! Remote Compilation Helper - Common Library
//!
//! Shared types, patterns, and utilities used by rch, rchd, and rch-wkr.

// Use deny instead of forbid to allow specific overrides for env var manipulation
// in tests and profile defaults (env::set_var/remove_var are unsafe in Rust 2024)
#![deny(unsafe_code)]

use std::sync::OnceLock;

#[cfg(feature = "full")]
mod remote_scoped_launch;
/// Shared Linux launch and cancellation protocol; callers select their receipt.
#[cfg(feature = "full")]
pub use remote_scoped_launch::REMOTE_PROCESS_IDENTITY_SCRIPT;

#[cfg(feature = "full")]
pub mod admission_preview;
#[cfg(feature = "full")]
pub mod admission_recommendation;
#[cfg(feature = "full")]
pub mod admission_rejection;
#[cfg(feature = "full")]
pub mod admit_preflight;
#[cfg(feature = "full")]
pub mod api;
#[cfg(feature = "full")]
pub mod artifact_cost;
#[cfg(feature = "full")]
pub mod artifact_pattern;
#[cfg(feature = "full")]
pub mod artifact_verify;
#[cfg(feature = "binary-inspect")]
pub mod binary_hash;
#[cfg(feature = "full")]
pub mod bypass_record;
#[cfg(feature = "full")]
pub mod bypass_recovery;
#[cfg(feature = "full")]
pub mod capability_probe;
pub mod cargo_args;
#[cfg(feature = "full")]
pub mod cargo_path_deps;
#[cfg(feature = "full")]
pub mod classifier_drift;
#[cfg(feature = "full")]
pub mod closure_explain;
#[cfg(feature = "full")]
pub mod cmake_outputs;
pub mod config;
#[cfg(feature = "full")]
pub mod dependency_closure_planner;
#[cfg(feature = "full")]
pub mod discovery;
#[cfg(feature = "full")]
pub mod disk_pressure_report;
#[cfg(feature = "full")]
pub mod disk_reclaim;
#[cfg(feature = "e2e")]
pub mod e2e;
#[cfg(feature = "full")]
pub mod errors;
#[cfg(feature = "full")]
pub mod exec_misuse;
#[cfg(feature = "full")]
pub mod exec_policy;
#[cfg(feature = "full")]
pub mod exec_response;
#[cfg(feature = "full")]
pub mod fleet_diff;
#[cfg(feature = "full")]
pub mod fleet_provenance;
#[cfg(feature = "full")]
pub mod fleet_smoke_profile;
#[cfg(feature = "full")]
pub mod fleet_status;
#[cfg(feature = "full")]
pub mod footprints;
#[cfg(feature = "full")]
pub mod force_resync;
#[cfg(feature = "full")]
pub mod gc_roots;
pub mod hook_decision;
#[cfg(feature = "full")]
pub mod hooks;
pub mod incident;
#[cfg(feature = "full")]
pub mod incident_ledger;
#[cfg(feature = "full")]
pub mod isolated_staging;
#[cfg(feature = "full")]
pub mod job_identity;
#[cfg(feature = "full")]
pub mod job_recovery;
pub mod job_results;
pub mod job_rules;
#[cfg(feature = "full")]
pub mod log_retention;
#[cfg(feature = "logging")]
pub mod logging;
#[cfg(feature = "full")]
pub mod mock;
#[cfg(feature = "full")]
pub mod mock_worker;
#[cfg(feature = "full")]
pub mod native_build_jobs;
#[cfg(feature = "full")]
pub mod node_workspace;
#[cfg(feature = "full")]
pub mod node_workspace_fs;
#[cfg(feature = "full")]
pub mod orphan_quarantine;
pub mod path_topology;
pub mod patterns;
#[cfg(all(test, feature = "full"))]
mod patterns_security_test;
#[cfg(feature = "full")]
pub mod placement;
#[cfg(feature = "yaml")]
pub mod pnpm_workspace;
#[cfg(feature = "full")]
pub mod pooled_target_key;
#[cfg(feature = "full")]
pub mod prepared_dependencies;
#[cfg(feature = "full")]
pub mod process_identity;
#[cfg(feature = "full")]
pub mod proof_handoff;
pub mod proof_intent;
#[cfg(feature = "full")]
pub mod proof_policy;
#[cfg(feature = "full")]
pub mod proof_replay;
#[cfg(all(test, feature = "full"))]
mod proptest_tests;
pub mod protocol;
#[cfg(feature = "full")]
pub mod queue_contract;
#[cfg(feature = "full")]
pub mod readiness;
#[cfg(feature = "full")]
pub mod recovery_reserve;
pub mod redaction;
pub mod remediation_config;
#[cfg(feature = "full")]
pub mod remediation_view;
#[cfg(all(unix, feature = "full"))]
pub mod remote_compilation;
#[cfg(all(unix, feature = "full"))]
pub mod remote_verification;
#[cfg(feature = "full")]
pub mod repo_updater_contract;
#[cfg(feature = "full")]
pub mod restart_admission;
#[cfg(feature = "full")]
pub use restart_admission::{MaintenanceOwner, MaintenanceRecovery, RestartAdmissionResponse};
#[cfg(feature = "full")]
pub mod rsync_flavor;
pub mod schema_versions;
#[cfg(feature = "full")]
pub mod source_namespace_paths;
#[cfg(all(unix, feature = "ssh"))]
pub mod ssh;
#[cfg(all(test, unix, feature = "ssh"))]
mod ssh_timeout_test;
#[cfg(feature = "full")]
pub mod ssh_transport_lease;
pub mod ssh_utils;
#[cfg(feature = "full")]
pub mod stale_target_reap;
#[cfg(feature = "full")]
pub mod storm_control;
#[cfg(feature = "full")]
pub mod telemetry_explain;
#[cfg(feature = "full")]
pub mod telemetry_freshness;
#[cfg(feature = "full")]
pub mod test_change;
#[cfg(feature = "full")]
pub mod testing;
pub mod timing;
pub mod tool_requirement;
pub mod toolchain;
#[cfg(feature = "full")]
#[cfg(feature = "full")]
pub mod transfer_hardening;
pub mod types;

/// Paired loop-break markers for an RCH-managed Cargo child process.
///
/// Install both only after execution has been admitted: on a worker command,
/// a worker-owned benchmark, or an allowed local fallback. Never promote a
/// caller's bypass flag into permission to run locally, or set these on the
/// dispatcher process itself. Shim v9 rejects a bare bypass under remote-required
/// policy; the origin is a cooperative provenance marker, not authentication.
pub const MANAGED_CARGO_ENV: [(&str, &str); 2] = [
    ("RCH_CARGO_WRAPPER_BYPASS", "1"),
    ("RCH_CARGO_WRAPPER_ORIGIN", "rch"),
];

#[cfg(feature = "full")]
pub mod ui;
pub mod util;
#[cfg(feature = "full")]
pub mod wkr_locate;
#[cfg(feature = "full")]
pub mod worker_config_validation;
#[cfg(feature = "full")]
pub mod worker_facts;

pub const BUILD_COMMIT_ENV_VARS: &[&str] = &[
    "RCH_GIT_COMMIT",
    "VERGEN_GIT_SHA",
    "GIT_COMMIT",
    "GITHUB_SHA",
];

/// The validated build revision stamped into this binary, if any.
///
/// `build.rs` validates the commit and blanks the ambient aliases; this
/// re-applies the same grammar so a value the build script rejected can never
/// be displayed as a build revision (issue #76).
pub fn build_commit() -> Option<&'static str> {
    first_build_commit([
        option_env!("RCH_GIT_COMMIT"),
        option_env!("VERGEN_GIT_SHA"),
        option_env!("GIT_COMMIT"),
        option_env!("GITHUB_SHA"),
    ])
}

fn first_build_commit<'a>(
    candidates: impl IntoIterator<Item = Option<&'a str>>,
) -> Option<&'a str> {
    candidates
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| is_build_commit_stamp(value))
}

/// Same grammar as `rch-common/build.rs`: a 7..=64 hex commit, optionally
/// suffixed `-dirty` or `-overlay-<64 hex fingerprint>` (build-source stamps).
fn is_build_commit_stamp(value: &str) -> bool {
    fn is_commit_hash(value: &str) -> bool {
        (7..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }
    is_commit_hash(value)
        || value.strip_suffix("-dirty").is_some_and(is_commit_hash)
        || value
            .split_once("-overlay-")
            .is_some_and(|(commit, fingerprint)| {
                is_commit_hash(commit)
                    && fingerprint.len() == 64
                    && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
}

pub fn build_version_value() -> String {
    build_version_value_with_commit(env!("CARGO_PKG_VERSION"), build_commit())
}

pub fn build_version_value_static() -> &'static str {
    static VERSION_VALUE: OnceLock<String> = OnceLock::new();

    VERSION_VALUE.get_or_init(build_version_value).as_str()
}

pub fn build_version_value_with_commit(package_version: &str, commit: Option<&str>) -> String {
    let mut value = package_version.to_string();

    if let Some(commit) = commit.map(str::trim).filter(|value| !value.is_empty()) {
        value.push_str(" (commit ");
        let (revision, suffix) = commit
            .split_once('-')
            .map_or((commit, None), |(revision, suffix)| {
                (revision, Some(suffix))
            });
        value.push_str(short_commit(revision));
        if let Some(suffix) = suffix {
            value.push('-');
            value.push_str(suffix);
        }
        value.push(')');
    }

    value
}

fn short_commit(commit: &str) -> &str {
    commit
        .char_indices()
        .nth(12)
        .map_or(commit, |(index, _)| &commit[..index])
}

#[cfg(feature = "full")]
pub use artifact_cost::{
    ArtifactCostReport, ArtifactPhaseTimings, GlobAdvice, RetrievalMode, assess_glob_expansion,
    compute_artifact_cost, is_broad_recursive_glob,
};
#[cfg(feature = "full")]
pub use artifact_pattern::{
    ARTIFACT_OUTPUT_ROOTS, ArtifactPatternRewrite, ArtifactRetrievalDiagnostics,
    artifact_dest_is_safe, rewrite_artifact_pattern,
};
#[cfg(feature = "full")]
pub use artifact_verify::{
    ArtifactManifest, FileHash, VerificationFailure, VerificationResult, compute_file_hash,
    create_manifest, verify_artifacts,
};
#[cfg(feature = "binary-inspect")]
pub use binary_hash::{
    BinaryHashResult, binaries_equivalent, binary_contains_marker, compute_binary_hash,
};
#[cfg(feature = "full")]
pub use bypass_record::{
    AutoRejoinCriteria, BypassBackoff, BypassFailureClass, BypassPolicy, BypassRecord,
    BypassRecordStore, BypassState, DisabledMigration, DisabledWorkerSnapshot,
    MAX_DIAGNOSTIC_CHARS, bypass_record_schema, bypass_record_schema_version,
    classify_disable_reason, default_bypass_record_path, migrate_disabled_worker,
    truncate_diagnostic,
};
#[cfg(feature = "full")]
pub use bypass_recovery::{
    CanaryDecision, CanaryOutcome, ProbeDecision, RecoveryProbe, decide_canary, decide_probe,
};
#[cfg(feature = "full")]
pub use cargo_path_deps::{
    CargoPathDependencyEdge, CargoPathDependencyError, CargoPathDependencyErrorKind,
    CargoPathDependencyGraph, CargoPathDependencyPackage, CargoPathMaterializationClosure,
    resolve_cargo_path_dependency_graph, resolve_cargo_path_dependency_graph_with_policy,
    resolve_cargo_path_materialization_closure,
    resolve_cargo_path_materialization_closure_with_policy,
};
#[cfg(feature = "full")]
pub use closure_explain::{
    ClosureExplainEntry, ClosureExplainReport, RootConvergence, RootSyncOutcome, derive_outcome,
    explain_closure,
};
#[cfg(feature = "full")]
pub use dependency_closure_planner::{
    DependencyClosurePlan, DependencyClosurePlanState, DependencyPlanIssue, DependencyRiskClass,
    DependencySyncAction, DependencySyncMetadata, DependencySyncReason,
    build_dependency_closure_plan, build_dependency_closure_plan_with_policy,
    plan_dependency_closure_from_graph,
};
#[cfg(feature = "full")]
pub use force_resync::{
    ForceResyncPlan, ForceResyncReport, InvalidationAction, RefusedInvalidation, ResyncOutcome,
    StaleRoot, apply_force_resync, is_safe_invalidation_target, plan_force_resync,
};
#[cfg(feature = "full")]
pub use gc_roots::{
    RCH_CARGO_CACHE_PREFIX, RCH_CARGO_HOME_BASE_VAR, RCH_CARGO_HOME_PREFIX, cargo_home_base,
    remote_cargo_cache_expr, remote_cargo_home_base_prelude, remote_cargo_home_expr,
    uses_cargo_cache,
};
#[cfg(feature = "logging")]
pub use logging::{LogConfig, LogFormat, LoggingGuards, init_logging, init_logging_with_layer};
#[cfg(feature = "full")]
pub use mock_worker::MockWorkerServer;
pub use path_topology::{
    DEFAULT_ALIAS_PROJECT_ROOT, DEFAULT_CANONICAL_PROJECT_ROOT, NormalizationDecision,
    NormalizedProjectPath, PathNormalizationError, PathNormalizationErrorKind, PathTopologyPolicy,
    normalize_project_path, normalize_project_path_with_policy,
};
pub use patterns::{
    Classification, ClassificationDetails, ClassificationTier, CompilationKind, TierDecision,
    classify_command, classify_command_detailed, classify_shell_line, classify_shell_line_detailed,
    compound_local_compilation_segments, declined_compilation_due_to_structure,
    split_shell_commands,
};
pub use protocol::{HookInput, HookOutput, ToolInput};
#[cfg(feature = "full")]
pub use queue_contract::{
    AdmissionState, QueueContractOutcome, QueueContractResponse, QueueOptions, StartState,
    WaitResult, resolve_queue_contract,
};
#[cfg(feature = "full")]
pub use repo_updater_contract::{
    MAX_CONVERGENCE_OBSERVATION_REPOS, MockRepoUpdaterAdapter,
    REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION, REPO_UPDATER_ALIAS_PROJECTS_ROOT,
    REPO_UPDATER_CANONICAL_PROJECTS_ROOT, REPO_UPDATER_CONTRACT_SCHEMA_VERSION,
    REPO_UPDATER_DEFAULT_BINARY, REPO_UPDATER_MIN_SUPPORTED_VERSION,
    RepoConvergenceObservationRequest, RepoConvergenceObservationResponse, RepoUpdaterAdapter,
    RepoUpdaterAdapterCommand, RepoUpdaterAdapterContract, RepoUpdaterAdapterRequest,
    RepoUpdaterAdapterResponse, RepoUpdaterFailure, RepoUpdaterFailureKind,
    RepoUpdaterFallbackMode, RepoUpdaterIdempotencyGuarantee, RepoUpdaterJsonEnvelope,
    RepoUpdaterOutputFormat, RepoUpdaterResponseStatus, RepoUpdaterVersionCompatibility,
    RepoUpdaterVersionPolicy, SelectionConvergenceScope, build_invocation, classify_exit_code,
    compute_convergence_closure_version, convergence_namespace_for_root,
    evaluate_version_compatibility, map_failure_kind_to_error_code,
    normalize_convergence_repo_path, repo_updater_envelope_schema, repo_updater_request_schema,
    repo_updater_response_schema,
};
// Platform-independent SSH utilities (available everywhere)
pub use ssh_utils::{
    CommandResult, EnvPrefix, build_env_prefix, is_retryable_transport_error,
    is_retryable_transport_error_text, shell_escape_value,
};
// Unix-only SSH client (uses openssh crate)
#[cfg(all(unix, feature = "ssh"))]
pub use ssh::{KnownHostsPolicy, SshClient, SshOptions, SshPool};
#[cfg(feature = "full")]
pub use test_change::{TestChangeGuard, TestCodeChange};
pub use toolchain::{
    ExactRelease, ToolchainInfo, UnresolvedCommandToolchain, launch_with_toolchain,
    rustup_toolchain_from_command, wrap_command_with_color, wrap_command_with_toolchain,
};
#[cfg(feature = "full")]
pub use transfer_hardening::{
    FirstFailure, RetryDecision, RsyncFailureClass, classify_rsync_outcome, is_ephemeral_path,
};
pub use types::{
    AffinityConfig, ApiConfig, BoxRole, BuildCancellationMetadata, BuildCancellationWorkerHealth,
    BuildDiskBudget, BuildDiskObservation, BuildDiskPool, BuildDiskWarmPolicy, BuildHeartbeatPhase,
    BuildHeartbeatRequest, BuildLocation, BuildRecord, BuildStats, CircuitBreakerConfig,
    CircuitEventCounts, CircuitState, CircuitStats, ColorMode, CommandPriority,
    CommandTimingBreakdown, CompilationConfig, CompilationTimingBreakdown, DashboardConfig,
    DoctorConfig, DoctorWebhookEndpoint, DoctorWebhookFormat, DoctorWebhooksConfig,
    EnvironmentConfig, ExecutionConfig, FairnessConfig, FleetConfig, GeneralConfig, OS_TAG_PREFIX,
    OutputConfig, OutputVisibility, PathTopologyConfig, RchConfig, ReleaseRequest,
    ReleaseTransferCounts, RemoteBuildJobs, RemoteTestThreads, RequiredRuntime, RetryConfig,
    SELECTION_RESPONSE_PROTOCOL_VERSION, SavedTimeStats, SelectedWorker, SelectionBlocker,
    SelectionConfig, SelectionDiagnostics, SelectionReason, SelectionRequest, SelectionResponse,
    SelectionStrategy, SelectionWeightConfig, SelfHealingConfig, SelfHealingLogLevel,
    SelfTestConfig, SelfTestFailureAction, SelfTestWorkers, SourceTopology, SourceTopologyMismatch,
    TransferConfig, WorkerCapabilities, WorkerConfig, WorkerId, WorkerSelectionDiagnostic,
    WorkerSelectionDiagnosticDecision, WorkerStatus, declared_os, default_socket_path, os_tag,
    validate_remote_base, x86_64_microarch_level_from_flags,
};
#[cfg(feature = "full")]
pub use types::{CompilationMetrics, CompilationTimer, MetricsAggregator};

// Testing module re-exports
#[cfg(feature = "full")]
pub use testing::{TestLogEntry, TestLogger, TestPhase, TestResult};

// Config module re-exports
pub use config::{
    ConfigSource, ConfigValueSource, ConfigWarning, EnvError, EnvParser, Severity, Sourced,
    validate_config,
};

// Discovery module re-exports
#[cfg(feature = "full")]
pub use discovery::{
    DiscoveredHost, DiscoverySource, discover_all, parse_shell_aliases,
    parse_shell_aliases_content, parse_ssh_config, parse_ssh_config_content,
};

// UI module re-exports
#[cfg(feature = "full")]
pub use ui::{
    ErrorPanel, ErrorSeverity, Icons, IntoErrorPanel, OutputContext, RchTheme, ResultExt,
    anyhow_to_json, anyhow_to_panel, display_anyhow_error, display_error, display_error_with_code,
    error_to_json, error_to_panel,
};

// Incident schema re-exports
#[cfg(feature = "full")]
pub use capability_probe::{
    CapabilityRequirement, CapabilityVerdict, EligibilityVerdict, ProbeSpec, ProbedFacts,
    WorkerLiveness, assess_admissibility, assess_worker_eligibility, build_capability_probe_script,
    parse_capability_probe, remote_worker_binary_paths,
};
pub use incident::{
    ControlState, IncidentEvent, IncidentEventType, IncidentReasonCode, IncidentSource,
    SelectedMode, incident_schema_version,
};
#[cfg(feature = "full")]
pub use incident_ledger::{
    IncidentFilter, IncidentLedger, IncidentLedgerConfig, JsonlLedger, LedgerReadStats,
    default_ledger_path,
};
#[cfg(feature = "full")]
pub use placement::{
    ControlDiagnostic, ControlDiagnosticLevel, ControlKind, PlacementControl, PlacementPlan,
    QueuePolicy, RequestedWorkerFacts, RequestedWorkerOutcome, RequestedWorkerStatus,
    StrictRemotePolicy, TargetDirPolicy, VisibilityMode, evaluate_requested_worker,
    placement_controls, resolve_placement,
};
#[cfg(feature = "schema")]
pub use proof_intent::proof_intent_schema;
pub use proof_intent::{
    ProofIntent, ProofIntentStore, ReplayConstraints, ReplayContext, ReplayDecision,
    SourceFingerprint, StaleSourcePolicy, derive_intent_id, proof_intent_schema_version,
    validate_replay,
};
#[cfg(feature = "full")]
pub use telemetry_explain::{
    ProbeOutcome, TelemetrySignals, TelemetryUnavailabilityReason, WhyUnhealthy,
    explain_unavailability,
};
#[cfg(feature = "full")]
pub use telemetry_freshness::{
    FreshnessAssessment, FreshnessInputs, FreshnessVerdict, assess as assess_telemetry_freshness,
};
#[cfg(feature = "full")]
pub use worker_config_validation::{
    ConfigDriftFinding, ConfigDriftKind, LiveHostObservation, validate_worker_config,
};
#[cfg(feature = "full")]
pub use worker_facts::{
    DiskFacts, DiskRootFacts, HostFacts, RuntimeFacts, RustFacts, UserFacts, WorkerBinaryFacts,
    WorkerFacts, derive_target_triple, worker_facts_schema, worker_facts_schema_version,
};

// Errors module re-exports
#[cfg(feature = "full")]
pub use errors::{
    CodeExplanation, CodeNamespace, ErrorCategory, ErrorCode, ErrorEntry, ReliabilityCategoryKind,
    ReliabilityReasonCode, RunbookEntry,
};

// Schema-version registry re-exports
pub use schema_versions::current_version as schema_version;
pub use schema_versions::{ALL_COMPONENTS as SCHEMA_VERSION_COMPONENTS, SchemaComponent};

// API module re-exports (unified API types for CLI and daemon)
#[cfg(feature = "full")]
pub use api::{API_VERSION, ApiError, ApiResponse, ErrorContext, LegacyErrorCode};

// Hooks module re-exports (daemon self-healing)
#[cfg(feature = "full")]
pub use hooks::{HookResult, is_claude_code_installed, verify_and_install_claude_code_hook};

#[cfg(test)]
mod build_version_tests {
    use super::{BUILD_COMMIT_ENV_VARS, build_version_value_with_commit, first_build_commit};

    #[test]
    fn build_commit_skips_values_the_build_script_rejects() {
        // Issue #76: an alias build.rs refused must not surface in --version.
        assert_eq!(
            first_build_commit([None, None, Some("not-a-commit"), None]),
            None
        );
        let hash = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            first_build_commit([Some(""), None, Some("v2.0.0-3-gdeadbee"), Some(hash)]),
            Some(hash)
        );
        assert_eq!(first_build_commit([Some(" abc1234 ")]), Some("abc1234"));
        assert_eq!(first_build_commit([Some("abc123")]), None, "too short");
        let dirty = format!("{hash}-dirty");
        assert_eq!(
            first_build_commit([Some(dirty.as_str())]),
            Some(dirty.as_str())
        );
        let overlay = format!("{hash}-overlay-{}", "b".repeat(64));
        assert_eq!(
            first_build_commit([Some(overlay.as_str())]),
            Some(overlay.as_str())
        );
        let short_overlay = format!("{hash}-overlay-{}", "b".repeat(63));
        assert_eq!(first_build_commit([Some(short_overlay.as_str())]), None);
    }

    #[test]
    fn build_version_value_omits_missing_commit() {
        assert_eq!(build_version_value_with_commit("1.0.24", None), "1.0.24");
    }

    #[test]
    fn build_version_value_trims_and_shortens_commit() {
        assert_eq!(
            build_version_value_with_commit(
                "1.0.24",
                Some(" 2fa1249a18dfd05ae5e319e8d10bfd3c9ea1af55 "),
            ),
            "1.0.24 (commit 2fa1249a18df)"
        );
    }

    #[test]
    fn build_version_value_ignores_empty_commit() {
        assert_eq!(
            build_version_value_with_commit("1.0.24", Some("  ")),
            "1.0.24"
        );
    }

    #[test]
    fn build_source_stamp_version_preserves_nonclean_suffixes() {
        let hash = "a".repeat(40);
        for suffix in ["dirty".to_string(), format!("overlay-{}", "b".repeat(64))] {
            assert_eq!(
                build_version_value_with_commit("2.0.0", Some(&format!("{hash}-{suffix}"))),
                format!("2.0.0 (commit {}-{suffix})", "a".repeat(12))
            );
        }
    }

    #[test]
    fn build_commit_env_var_order_is_documented() {
        assert_eq!(
            BUILD_COMMIT_ENV_VARS,
            &[
                "RCH_GIT_COMMIT",
                "VERGEN_GIT_SHA",
                "GIT_COMMIT",
                "GITHUB_SHA"
            ]
        );
    }
}
