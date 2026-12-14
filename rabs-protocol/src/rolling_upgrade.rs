//! N/N-1 rolling-upgrade rules + the upgrade matrix suite (bead
//! T009; plan §107; composes J002 negotiation, the R009 doctor, and
//! its own drain/rollback/migration/canary gates).
//!
//! The rules a rolling upgrade must obey:
//!
//! - every layer (wrapper contract, ATP transport, RABS application)
//!   upgrades INDEPENDENTLY, and every intermediate fleet state must
//!   either negotiate (N/N-1) or refuse typed — never misbehave;
//! - a worker replacement whose new version cannot negotiate with
//!   the version its in-flight clients speak requires DRAIN first
//!   (typed refusal carrying the in-flight count); a compatible
//!   replacement may go live immediately;
//! - rollback is admissible only to a version the current
//!   coordinator still speaks — rolling back PAST the compatibility
//!   floor is refused, not attempted;
//! - a DB migration applies only with a backup taken AND a clean
//!   differential check (each absence is its own typed refusal);
//! - canaries gate promotion: the required success count with ZERO
//!   failures promotes; any failure rolls back regardless of how
//!   many successes accumulated.
//!
//! Key/projection epochs are SEPARATE from all of this: no type in
//! this module (or the doctor's `NodeReport`) carries an epoch — an
//! application upgrade cannot invalidate cache keys by construction;
//! epochs move only by explicit F002 epoch bumps.

use crate::version_negotiation::{Negotiation, VersionHello, VersionRange, negotiate};

/// Replacement admission for a worker upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    /// Old and new overlap: clients keep working mid-replacement.
    LiveReplace,
    /// The worker was already drained: replace freely.
    ReplaceAfterDrain,
}

/// Typed upgrade refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeRefusal {
    /// Incompatible replacement with jobs still in flight.
    DrainRequired {
        /// Jobs that must finish or migrate first.
        in_flight: u32,
    },
    /// Rollback target is below the coordinator's floor.
    RollbackPastCompatibilityFloor {
        /// The refused target version.
        target: u32,
        /// The coordinator's minimum.
        floor: u32,
    },
    /// Migration without a backup.
    MigrationBackupMissing,
    /// Migration without a clean differential check.
    MigrationDifferentialNotClean,
}

/// Admit a worker replacement.
///
/// # Errors
/// [`UpgradeRefusal::DrainRequired`] when the new version cannot
/// negotiate with what in-flight clients speak and jobs remain.
pub fn admit_replacement(
    old: &VersionHello,
    new: &VersionHello,
    in_flight: u32,
) -> Result<Replacement, UpgradeRefusal> {
    match negotiate(old, new) {
        Negotiation::Agreed { .. } => Ok(Replacement::LiveReplace),
        Negotiation::Refused(_) => {
            if in_flight > 0 {
                Err(UpgradeRefusal::DrainRequired { in_flight })
            } else {
                Ok(Replacement::ReplaceAfterDrain)
            }
        }
    }
}

/// Admit a rollback to `target` under a coordinator's range.
///
/// # Errors
/// [`UpgradeRefusal::RollbackPastCompatibilityFloor`] when the
/// target is below what the coordinator still speaks.
pub const fn admit_rollback(target: u32, coordinator: VersionRange) -> Result<u32, UpgradeRefusal> {
    if target < coordinator.minimum_compatible {
        return Err(UpgradeRefusal::RollbackPastCompatibilityFloor {
            target,
            floor: coordinator.minimum_compatible,
        });
    }
    Ok(target)
}

/// Admit a DB migration.
///
/// # Errors
/// A typed refusal for a missing backup or an unclean differential.
pub const fn admit_migration(
    backup_taken: bool,
    differential_clean: bool,
) -> Result<(), UpgradeRefusal> {
    if !backup_taken {
        return Err(UpgradeRefusal::MigrationBackupMissing);
    }
    if !differential_clean {
        return Err(UpgradeRefusal::MigrationDifferentialNotClean);
    }
    Ok(())
}

/// Canary verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryDecision {
    /// Enough clean canaries: promote the upgrade fleet-wide.
    Promote,
    /// A canary failed (or too few ran): roll back.
    RollBack,
}

/// Judge canary results: `required` successes, ZERO failures.
#[must_use]
pub fn canary_verdict(results: &[bool], required: u32) -> CanaryDecision {
    let successes = u32::try_from(results.iter().filter(|r| **r).count()).unwrap_or(u32::MAX);
    let any_failure = results.iter().any(|r| !*r);
    if any_failure || successes < required {
        CanaryDecision::RollBack
    } else {
        CanaryDecision::Promote
    }
}

// ============================================================================
// Bead R012: operator rollback + canary orchestration + 14 feature modes
// ============================================================================

use crate::coverage_ledger::{JsonVal, parse_json};
use crate::descriptor::ActionClass;
use crate::serving::TrustEvidenceTier;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The 14 rollout feature modes (bead R012; plan Part XVII / Part XXIII).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RabsFeatureMode {
    /// RABS completely disabled; stock RCH path only.
    Off,
    /// Record invocation corpus only; no key computation or remote execution.
    RecordOnly,
    /// Compute action keys in shadow alongside stock execution.
    ShadowKey,
    /// Execute shadow attempts and compare against stock path without serving.
    ShadowExecute,
    /// Serve verified third-party dependency compiles (`RustcDependencyCompile`).
    ServeDependencies,
    /// Serve selected workspace crates in addition to dependencies.
    ServeSelectedWorkspace,
    /// Serve all eligible cacheable compile actions.
    ServeAllEligible,
    /// Run coordinator remote-control plane in shadow alongside stock RCH.
    RemoteControlShadow,
    /// Enable native ATP control-plane sessions.
    NativeAtpControl,
    /// Enable native ATP data-plane object transfer.
    NativeAtpData,
    /// Enable bounded speculative execution on slack capacity.
    SpeculationEnabled,
    /// Enable cached test execution for eligible deterministic suites.
    TestsEnabled,
    /// Enable lineage-verified incremental filesystem snapshots.
    IncrementalSnapshotsEnabled,
    /// Require remote RABS execution (refuse silent local fallback except fail-open emergencies).
    RequireRemote,
}

/// Complete registry of the 14 RABS rollout feature modes (bead R012).
pub const ALL_FEATURE_MODES: [RabsFeatureMode; 14] = [
    RabsFeatureMode::Off,
    RabsFeatureMode::RecordOnly,
    RabsFeatureMode::ShadowKey,
    RabsFeatureMode::ShadowExecute,
    RabsFeatureMode::ServeDependencies,
    RabsFeatureMode::ServeSelectedWorkspace,
    RabsFeatureMode::ServeAllEligible,
    RabsFeatureMode::RemoteControlShadow,
    RabsFeatureMode::NativeAtpControl,
    RabsFeatureMode::NativeAtpData,
    RabsFeatureMode::SpeculationEnabled,
    RabsFeatureMode::TestsEnabled,
    RabsFeatureMode::IncrementalSnapshotsEnabled,
    RabsFeatureMode::RequireRemote,
];

impl RabsFeatureMode {
    /// Canonical CLI/config token for this feature mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::RecordOnly => "record-only",
            Self::ShadowKey => "shadow-key",
            Self::ShadowExecute => "shadow-execute",
            Self::ServeDependencies => "serve-dependencies",
            Self::ServeSelectedWorkspace => "serve-selected-workspace",
            Self::ServeAllEligible => "serve-all-eligible",
            Self::RemoteControlShadow => "remote-control-shadow",
            Self::NativeAtpControl => "native-atp-control",
            Self::NativeAtpData => "native-atp-data",
            Self::SpeculationEnabled => "speculation-enabled",
            Self::TestsEnabled => "tests-enabled",
            Self::IncrementalSnapshotsEnabled => "incremental-snapshots-enabled",
            Self::RequireRemote => "require-remote",
        }
    }

    /// Parse a feature mode from its canonical CLI/config token.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        ALL_FEATURE_MODES.into_iter().find(|m| m.as_str() == token)
    }
}

/// Independent override scope for feature-mode control (per repo, action class, worker, or trust tier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureModeScope {
    /// Repository identifier override.
    Repo(String),
    /// Action class override.
    ActionClass(ActionClass),
    /// Worker node ID override.
    Worker(u64),
    /// Trust evidence tier override.
    TrustTier(TrustEvidenceTier),
}

/// Scoped feature-mode matrix with one-command rollback history (bead R012).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedFeatureModeMatrix {
    /// Global default mode.
    pub default_mode: RabsFeatureMode,
    /// Prior global mode preserved for one-command rollback.
    pub prior_default_mode: RabsFeatureMode,
    /// Scoped overrides evaluated in specificity order (Worker -> TrustTier -> ActionClass -> Repo).
    pub overrides: Vec<(FeatureModeScope, RabsFeatureMode)>,
    /// Snapshot of overrides prior to the most recent promotion/edit.
    pub prior_overrides: Vec<(FeatureModeScope, RabsFeatureMode)>,
}

impl Default for ScopedFeatureModeMatrix {
    fn default() -> Self {
        Self {
            default_mode: RabsFeatureMode::Off,
            prior_default_mode: RabsFeatureMode::Off,
            overrides: Vec::new(),
            prior_overrides: Vec::new(),
        }
    }
}

impl ScopedFeatureModeMatrix {
    /// Transition the global mode while checkpointing current state for one-command rollback.
    pub fn transition_default_mode(&mut self, next_mode: RabsFeatureMode) {
        self.prior_default_mode = self.default_mode;
        self.prior_overrides.clone_from(&self.overrides);
        self.default_mode = next_mode;
    }

    /// Set or replace a scoped feature-mode override while preserving rollback state.
    pub fn set_scoped_override(&mut self, scope: FeatureModeScope, mode: RabsFeatureMode) {
        self.prior_default_mode = self.default_mode;
        self.prior_overrides.clone_from(&self.overrides);
        if let Some((_, existing)) = self.overrides.iter_mut().find(|(s, _)| *s == scope) {
            *existing = mode;
        } else {
            self.overrides.push((scope, mode));
        }
    }

    /// Resolve the effective feature mode for a `(repo, action_class, worker_id, trust_tier)` tuple.
    #[must_use]
    pub fn resolve(
        &self,
        repo: &str,
        action_class: ActionClass,
        worker_id: u64,
        trust_tier: TrustEvidenceTier,
    ) -> RabsFeatureMode {
        for (scope, mode) in &self.overrides {
            if matches!(scope, FeatureModeScope::Worker(id) if *id == worker_id) {
                return *mode;
            }
        }
        for (scope, mode) in &self.overrides {
            if matches!(scope, FeatureModeScope::TrustTier(t) if *t == trust_tier) {
                return *mode;
            }
        }
        for (scope, mode) in &self.overrides {
            if matches!(scope, FeatureModeScope::ActionClass(c) if *c == action_class) {
                return *mode;
            }
        }
        for (scope, mode) in &self.overrides {
            if matches!(scope, FeatureModeScope::Repo(r) if r == repo) {
                return *mode;
            }
        }
        self.default_mode
    }

    /// Execute a one-command rollback to the prior global mode and scoped override snapshot.
    pub fn execute_one_command_rollback(&mut self) -> RabsFeatureMode {
        self.default_mode = self.prior_default_mode;
        self.overrides.clone_from(&self.prior_overrides);
        self.default_mode
    }
}

/// Incident classes that immediately quarantine the canary and trigger rollback (bead R012).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryIncidentTrigger {
    /// Sandbox/process/temp cleanup leak or orphan detected.
    CleanupIncident,
    /// CAS object digest mismatch or corruption detected.
    CorruptionIncident,
    /// Worker or peer cryptographic identity mismatch detected.
    IdentityIncident,
    /// Output or semantic divergence vs baseline RCH path detected.
    DivergenceIncident,
    /// Canary latency exceeded the allowed regression ceiling vs baseline RCH path.
    PerformanceRegression,
}

/// One differential perf/correctness sample comparing canary execution against current RCH path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanaryComparisonSample {
    /// Action class executed on the canary path.
    pub action_class: ActionClass,
    /// Baseline RCH execution latency in milliseconds.
    pub baseline_rch_latency_ms: u64,
    /// Canary RABS execution latency in milliseconds.
    pub canary_rabs_latency_ms: u64,
    /// Whether outputs and exit semantics matched the baseline RCH path.
    pub correctness_matched: bool,
    /// Whether any cleanup leak occurred.
    pub cleanup_incident: bool,
    /// Whether any CAS corruption occurred.
    pub corruption_incident: bool,
    /// Whether any worker identity mismatch occurred.
    pub identity_incident: bool,
    /// Whether any semantic divergence occurred.
    pub divergence_incident: bool,
}

/// Outcome of canary orchestration evaluation (bead R012).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryOrchestrationOutcome {
    /// Canary succeeded with low-risk dependency routing and clean perf/correctness; promoted.
    Promoted {
        /// Newly active feature mode after promotion.
        promoted_to: RabsFeatureMode,
        /// Number of verified canary samples evaluated.
        samples_evaluated: usize,
    },
    /// Canary quarantined and rolled back to the prior mode in one command.
    QuarantinedAndRolledBack {
        /// Trigger that caused quarantine and rollback.
        trigger: CanaryIncidentTrigger,
        /// Restored feature mode after one-command rollback.
        restored_mode: RabsFeatureMode,
        /// Quarantined canary worker IDs.
        quarantined_workers: Vec<u64>,
    },
}

/// Canary coordinator + worker cohort orchestrator (bead R012).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryOrchestrator {
    /// Designated canary coordinator ID.
    pub canary_coordinator_id: u64,
    /// Designated canary worker IDs.
    pub canary_worker_ids: Vec<u64>,
    /// Quarantined worker IDs removed from scheduling on canary incident.
    pub quarantined_worker_ids: Vec<u64>,
    /// Maximum allowed canary latency ratio in permille of baseline (`1050` = +5%).
    pub max_latency_ratio_permille: u32,
    /// Minimum required clean samples before promotion.
    pub min_required_samples: usize,
    /// Scoped feature-mode matrix governed by this orchestrator.
    pub mode_matrix: ScopedFeatureModeMatrix,
}

impl CanaryOrchestrator {
    /// Whether an action + worker pair should route through the canary lane first.
    ///
    /// Low-risk third-party dependency compiles (`RustcDependencyCompile`) on designated
    /// non-quarantined canary workers are routed first.
    #[must_use]
    pub fn should_route_to_canary(&self, action_class: ActionClass, worker_id: u64) -> bool {
        action_class == ActionClass::RustcDependencyCompile
            && self.canary_worker_ids.contains(&worker_id)
            && !self.quarantined_worker_ids.contains(&worker_id)
    }

    /// Evaluate canary comparison samples and either promote to `target_mode` or quarantine
    /// the canary cohort and execute a one-command rollback.
    pub fn evaluate_and_orchestrate(
        &mut self,
        samples: &[CanaryComparisonSample],
        target_mode: RabsFeatureMode,
    ) -> CanaryOrchestrationOutcome {
        let mut baseline_sum_ms = 0_u64;
        let mut canary_sum_ms = 0_u64;

        for sample in samples {
            let trigger = if sample.cleanup_incident {
                Some(CanaryIncidentTrigger::CleanupIncident)
            } else if sample.corruption_incident {
                Some(CanaryIncidentTrigger::CorruptionIncident)
            } else if sample.identity_incident {
                Some(CanaryIncidentTrigger::IdentityIncident)
            } else if sample.divergence_incident || !sample.correctness_matched {
                Some(CanaryIncidentTrigger::DivergenceIncident)
            } else {
                None
            };
            if let Some(trigger) = trigger {
                return self.quarantine_and_rollback(trigger);
            }
            baseline_sum_ms = baseline_sum_ms.saturating_add(sample.baseline_rch_latency_ms);
            canary_sum_ms = canary_sum_ms.saturating_add(sample.canary_rabs_latency_ms);
        }

        if samples.len() < self.min_required_samples {
            return self.quarantine_and_rollback(CanaryIncidentTrigger::PerformanceRegression);
        }

        if baseline_sum_ms == 0
            || canary_sum_ms.saturating_mul(1_000)
                > baseline_sum_ms.saturating_mul(u64::from(self.max_latency_ratio_permille))
        {
            return self.quarantine_and_rollback(CanaryIncidentTrigger::PerformanceRegression);
        }

        self.mode_matrix.transition_default_mode(target_mode);
        CanaryOrchestrationOutcome::Promoted {
            promoted_to: target_mode,
            samples_evaluated: samples.len(),
        }
    }

    /// Quarantine canary workers and execute a one-command rollback to the prior mode.
    pub fn quarantine_and_rollback(
        &mut self,
        trigger: CanaryIncidentTrigger,
    ) -> CanaryOrchestrationOutcome {
        for &worker_id in &self.canary_worker_ids {
            if !self.quarantined_worker_ids.contains(&worker_id) {
                self.quarantined_worker_ids.push(worker_id);
            }
        }
        let restored_mode = self.mode_matrix.execute_one_command_rollback();
        CanaryOrchestrationOutcome::QuarantinedAndRolledBack {
            trigger,
            restored_mode,
            quarantined_workers: self.quarantined_worker_ids.clone(),
        }
    }
}

// ============================================================================
// Persisted, versioned fleet rollout configuration, matched-cohort canary
// evaluation, class-scoped quarantine, and live 14-mode daemon decisions (R012)
// ============================================================================

/// Current schema version for persisted fleet rollout configuration (`rollout-config.v1.json`).
pub const FLEET_ROLLOUT_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Maximum deduplicated operation IDs retained for idempotent retries.
const MAX_APPLIED_OPERATION_HISTORY: usize = 128;

/// Exhaustive canonical CLI/config token for [`ActionClass`].
#[must_use]
pub const fn action_class_token(class: ActionClass) -> &'static str {
    match class {
        ActionClass::CargoWholeCommandBounded => "cargo-whole-command-bounded",
        ActionClass::RustcDependencyCompile => "rustc-dependency-compile",
        ActionClass::RustcWorkspaceCompile => "rustc-workspace-compile",
        ActionClass::RustdocCompile => "rustdoc-compile",
        ActionClass::Link => "link",
        ActionClass::BuildScriptCompile => "build-script-compile",
        ActionClass::BuildScriptRun => "build-script-run",
        ActionClass::NativeCompileC => "native-compile-c",
        ActionClass::NativeCompileCxx => "native-compile-cxx",
        ActionClass::NativeArchive => "native-archive",
        ActionClass::BindgenGeneration => "bindgen-generation",
        ActionClass::CodeGeneratorRun => "code-generator-run",
        ActionClass::NextestTestCase => "nextest-test-case",
        ActionClass::TestBinaryBatch => "test-binary-batch",
        ActionClass::DoctestCompile => "doctest-compile",
        ActionClass::DoctestRun => "doctest-run",
        ActionClass::ClippyCompile => "clippy-compile",
        ActionClass::BenchmarkCompile => "benchmark-compile",
        ActionClass::BenchmarkRun => "benchmark-run",
        ActionClass::ToolchainProbe => "toolchain-probe",
        ActionClass::WorkerProbe => "worker-probe",
    }
}

/// Parse an [`ActionClass`] from its canonical CLI/config token.
#[must_use]
pub fn parse_action_class_token(token: &str) -> Option<ActionClass> {
    match token {
        "cargo-whole-command-bounded" => Some(ActionClass::CargoWholeCommandBounded),
        "rustc-dependency-compile" => Some(ActionClass::RustcDependencyCompile),
        "rustc-workspace-compile" => Some(ActionClass::RustcWorkspaceCompile),
        "rustdoc-compile" => Some(ActionClass::RustdocCompile),
        "link" => Some(ActionClass::Link),
        "build-script-compile" => Some(ActionClass::BuildScriptCompile),
        "build-script-run" => Some(ActionClass::BuildScriptRun),
        "native-compile-c" => Some(ActionClass::NativeCompileC),
        "native-compile-cxx" => Some(ActionClass::NativeCompileCxx),
        "native-archive" => Some(ActionClass::NativeArchive),
        "bindgen-generation" => Some(ActionClass::BindgenGeneration),
        "code-generator-run" => Some(ActionClass::CodeGeneratorRun),
        "nextest-test-case" => Some(ActionClass::NextestTestCase),
        "test-binary-batch" => Some(ActionClass::TestBinaryBatch),
        "doctest-compile" => Some(ActionClass::DoctestCompile),
        "doctest-run" => Some(ActionClass::DoctestRun),
        "clippy-compile" => Some(ActionClass::ClippyCompile),
        "benchmark-compile" => Some(ActionClass::BenchmarkCompile),
        "benchmark-run" => Some(ActionClass::BenchmarkRun),
        "toolchain-probe" => Some(ActionClass::ToolchainProbe),
        "worker-probe" => Some(ActionClass::WorkerProbe),
        _ => None,
    }
}

/// Exhaustive canonical CLI/config token for [`TrustEvidenceTier`].
#[must_use]
pub const fn trust_tier_token(tier: TrustEvidenceTier) -> &'static str {
    match tier {
        TrustEvidenceTier::UnverifiedCandidate => "unverified-candidate",
        TrustEvidenceTier::ShadowMatched => "shadow-matched",
        TrustEvidenceTier::ReproducibleSameWorker => "reproducible-same-worker",
        TrustEvidenceTier::ReproducibleCrossWorker => "reproducible-cross-worker",
        TrustEvidenceTier::CiPolicyApproved => "ci-policy-approved",
        TrustEvidenceTier::ProjectReleaseEligible => "project-release-eligible",
    }
}

/// Parse a [`TrustEvidenceTier`] from its canonical CLI/config token.
#[must_use]
pub fn parse_trust_tier_token(token: &str) -> Option<TrustEvidenceTier> {
    match token {
        "unverified-candidate" => Some(TrustEvidenceTier::UnverifiedCandidate),
        "shadow-matched" => Some(TrustEvidenceTier::ShadowMatched),
        "reproducible-same-worker" => Some(TrustEvidenceTier::ReproducibleSameWorker),
        "reproducible-cross-worker" => Some(TrustEvidenceTier::ReproducibleCrossWorker),
        "ci-policy-approved" => Some(TrustEvidenceTier::CiPolicyApproved),
        "project-release-eligible" => Some(TrustEvidenceTier::ProjectReleaseEligible),
        _ => None,
    }
}

impl FeatureModeScope {
    /// Canonical string representation (`repo:<name>`, `action-class:<tok>`, `worker:<id>`, `trust-tier:<tok>`).
    #[must_use]
    pub fn to_token(&self) -> String {
        match self {
            Self::Repo(r) => format!("repo:{r}"),
            Self::ActionClass(c) => format!("action-class:{}", action_class_token(*c)),
            Self::Worker(id) => format!("worker:{id}"),
            Self::TrustTier(t) => format!("trust-tier:{}", trust_tier_token(*t)),
        }
    }

    /// Parse a scope token strictly (`repo:<non-empty>`, `action-class:<tok>`, `worker:<u64>`, `trust-tier:<tok>`).
    ///
    /// # Errors
    /// Returns a descriptive error on unknown prefixes, empty values, or unrecognized tokens.
    pub fn parse_token(token: &str) -> Result<Self, String> {
        let Some((kind, val)) = token.split_once(':') else {
            return Err(format!(
                "invalid scope `{token}`; expected repo:<name>, action-class:<class>, worker:<id>, or trust-tier:<tier>"
            ));
        };
        if val.trim().is_empty() {
            return Err(format!("empty scope value in `{token}`"));
        }
        match kind {
            "repo" => Ok(Self::Repo(val.to_owned())),
            "action-class" => parse_action_class_token(val)
                .map(Self::ActionClass)
                .ok_or_else(|| format!("unknown action class `{val}` in scope `{token}`")),
            "worker" => val
                .parse::<u64>()
                .map(Self::Worker)
                .map_err(|_| format!("invalid worker id `{val}` in scope `{token}`")),
            "trust-tier" => parse_trust_tier_token(val)
                .map(Self::TrustTier)
                .ok_or_else(|| format!("unknown trust tier `{val}` in scope `{token}`")),
            _ => Err(format!("unknown scope kind `{kind}` in `{token}`")),
        }
    }
}

/// Six-dimensional matched-cohort specification required for canary promotion comparisons (R012).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryCohortSpec {
    /// Workload / repository identifier.
    pub workload: String,
    /// Exact build identity being evaluated.
    pub build_id: String,
    /// Designated worker node ID.
    pub worker_id: u64,
    /// Trust evidence tier scope.
    pub trust_tier: TrustEvidenceTier,
    /// Action class compared on this cohort.
    pub action_class: ActionClass,
    /// Inclusive UTC Unix timestamp start of comparison window.
    pub window_start_unix_secs: u64,
    /// Inclusive UTC Unix timestamp end of comparison window.
    pub window_end_unix_secs: u64,
}

impl CanaryCohortSpec {
    /// Validate that this cohort spec is structurally well-formed.
    ///
    /// # Errors
    /// Returns an error if `workload`/`build_id` is empty or the window is inverted.
    pub fn validate(&self) -> Result<(), String> {
        if self.workload.trim().is_empty() {
            return Err("cohort workload must not be empty".to_owned());
        }
        if self.build_id.trim().is_empty() {
            return Err("cohort build_id must not be empty".to_owned());
        }
        if self.window_end_unix_secs < self.window_start_unix_secs {
            return Err(format!(
                "cohort time window inverted: {}..{}",
                self.window_start_unix_secs, self.window_end_unix_secs
            ));
        }
        Ok(())
    }
}

/// Observed correctness outcome of one canary comparison sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanarySampleOutcome {
    /// Canary matched the baseline stock/RCH result.
    Matched,
    /// Result could not be verified (unknown/inconclusive — MUST NEVER promote).
    Unknown,
    /// Canary diverged semantically or in outputs from baseline.
    Diverged,
    /// Canary execution failed while baseline succeeded.
    Failed,
}

impl CanarySampleOutcome {
    /// Stable lowercase token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Unknown => "unknown",
            Self::Diverged => "diverged",
            Self::Failed => "failed",
        }
    }

    /// Parse from canonical token.
    #[must_use]
    pub fn from_token(tok: &str) -> Option<Self> {
        match tok {
            "matched" => Some(Self::Matched),
            "unknown" => Some(Self::Unknown),
            "diverged" => Some(Self::Diverged),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Cohort-matched canary sample comparing RABS candidate against the current RCH/stock baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedCanarySample {
    /// Six-dimensional cohort metadata for this sample.
    pub cohort: CanaryCohortSpec,
    /// Timestamp when this sample was recorded (must fall within the cohort's window).
    pub sample_timestamp_unix_secs: u64,
    /// Baseline RCH/stock latency in ms (`None` or `Some(0)` cannot promote).
    pub baseline_rch_latency_ms: Option<u64>,
    /// Canary RABS latency in ms (`None` or `Some(0)` cannot promote).
    pub canary_rabs_latency_ms: Option<u64>,
    /// Observed correctness/verification outcome (`Unknown` cannot promote).
    pub outcome: CanarySampleOutcome,
    /// Whether coverage for this comparison sample is complete (`false` cannot promote).
    pub coverage_complete: bool,
    /// Cleanup/orphan leak observed on this sample.
    pub cleanup_incident: bool,
    /// CAS digest corruption observed on this sample.
    pub corruption_incident: bool,
    /// Worker/peer identity mismatch observed on this sample.
    pub identity_incident: bool,
    /// Output or semantic divergence observed on this sample.
    pub divergence_incident: bool,
}

/// Receipt proving in-flight actions were drained cleanly without losing ownership or duplicating work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloutDrainReceipt {
    /// Number of in-flight actions drained before cutover/rollback.
    pub in_flight_drained: u32,
    /// Remaining undrained in-flight actions (must be `0` to pass).
    pub in_flight_remaining: u32,
    /// Whether drain completion was confirmed.
    pub drain_confirmed: bool,
    /// Whether ownership of every in-flight action remained intact during drain.
    pub ownership_preserved: bool,
    /// Whether any duplicate work execution was detected during drain.
    pub duplicate_work_detected: bool,
}

impl RolloutDrainReceipt {
    /// Whether drain completed cleanly with zero remaining work, intact ownership, and zero duplication.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.drain_confirmed
            && self.in_flight_remaining == 0
            && self.ownership_preserved
            && !self.duplicate_work_detected
    }
}

/// Explicit typed refusal reasons for canary promotion or rollout mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryEvaluationRefusal {
    /// Baseline latency was missing or zero.
    MissingOrZeroBaseline,
    /// Canary latency was missing or zero.
    MissingOrZeroCanaryLatency,
    /// Sample coverage was incomplete.
    IncompleteCoverage,
    /// Sample cohort dimensions or timestamp did not match the expected cohort.
    MismatchedCohort {
        /// Exact mismatch description.
        detail: String,
    },
    /// One or more samples reported an unknown/inconclusive outcome.
    UnknownResult,
    /// Fewer valid samples than `min_required_samples`.
    InsufficientSamples {
        /// Samples observed.
        observed: usize,
        /// Minimum samples required.
        required: usize,
    },
    /// Fleet-wide live promotion attempted without explicit opt-in.
    LiveFleetPromotionBlocked,
    /// In-flight work was not cleanly drained before rollback/quarantine.
    InFlightDrainIncomplete {
        /// In-flight actions still remaining.
        in_flight_remaining: u32,
    },
    /// Invalid or malformed cohort/orchestrator settings.
    InvalidConfiguration(String),
}

/// Outcome of matched-cohort canary evaluation on a [`FleetRolloutConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchedCanaryOutcome {
    /// Replayed an already-committed operation ID idempotently without re-mutating state.
    IdempotentReplay {
        /// Previously committed configuration revision.
        revision: u64,
    },
    /// Canary succeeded on the matched cohort and promoted cleanly.
    Promoted {
        /// Newly active mode.
        promoted_to: RabsFeatureMode,
        /// Promoted scope (`Some` = isolated cohort scope, `None` = global default).
        scope: Option<FeatureModeScope>,
        /// Number of matched samples evaluated.
        samples_evaluated: usize,
        /// Newly committed configuration revision.
        revision: u64,
    },
    /// Canary refused promotion due to missing baseline, incomplete coverage, cohort mismatch,
    /// unknown result, or live-fleet block; active configuration stays unchanged.
    Refused {
        /// Exact refusal reason.
        reason: CanaryEvaluationRefusal,
        /// Unchanged configuration revision.
        revision: u64,
    },
    /// Canary detected a concrete incident (regression, divergence, cleanup, corruption, identity),
    /// drained in-flight work, quarantined ONLY the affected class & canary worker(s), and
    /// executed one-command rollback while leaving unaffected cohorts untouched.
    QuarantinedAndRolledBack {
        /// Concrete incident trigger.
        trigger: CanaryIncidentTrigger,
        /// Action class quarantined.
        quarantined_action_class: ActionClass,
        /// Affected workload quarantined (when isolated to a cohort).
        affected_workload: Option<String>,
        /// Canary workers quarantined.
        quarantined_workers: Vec<u64>,
        /// Restored default mode after one-command rollback.
        restored_default_mode: RabsFeatureMode,
        /// Newly committed rollback/quarantine configuration revision.
        revision: u64,
    },
}

/// Rollout acknowledgment status reported by one peer coordinator or worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRolloutStatus {
    /// Peer applied the target configuration revision cleanly.
    Applied,
    /// Peer has not yet confirmed the target configuration revision.
    Pending,
    /// Peer was lost / unreachable during rollout.
    Lost,
}

impl PeerRolloutStatus {
    /// Stable lowercase token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Pending => "pending",
            Self::Lost => "lost",
        }
    }

    /// Parse from canonical token.
    #[must_use]
    pub fn from_token(tok: &str) -> Option<Self> {
        match tok {
            "applied" => Some(Self::Applied),
            "pending" => Some(Self::Pending),
            "lost" => Some(Self::Lost),
            _ => None,
        }
    }
}

/// Recorded rollout state for one peer node (tracks partial rollout & peer loss).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRolloutAck {
    /// Peer identifier (e.g. `"worker-7"`, `"coord-2"`).
    pub peer_id: String,
    /// Last revision confirmed applied on this peer.
    pub applied_revision: u64,
    /// Current rollout status of this peer.
    pub status: PeerRolloutStatus,
    /// Optional diagnostic detail (e.g. disconnect reason).
    pub detail: Option<String>,
}

/// Summary of partial rollout convergence across tracked peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialRolloutSummary {
    /// Target revision of the rollout configuration.
    pub target_revision: u64,
    /// Peers confirmed at `target_revision`.
    pub applied_peers: Vec<String>,
    /// Peers still pending or at an older revision.
    pub pending_peers: Vec<String>,
    /// Peers lost/unreachable during rollout.
    pub lost_peers: Vec<String>,
}

impl PartialRolloutSummary {
    /// True iff at least one peer is tracked and EVERY peer is `Applied` at `target_revision`.
    #[must_use]
    pub const fn fully_converged(&self) -> bool {
        !self.applied_peers.is_empty()
            && self.pending_peers.is_empty()
            && self.lost_peers.is_empty()
    }
}

/// Scoped action-class quarantine record (blocks ONLY the affected class/workload, never unaffected cohorts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionClassQuarantine {
    /// Quarantined action class.
    pub action_class: ActionClass,
    /// Human-readable quarantine reason.
    pub reason: String,
    /// Configuration revision at which this quarantine was recorded.
    pub incident_revision: u64,
    /// Optional workload/repo scope; `None` applies fleet-wide for this action class,
    /// `Some(repo)` quarantines ONLY this workload so unaffected cohorts remain untouched.
    pub affected_workload: Option<String>,
}

/// Snapshot of rollout policy state preserved for one-command rollback across restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetRolloutSnapshot {
    /// Scoped feature-mode matrix across all 14 modes.
    pub mode_matrix: ScopedFeatureModeMatrix,
    /// Designated canary coordinator ID.
    pub canary_coordinator_id: u64,
    /// Designated canary worker IDs.
    pub canary_worker_ids: Vec<u64>,
    /// Quarantined worker IDs excluded from serving and canary routing.
    pub quarantined_worker_ids: Vec<u64>,
    /// Quarantined action classes (optionally scoped to an affected workload).
    pub quarantined_action_classes: Vec<ActionClassQuarantine>,
    /// Maximum allowed canary latency ratio in permille of baseline (`1050` = +5%).
    pub max_latency_ratio_permille: u32,
    /// Minimum required matched samples before promotion.
    pub min_required_samples: usize,
    /// Selected workspace crate names eligible under `ServeSelectedWorkspace`.
    pub selected_workspace_crates: Vec<String>,
    /// Explicit opt-in flag required before global default live-fleet promotion (default: `false`).
    pub allow_live_fleet_promotion: bool,
}

impl Default for FleetRolloutSnapshot {
    fn default() -> Self {
        Self {
            mode_matrix: ScopedFeatureModeMatrix::default(),
            canary_coordinator_id: 0,
            canary_worker_ids: Vec::new(),
            quarantined_worker_ids: Vec::new(),
            quarantined_action_classes: Vec::new(),
            max_latency_ratio_permille: 1_050,
            min_required_samples: 3,
            selected_workspace_crates: Vec::new(),
            allow_live_fleet_promotion: false,
        }
    }
}

/// Persisted, versioned fleet rollout configuration with monotonic revisions,
/// idempotent operation tracking, preserved prior snapshot, and peer convergence state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetRolloutConfig {
    /// Explicit schema version (`FLEET_ROLLOUT_CONFIG_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Strictly monotonic committed configuration revision (`>= 1`).
    pub revision: u64,
    /// Currently active fleet rollout policy snapshot.
    pub active: FleetRolloutSnapshot,
    /// Preserved prior configuration snapshot restored by one-command rollback.
    pub prior: Option<Box<FleetRolloutSnapshot>>,
    /// Bounded deduplication log of `(operation_id, committed_revision)` for idempotent retries.
    pub applied_operations: Vec<(String, u64)>,
    /// Per-peer rollout acknowledgments for partial rollout and peer-loss tracking.
    pub peer_acks: BTreeMap<String, PeerRolloutAck>,
    /// Most recent in-flight drain receipt.
    pub last_drain: Option<RolloutDrainReceipt>,
    /// Reason recorded on the most recent rollback.
    pub last_rollback_reason: Option<String>,
}

impl Default for FleetRolloutConfig {
    fn default() -> Self {
        Self {
            schema_version: FLEET_ROLLOUT_CONFIG_SCHEMA_VERSION,
            revision: 1,
            active: FleetRolloutSnapshot::default(),
            prior: None,
            applied_operations: Vec::new(),
            peer_acks: BTreeMap::new(),
            last_drain: None,
            last_rollback_reason: None,
        }
    }
}

/// Outcome of an idempotent configuration mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutApplyResult {
    /// New revision committed.
    Applied {
        /// Newly committed revision.
        revision: u64,
    },
    /// Identical `operation_id` was already committed earlier; no duplicate mutation occurred.
    IdempotentReplay {
        /// Original revision committed by that operation ID.
        revision: u64,
    },
}

/// Errors returned by [`FleetRolloutConfig`] validation, parsing, or mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutConfigError {
    /// Persisted or supplied settings are malformed/corrupt (fail closed).
    Malformed(String),
    /// Unsupported schema version (fail closed).
    UnsupportedSchemaVersion {
        /// Found schema version.
        found: u32,
        /// Expected schema version.
        expected: u32,
    },
    /// Optimistic concurrency revision mismatch.
    RevisionConflict {
        /// Revision expected by caller.
        expected: u64,
        /// Actual stored revision.
        actual: u64,
    },
    /// One-command rollback requested without a preserved prior configuration snapshot.
    NoPriorSnapshot,
    /// Rollback refused because in-flight work was not cleanly drained or ownership/duplication failed.
    DrainIncomplete(String),
}

impl std::fmt::Display for RolloutConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(msg) => write!(f, "malformed rollout configuration: {msg}"),
            Self::UnsupportedSchemaVersion { found, expected } => write!(
                f,
                "unsupported rollout configuration schema version {found} (expected {expected})"
            ),
            Self::RevisionConflict { expected, actual } => write!(
                f,
                "rollout configuration revision conflict: expected {expected}, actual {actual}"
            ),
            Self::NoPriorSnapshot => {
                write!(
                    f,
                    "no prior rollout configuration snapshot available for rollback"
                )
            }
            Self::DrainIncomplete(msg) => write!(f, "in-flight drain incomplete: {msg}"),
        }
    }
}

impl std::error::Error for RolloutConfigError {}

impl FleetRolloutConfig {
    fn lookup_applied_operation(&self, operation_id: Option<&str>) -> Option<u64> {
        let op = operation_id?.trim();
        if op.is_empty() {
            return None;
        }
        self.applied_operations
            .iter()
            .rev()
            .find_map(|(id, rev)| (id == op).then_some(*rev))
    }

    fn record_operation(&mut self, operation_id: Option<&str>, revision: u64) {
        let Some(op) = operation_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        self.applied_operations.push((op.to_owned(), revision));
        if self.applied_operations.len() > MAX_APPLIED_OPERATION_HISTORY {
            let drain = self.applied_operations.len() - MAX_APPLIED_OPERATION_HISTORY;
            self.applied_operations.drain(0..drain);
        }
    }

    fn check_expected_revision(&self, expected: Option<u64>) -> Result<(), RolloutConfigError> {
        if let Some(exp) = expected
            && exp != self.revision
        {
            return Err(RolloutConfigError::RevisionConflict {
                expected: exp,
                actual: self.revision,
            });
        }
        Ok(())
    }

    /// Apply a global default or scoped feature-mode change, checkpointing `prior` for rollback.
    ///
    /// # Errors
    /// Returns [`RolloutConfigError::RevisionConflict`] on stale `expected_revision`.
    pub fn apply_mode_change(
        &mut self,
        scope: Option<FeatureModeScope>,
        mode: RabsFeatureMode,
        operation_id: Option<&str>,
        expected_revision: Option<u64>,
    ) -> Result<RolloutApplyResult, RolloutConfigError> {
        if let Some(rev) = self.lookup_applied_operation(operation_id) {
            return Ok(RolloutApplyResult::IdempotentReplay { revision: rev });
        }
        self.check_expected_revision(expected_revision)?;
        self.prior = Some(Box::new(self.active.clone()));
        match scope {
            Some(s) => self.active.mode_matrix.set_scoped_override(s, mode),
            None => self.active.mode_matrix.transition_default_mode(mode),
        }
        self.revision = self.revision.saturating_add(1);
        let rev = self.revision;
        self.record_operation(operation_id, rev);
        Ok(RolloutApplyResult::Applied { revision: rev })
    }

    /// Update canary cohort designation and thresholds, checkpointing `prior` for rollback.
    ///
    /// # Errors
    /// Returns [`RolloutConfigError::Malformed`] on zero thresholds or [`RolloutConfigError::RevisionConflict`].
    #[allow(clippy::too_many_arguments)]
    pub fn configure_canary(
        &mut self,
        canary_coordinator_id: u64,
        canary_worker_ids: Vec<u64>,
        min_required_samples: usize,
        max_latency_ratio_permille: u32,
        selected_workspace_crates: Vec<String>,
        operation_id: Option<&str>,
        expected_revision: Option<u64>,
    ) -> Result<RolloutApplyResult, RolloutConfigError> {
        if let Some(rev) = self.lookup_applied_operation(operation_id) {
            return Ok(RolloutApplyResult::IdempotentReplay { revision: rev });
        }
        self.check_expected_revision(expected_revision)?;
        if min_required_samples == 0 {
            return Err(RolloutConfigError::Malformed(
                "min_required_samples must be >= 1".to_owned(),
            ));
        }
        if max_latency_ratio_permille == 0 {
            return Err(RolloutConfigError::Malformed(
                "max_latency_ratio_permille must be >= 1".to_owned(),
            ));
        }
        self.prior = Some(Box::new(self.active.clone()));
        self.active.canary_coordinator_id = canary_coordinator_id;
        self.active.canary_worker_ids = canary_worker_ids;
        self.active.min_required_samples = min_required_samples;
        self.active.max_latency_ratio_permille = max_latency_ratio_permille;
        self.active.selected_workspace_crates = selected_workspace_crates;
        self.revision = self.revision.saturating_add(1);
        let rev = self.revision;
        self.record_operation(operation_id, rev);
        Ok(RolloutApplyResult::Applied { revision: rev })
    }

    /// Evaluate matched-cohort canary samples and either promote an isolated cohort, refuse
    /// promotion on missing/zero/mismatched/unknown data, or quarantine the affected class &
    /// canary worker(s) and execute one-command rollback while leaving unaffected cohorts untouched.
    ///
    /// # Errors
    /// Returns [`RolloutConfigError`] on revision conflict or incomplete drain during rollback.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_matched_canary(
        &mut self,
        expected_cohort: &CanaryCohortSpec,
        samples: &[MatchedCanarySample],
        target_mode: RabsFeatureMode,
        promote_scope: Option<FeatureModeScope>,
        allow_live_fleet_promotion: bool,
        drain: Option<RolloutDrainReceipt>,
        operation_id: Option<&str>,
        expected_revision: Option<u64>,
    ) -> Result<MatchedCanaryOutcome, RolloutConfigError> {
        if let Some(rev) = self.lookup_applied_operation(operation_id) {
            return Ok(MatchedCanaryOutcome::IdempotentReplay { revision: rev });
        }
        self.check_expected_revision(expected_revision)?;
        if let Err(err) = expected_cohort.validate() {
            return Ok(MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::InvalidConfiguration(err),
                revision: self.revision,
            });
        }
        if self.active.min_required_samples == 0 || self.active.max_latency_ratio_permille == 0 {
            return Ok(MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::InvalidConfiguration(
                    "canary thresholds must be non-zero".to_owned(),
                ),
                revision: self.revision,
            });
        }

        // Step 1: Validate every sample's cohort match, baselines, coverage, and known outcomes,
        // and check for concrete adverse incidents.
        let mut baseline_sum_ms = 0_u64;
        let mut canary_sum_ms = 0_u64;

        for (idx, sample) in samples.iter().enumerate() {
            if let Some(mismatch) = cohort_mismatch_detail(expected_cohort, sample, idx) {
                return Ok(MatchedCanaryOutcome::Refused {
                    reason: CanaryEvaluationRefusal::MismatchedCohort { detail: mismatch },
                    revision: self.revision,
                });
            }

            // Concrete safety incidents trigger immediate quarantine + one-command rollback.
            let incident = if sample.cleanup_incident {
                Some(CanaryIncidentTrigger::CleanupIncident)
            } else if sample.corruption_incident {
                Some(CanaryIncidentTrigger::CorruptionIncident)
            } else if sample.identity_incident {
                Some(CanaryIncidentTrigger::IdentityIncident)
            } else if sample.divergence_incident
                || matches!(
                    sample.outcome,
                    CanarySampleOutcome::Diverged | CanarySampleOutcome::Failed
                )
            {
                Some(CanaryIncidentTrigger::DivergenceIncident)
            } else {
                None
            };
            if let Some(trigger) = incident {
                return self.apply_incident_quarantine_and_rollback(
                    trigger,
                    expected_cohort,
                    promote_scope.as_ref(),
                    drain,
                    operation_id,
                );
            }

            if !sample.coverage_complete {
                return Ok(MatchedCanaryOutcome::Refused {
                    reason: CanaryEvaluationRefusal::IncompleteCoverage,
                    revision: self.revision,
                });
            }
            if sample.outcome == CanarySampleOutcome::Unknown {
                return Ok(MatchedCanaryOutcome::Refused {
                    reason: CanaryEvaluationRefusal::UnknownResult,
                    revision: self.revision,
                });
            }
            let Some(base_ms) = sample.baseline_rch_latency_ms.filter(|&v| v > 0) else {
                return Ok(MatchedCanaryOutcome::Refused {
                    reason: CanaryEvaluationRefusal::MissingOrZeroBaseline,
                    revision: self.revision,
                });
            };
            let Some(can_ms) = sample.canary_rabs_latency_ms.filter(|&v| v > 0) else {
                return Ok(MatchedCanaryOutcome::Refused {
                    reason: CanaryEvaluationRefusal::MissingOrZeroCanaryLatency,
                    revision: self.revision,
                });
            };
            baseline_sum_ms = baseline_sum_ms.saturating_add(base_ms);
            canary_sum_ms = canary_sum_ms.saturating_add(can_ms);
        }

        if samples.len() < self.active.min_required_samples {
            return Ok(MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::InsufficientSamples {
                    observed: samples.len(),
                    required: self.active.min_required_samples,
                },
                revision: self.revision,
            });
        }
        if baseline_sum_ms == 0 {
            return Ok(MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::MissingOrZeroBaseline,
                revision: self.revision,
            });
        }

        // Performance regression triggers quarantine + rollback of the affected cohort.
        if canary_sum_ms.saturating_mul(1_000)
            > baseline_sum_ms.saturating_mul(u64::from(self.active.max_latency_ratio_permille))
        {
            return self.apply_incident_quarantine_and_rollback(
                CanaryIncidentTrigger::PerformanceRegression,
                expected_cohort,
                promote_scope.as_ref(),
                drain,
                operation_id,
            );
        }

        // Live fleet-wide promotion is blocked unless explicitly opted in; isolated cohort
        // scope promotion (`Some(scope)`) is allowed without touching unrelated cohorts.
        if promote_scope.is_none()
            && !allow_live_fleet_promotion
            && !self.active.allow_live_fleet_promotion
        {
            return Ok(MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::LiveFleetPromotionBlocked,
                revision: self.revision,
            });
        }

        self.prior = Some(Box::new(self.active.clone()));
        match promote_scope.clone() {
            Some(scope) => self
                .active
                .mode_matrix
                .set_scoped_override(scope, target_mode),
            None => self.active.mode_matrix.transition_default_mode(target_mode),
        }
        self.revision = self.revision.saturating_add(1);
        let rev = self.revision;
        self.record_operation(operation_id, rev);
        Ok(MatchedCanaryOutcome::Promoted {
            promoted_to: target_mode,
            scope: promote_scope,
            samples_evaluated: samples.len(),
            revision: rev,
        })
    }

    fn apply_incident_quarantine_and_rollback(
        &mut self,
        trigger: CanaryIncidentTrigger,
        cohort: &CanaryCohortSpec,
        promote_scope: Option<&FeatureModeScope>,
        drain: Option<RolloutDrainReceipt>,
        operation_id: Option<&str>,
    ) -> Result<MatchedCanaryOutcome, RolloutConfigError> {
        if let Some(receipt) = drain {
            if !receipt.is_clean() {
                return Ok(MatchedCanaryOutcome::Refused {
                    reason: CanaryEvaluationRefusal::InFlightDrainIncomplete {
                        in_flight_remaining: receipt.in_flight_remaining,
                    },
                    revision: self.revision,
                });
            }
            self.last_drain = Some(receipt);
        }

        let next_rev = self.revision.saturating_add(1);

        // When a scoped canary cohort hits an incident, roll back ONLY that affected scope
        // while keeping every unrelated cohort's overrides 100% untouched. For a global/fleet
        // canary (`promote_scope == None`), restore the preserved prior snapshot.
        let mut restored = if let Some(scope) = promote_scope {
            let mut copy = self.active.clone();
            let current_scope_mode = copy
                .mode_matrix
                .overrides
                .iter()
                .find(|(s, _)| s == scope)
                .map(|(_, mode)| *mode);
            let prior_scope_mode = self.prior.as_deref().and_then(|prior| {
                prior
                    .mode_matrix
                    .overrides
                    .iter()
                    .find(|(s, _)| s == scope)
                    .map(|(_, mode)| *mode)
            });
            match prior_scope_mode {
                Some(prior_mode) if Some(prior_mode) != current_scope_mode => copy
                    .mode_matrix
                    .set_scoped_override(scope.clone(), prior_mode),
                _ => copy.mode_matrix.overrides.retain(|(s, _)| s != scope),
            }
            copy
        } else if let Some(prior) = self.prior.as_deref() {
            prior.clone()
        } else {
            let mut copy = self.active.clone();
            let _ = copy.mode_matrix.execute_one_command_rollback();
            copy
        };

        // Preserve any already-active quarantines from current state so rollback never clears safety holds.
        for &w in &self.active.quarantined_worker_ids {
            if !restored.quarantined_worker_ids.contains(&w) {
                restored.quarantined_worker_ids.push(w);
            }
        }
        if !restored.quarantined_worker_ids.contains(&cohort.worker_id) {
            restored.quarantined_worker_ids.push(cohort.worker_id);
        }
        for q in &self.active.quarantined_action_classes {
            if !restored.quarantined_action_classes.contains(q) {
                restored.quarantined_action_classes.push(q.clone());
            }
        }
        let class_hold = ActionClassQuarantine {
            action_class: cohort.action_class,
            reason: format!("canary incident {trigger:?} on build {}", cohort.build_id),
            incident_revision: next_rev,
            affected_workload: Some(cohort.workload.clone()),
        };
        if !restored.quarantined_action_classes.iter().any(|existing| {
            existing.action_class == class_hold.action_class
                && existing.affected_workload == class_hold.affected_workload
        }) {
            restored.quarantined_action_classes.push(class_hold);
        }

        let restored_default_mode = restored.mode_matrix.default_mode;
        let quarantined_workers = restored.quarantined_worker_ids.clone();
        self.active = restored;
        self.revision = next_rev;
        self.last_rollback_reason = Some(format!(
            "canary incident {trigger:?} for workload={} class={} worker={}",
            cohort.workload,
            action_class_token(cohort.action_class),
            cohort.worker_id
        ));
        self.record_operation(operation_id, next_rev);

        Ok(MatchedCanaryOutcome::QuarantinedAndRolledBack {
            trigger,
            quarantined_action_class: cohort.action_class,
            affected_workload: Some(cohort.workload.clone()),
            quarantined_workers,
            restored_default_mode,
            revision: next_rev,
        })
    }

    /// Execute ONE-COMMAND rollback to the preserved prior snapshot after verifying in-flight drain.
    ///
    /// # Errors
    /// Returns [`RolloutConfigError::DrainIncomplete`] when in-flight drain is unconfirmed or
    /// ownership/duplication checks failed, or [`RolloutConfigError::NoPriorSnapshot`] if no prior
    /// snapshot exists.
    pub fn execute_one_command_rollback(
        &mut self,
        reason: &str,
        drain: &RolloutDrainReceipt,
        operation_id: Option<&str>,
    ) -> Result<RolloutApplyResult, RolloutConfigError> {
        if let Some(rev) = self.lookup_applied_operation(operation_id) {
            return Ok(RolloutApplyResult::IdempotentReplay { revision: rev });
        }
        if !drain.is_clean() {
            return Err(RolloutConfigError::DrainIncomplete(format!(
                "drain_confirmed={} remaining={} ownership_preserved={} duplicate_work={}",
                drain.drain_confirmed,
                drain.in_flight_remaining,
                drain.ownership_preserved,
                drain.duplicate_work_detected
            )));
        }
        let Some(prior) = self.prior.as_deref() else {
            return Err(RolloutConfigError::NoPriorSnapshot);
        };
        let mut restored = prior.clone();
        // Safety quarantines recorded after `prior` MUST survive rollback.
        for &w in &self.active.quarantined_worker_ids {
            if !restored.quarantined_worker_ids.contains(&w) {
                restored.quarantined_worker_ids.push(w);
            }
        }
        for q in &self.active.quarantined_action_classes {
            if !restored.quarantined_action_classes.contains(q) {
                restored.quarantined_action_classes.push(q.clone());
            }
        }
        self.active = restored;
        self.last_drain = Some(*drain);
        self.last_rollback_reason = Some(reason.to_owned());
        self.revision = self.revision.saturating_add(1);
        let rev = self.revision;
        self.record_operation(operation_id, rev);
        Ok(RolloutApplyResult::Applied { revision: rev })
    }

    /// Record a peer acknowledgment or loss event and compute current partial-rollout convergence.
    pub fn record_peer_ack(&mut self, ack: PeerRolloutAck) -> PartialRolloutSummary {
        self.peer_acks.insert(ack.peer_id.clone(), ack);
        self.partial_rollout_summary()
    }

    /// Summarize convergence across all tracked peers at the current revision.
    #[must_use]
    pub fn partial_rollout_summary(&self) -> PartialRolloutSummary {
        let mut applied_peers = Vec::new();
        let mut pending_peers = Vec::new();
        let mut lost_peers = Vec::new();
        for ack in self.peer_acks.values() {
            match ack.status {
                PeerRolloutStatus::Applied if ack.applied_revision >= self.revision => {
                    applied_peers.push(ack.peer_id.clone());
                }
                PeerRolloutStatus::Applied | PeerRolloutStatus::Pending => {
                    pending_peers.push(ack.peer_id.clone());
                }
                PeerRolloutStatus::Lost => lost_peers.push(ack.peer_id.clone()),
            }
        }
        PartialRolloutSummary {
            target_revision: self.revision,
            applied_peers,
            pending_peers,
            lost_peers,
        }
    }

    /// Serialize to deterministic versioned JSON (`schema_version = 1`).
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push('{');
        let _ = write!(
            out,
            "\"schema_version\":{},\"revision\":{},\"active\":",
            self.schema_version, self.revision
        );
        encode_snapshot(&mut out, &self.active);
        out.push_str(",\"prior\":");
        match &self.prior {
            Some(p) => encode_snapshot(&mut out, p),
            None => out.push_str("null"),
        }
        out.push_str(",\"applied_operations\":[");
        for (idx, (op, rev)) in self.applied_operations.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"id\":");
            push_json_str(&mut out, op);
            let _ = write!(out, ",\"revision\":{rev}}}");
        }
        out.push_str("],\"peer_acks\":[");
        for (idx, ack) in self.peer_acks.values().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"peer_id\":");
            push_json_str(&mut out, &ack.peer_id);
            let _ = write!(
                out,
                ",\"applied_revision\":{},\"status\":",
                ack.applied_revision
            );
            push_json_str(&mut out, ack.status.as_str());
            out.push_str(",\"detail\":");
            match &ack.detail {
                Some(d) => push_json_str(&mut out, d),
                None => out.push_str("null"),
            }
            out.push('}');
        }
        out.push_str("],\"last_drain\":");
        match &self.last_drain {
            Some(d) => {
                let _ = write!(
                    out,
                    "{{\"in_flight_drained\":{},\"in_flight_remaining\":{},\"drain_confirmed\":{},\"ownership_preserved\":{},\"duplicate_work_detected\":{}}}",
                    d.in_flight_drained,
                    d.in_flight_remaining,
                    d.drain_confirmed,
                    d.ownership_preserved,
                    d.duplicate_work_detected
                );
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"last_rollback_reason\":");
        match &self.last_rollback_reason {
            Some(r) => push_json_str(&mut out, r),
            None => out.push_str("null"),
        }
        out.push('}');
        out
    }

    /// Parse persisted versioned JSON strictly, failing closed on any unknown schema version,
    /// corrupt field, or unknown mode/scope/class/tier token.
    ///
    /// # Errors
    /// Returns [`RolloutConfigError::UnsupportedSchemaVersion`] or [`RolloutConfigError::Malformed`].
    pub fn from_json_str(raw: &str) -> Result<Self, RolloutConfigError> {
        let root = parse_json(raw).map_err(RolloutConfigError::Malformed)?;
        let Some(schema_u64) = root.get("schema_version").and_then(JsonVal::as_u64) else {
            return Err(RolloutConfigError::Malformed(
                "missing integer schema_version".to_owned(),
            ));
        };
        let schema_version = u32::try_from(schema_u64)
            .map_err(|_| RolloutConfigError::Malformed("schema_version overflow".to_owned()))?;
        if schema_version != FLEET_ROLLOUT_CONFIG_SCHEMA_VERSION {
            return Err(RolloutConfigError::UnsupportedSchemaVersion {
                found: schema_version,
                expected: FLEET_ROLLOUT_CONFIG_SCHEMA_VERSION,
            });
        }
        let Some(revision) = root.get("revision").and_then(JsonVal::as_u64) else {
            return Err(RolloutConfigError::Malformed(
                "missing integer revision".to_owned(),
            ));
        };
        if revision == 0 {
            return Err(RolloutConfigError::Malformed(
                "revision must be >= 1".to_owned(),
            ));
        }
        let active_val = root
            .get("active")
            .ok_or_else(|| RolloutConfigError::Malformed("missing active snapshot".to_owned()))?;
        let active = decode_snapshot(active_val)?;

        let prior = match root.get("prior") {
            None | Some(JsonVal::Null) => None,
            Some(v) => Some(Box::new(decode_snapshot(v)?)),
        };

        let mut applied_operations = Vec::new();
        if let Some(ops_val) = root.get("applied_operations") {
            let arr = ops_val.as_array().ok_or_else(|| {
                RolloutConfigError::Malformed("applied_operations must be array".to_owned())
            })?;
            for item in arr {
                let id = item
                    .get("id")
                    .and_then(JsonVal::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RolloutConfigError::Malformed(
                            "applied_operations entry missing id".to_owned(),
                        )
                    })?;
                let rev = item
                    .get("revision")
                    .and_then(JsonVal::as_u64)
                    .ok_or_else(|| {
                        RolloutConfigError::Malformed(
                            "applied_operations entry missing revision".to_owned(),
                        )
                    })?;
                applied_operations.push((id.to_owned(), rev));
            }
        }

        let mut peer_acks = BTreeMap::new();
        if let Some(peers_val) = root.get("peer_acks") {
            let arr = peers_val.as_array().ok_or_else(|| {
                RolloutConfigError::Malformed("peer_acks must be array".to_owned())
            })?;
            for item in arr {
                let peer_id = item
                    .get("peer_id")
                    .and_then(JsonVal::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RolloutConfigError::Malformed("peer_acks entry missing peer_id".to_owned())
                    })?;
                let applied_revision = item
                    .get("applied_revision")
                    .and_then(JsonVal::as_u64)
                    .ok_or_else(|| {
                        RolloutConfigError::Malformed(
                            "peer_acks entry missing applied_revision".to_owned(),
                        )
                    })?;
                let status_str = item
                    .get("status")
                    .and_then(JsonVal::as_str)
                    .ok_or_else(|| {
                        RolloutConfigError::Malformed("peer_acks entry missing status".to_owned())
                    })?;
                let status = PeerRolloutStatus::from_token(status_str).ok_or_else(|| {
                    RolloutConfigError::Malformed(format!("unknown peer status `{status_str}`"))
                })?;
                let detail = match item.get("detail") {
                    None | Some(JsonVal::Null) => None,
                    Some(v) => Some(
                        v.as_str()
                            .ok_or_else(|| {
                                RolloutConfigError::Malformed(
                                    "peer detail must be string".to_owned(),
                                )
                            })?
                            .to_owned(),
                    ),
                };
                peer_acks.insert(
                    peer_id.to_owned(),
                    PeerRolloutAck {
                        peer_id: peer_id.to_owned(),
                        applied_revision,
                        status,
                        detail,
                    },
                );
            }
        }

        let last_drain = match root.get("last_drain") {
            None | Some(JsonVal::Null) => None,
            Some(v) => Some(decode_drain_receipt(v)?),
        };

        let last_rollback_reason = match root.get("last_rollback_reason") {
            None | Some(JsonVal::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| {
                        RolloutConfigError::Malformed(
                            "last_rollback_reason must be string".to_owned(),
                        )
                    })?
                    .to_owned(),
            ),
        };

        Ok(Self {
            schema_version,
            revision,
            active,
            prior,
            applied_operations,
            peer_acks,
            last_drain,
            last_rollback_reason,
        })
    }
}

fn cohort_mismatch_detail(
    expected: &CanaryCohortSpec,
    sample: &MatchedCanarySample,
    idx: usize,
) -> Option<String> {
    if sample.cohort.workload != expected.workload {
        return Some(format!(
            "sample[{idx}] workload `{}` != expected `{}`",
            sample.cohort.workload, expected.workload
        ));
    }
    if sample.cohort.build_id != expected.build_id {
        return Some(format!(
            "sample[{idx}] build_id `{}` != expected `{}`",
            sample.cohort.build_id, expected.build_id
        ));
    }
    if sample.cohort.worker_id != expected.worker_id {
        return Some(format!(
            "sample[{idx}] worker_id {} != expected {}",
            sample.cohort.worker_id, expected.worker_id
        ));
    }
    if sample.cohort.trust_tier != expected.trust_tier {
        return Some(format!(
            "sample[{idx}] trust_tier `{}` != expected `{}`",
            trust_tier_token(sample.cohort.trust_tier),
            trust_tier_token(expected.trust_tier)
        ));
    }
    if sample.cohort.action_class != expected.action_class {
        return Some(format!(
            "sample[{idx}] action_class `{}` != expected `{}`",
            action_class_token(sample.cohort.action_class),
            action_class_token(expected.action_class)
        ));
    }
    if sample.sample_timestamp_unix_secs < expected.window_start_unix_secs
        || sample.sample_timestamp_unix_secs > expected.window_end_unix_secs
    {
        return Some(format!(
            "sample[{idx}] timestamp {} outside cohort window {}..={}",
            sample.sample_timestamp_unix_secs,
            expected.window_start_unix_secs,
            expected.window_end_unix_secs
        ));
    }
    None
}

/// Concrete live daemon action produced by evaluating a [`FleetRolloutConfig`] across all 14 modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonDecisionAction {
    /// Bypass RABS and run stock compiler path (mode is `off`, or class/worker is quarantined).
    PassThroughStock,
    /// Record corpus invocation metadata only without key computation or serving.
    RecordOnly,
    /// Compute keys and/or execute shadow comparison without serving cached outputs.
    ShadowOnly,
    /// Serving/caching lane authorized for this request.
    ServeOrExecute,
    /// Mode is `require-remote` and no eligible remote worker is available; refuse silent local fallback.
    RefuseRemoteRequired,
}

impl DaemonDecisionAction {
    /// Stable lowercase token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PassThroughStock => "pass-through-stock",
            Self::RecordOnly => "record-only",
            Self::ShadowOnly => "shadow-only",
            Self::ServeOrExecute => "serve-or-execute",
            Self::RefuseRemoteRequired => "refuse-remote-required",
        }
    }
}

/// Live request context supplied by `rabsd` when consulting the persisted rollout policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonRoutingContext<'a> {
    /// Repository or workload identifier.
    pub repo: &'a str,
    /// Action class of the incoming request.
    pub action_class: ActionClass,
    /// Target worker node ID (`0` for local edge).
    pub worker_id: u64,
    /// Trust evidence tier of this request/cohort.
    pub trust_tier: TrustEvidenceTier,
    /// Crate name (consulted by `ServeSelectedWorkspace`).
    pub crate_name: Option<&'a str>,
    /// Whether a healthy remote worker is available for remote execution.
    pub remote_worker_available: bool,
}

/// Complete live daemon decision covering ALL 14 [`RabsFeatureMode`] variants and quarantine holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonModeDecision {
    /// Resolved feature mode after specificity order (Worker -> TrustTier -> ActionClass -> Repo -> default).
    pub effective_mode: RabsFeatureMode,
    /// Persisted configuration revision consulted.
    pub config_revision: u64,
    /// Concrete routing action the daemon must take.
    pub decision_action: DaemonDecisionAction,
    /// Whether this request is blocked by a worker or action-class quarantine.
    pub quarantined: bool,
    /// Exact reason when quarantined or refused.
    pub reason: String,
    /// Whether corpus recording is active.
    pub record_corpus: bool,
    /// Whether shadow action-key computation is active.
    pub compute_shadow_key: bool,
    /// Whether shadow execution is active.
    pub execute_shadow: bool,
    /// Whether cache serving is authorized for this request's action class & crate.
    pub serve_cache: bool,
    /// Whether this request routes through the low-risk canary lane.
    pub route_canary_lane: bool,
    /// Whether remote control-plane shadow is active.
    pub remote_control_shadow: bool,
    /// Whether native ATP control sessions are enabled.
    pub native_atp_control_enabled: bool,
    /// Whether native ATP data transfers are enabled.
    pub native_atp_data_enabled: bool,
    /// Whether bounded speculation is allowed.
    pub speculation_allowed: bool,
    /// Whether cached test execution is allowed.
    pub tests_cache_allowed: bool,
    /// Whether lineage-verified incremental snapshots are allowed.
    pub incremental_snapshots_allowed: bool,
    /// Whether silent local fallback is refused when no remote worker is available.
    pub require_remote_execution: bool,
}

/// Evaluate the persisted [`FleetRolloutConfig`] into an actionable live daemon decision for all 14 modes.
#[must_use]
pub fn evaluate_daemon_routing(
    config: &FleetRolloutConfig,
    ctx: &DaemonRoutingContext<'_>,
) -> DaemonModeDecision {
    let effective_mode = config.active.mode_matrix.resolve(
        ctx.repo,
        ctx.action_class,
        ctx.worker_id,
        ctx.trust_tier,
    );

    // 1. Check worker quarantine and targeted action-class quarantine first (unaffected cohorts
    //    stay completely untouched because workload-scoped holds match only `affected_workload`).
    if config
        .active
        .quarantined_worker_ids
        .contains(&ctx.worker_id)
    {
        return quarantined_decision(
            effective_mode,
            config.revision,
            format!("worker {} is quarantined", ctx.worker_id),
        );
    }
    if let Some(hold) = config.active.quarantined_action_classes.iter().find(|q| {
        q.action_class == ctx.action_class
            && q.affected_workload.as_deref().is_none_or(|w| w == ctx.repo)
    }) {
        return quarantined_decision(
            effective_mode,
            config.revision,
            format!(
                "action class `{}` quarantined: {}",
                action_class_token(hold.action_class),
                hold.reason
            ),
        );
    }

    let is_dependency = ctx.action_class == ActionClass::RustcDependencyCompile;
    let is_test_action = matches!(
        ctx.action_class,
        ActionClass::NextestTestCase
            | ActionClass::TestBinaryBatch
            | ActionClass::DoctestCompile
            | ActionClass::DoctestRun
    );
    let is_selected_workspace = ctx.action_class == ActionClass::RustcWorkspaceCompile
        && ctx.crate_name.is_some_and(|name| {
            config
                .active
                .selected_workspace_crates
                .iter()
                .any(|selected| selected == name)
        });
    let route_canary_lane = is_dependency
        && config.active.canary_worker_ids.contains(&ctx.worker_id)
        && !config
            .active
            .quarantined_worker_ids
            .contains(&ctx.worker_id);

    let mut d = DaemonModeDecision {
        effective_mode,
        config_revision: config.revision,
        decision_action: DaemonDecisionAction::PassThroughStock,
        quarantined: false,
        reason: format!("mode={}", effective_mode.as_str()),
        record_corpus: false,
        compute_shadow_key: false,
        execute_shadow: false,
        serve_cache: false,
        route_canary_lane,
        remote_control_shadow: false,
        native_atp_control_enabled: false,
        native_atp_data_enabled: false,
        speculation_allowed: false,
        tests_cache_allowed: false,
        incremental_snapshots_allowed: false,
        require_remote_execution: false,
    };

    match effective_mode {
        RabsFeatureMode::Off => {
            d.decision_action = DaemonDecisionAction::PassThroughStock;
            d.route_canary_lane = false;
        }
        RabsFeatureMode::RecordOnly => {
            d.record_corpus = true;
            d.decision_action = DaemonDecisionAction::RecordOnly;
        }
        RabsFeatureMode::ShadowKey => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            d.decision_action = DaemonDecisionAction::ShadowOnly;
        }
        RabsFeatureMode::ShadowExecute => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            d.execute_shadow = true;
            d.decision_action = DaemonDecisionAction::ShadowOnly;
        }
        RabsFeatureMode::ServeDependencies => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            if is_dependency {
                d.serve_cache = true;
                d.decision_action = DaemonDecisionAction::ServeOrExecute;
            } else {
                d.decision_action = DaemonDecisionAction::ShadowOnly;
                d.reason = format!(
                    "mode=serve-dependencies keeps `{}` in shadow",
                    action_class_token(ctx.action_class)
                );
            }
        }
        RabsFeatureMode::ServeSelectedWorkspace => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            if is_dependency || is_selected_workspace {
                d.serve_cache = true;
                d.decision_action = DaemonDecisionAction::ServeOrExecute;
            } else {
                d.decision_action = DaemonDecisionAction::ShadowOnly;
                d.reason = format!(
                    "mode=serve-selected-workspace keeps crate {:?} (`{}`) in shadow",
                    ctx.crate_name,
                    action_class_token(ctx.action_class)
                );
            }
        }
        RabsFeatureMode::ServeAllEligible => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            if !is_test_action
                && ctx.action_class != ActionClass::ToolchainProbe
                && ctx.action_class != ActionClass::WorkerProbe
            {
                d.serve_cache = true;
                d.decision_action = DaemonDecisionAction::ServeOrExecute;
            } else {
                d.decision_action = DaemonDecisionAction::ShadowOnly;
            }
        }
        RabsFeatureMode::RemoteControlShadow => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            d.remote_control_shadow = true;
            d.decision_action = DaemonDecisionAction::ShadowOnly;
        }
        RabsFeatureMode::NativeAtpControl => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            d.native_atp_control_enabled = true;
            d.serve_cache = !is_test_action;
            d.decision_action = if d.serve_cache {
                DaemonDecisionAction::ServeOrExecute
            } else {
                DaemonDecisionAction::ShadowOnly
            };
        }
        RabsFeatureMode::NativeAtpData => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            d.native_atp_control_enabled = true;
            d.native_atp_data_enabled = true;
            d.serve_cache = !is_test_action;
            d.decision_action = if d.serve_cache {
                DaemonDecisionAction::ServeOrExecute
            } else {
                DaemonDecisionAction::ShadowOnly
            };
        }
        RabsFeatureMode::SpeculationEnabled => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            d.speculation_allowed = true;
            d.serve_cache = !is_test_action;
            d.decision_action = if d.serve_cache {
                DaemonDecisionAction::ServeOrExecute
            } else {
                DaemonDecisionAction::ShadowOnly
            };
        }
        RabsFeatureMode::TestsEnabled => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            d.tests_cache_allowed = true;
            d.serve_cache = true;
            d.decision_action = DaemonDecisionAction::ServeOrExecute;
        }
        RabsFeatureMode::IncrementalSnapshotsEnabled => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            d.incremental_snapshots_allowed = true;
            d.serve_cache = !is_test_action;
            d.decision_action = if d.serve_cache {
                DaemonDecisionAction::ServeOrExecute
            } else {
                DaemonDecisionAction::ShadowOnly
            };
        }
        RabsFeatureMode::RequireRemote => {
            d.record_corpus = true;
            d.compute_shadow_key = true;
            d.require_remote_execution = true;
            if ctx.remote_worker_available {
                d.serve_cache = !is_test_action;
                d.decision_action = DaemonDecisionAction::ServeOrExecute;
            } else {
                d.serve_cache = false;
                d.decision_action = DaemonDecisionAction::RefuseRemoteRequired;
                d.reason =
                    "mode=require-remote refused: no eligible remote worker available".to_owned();
            }
        }
    }

    d
}

const fn quarantined_decision(
    effective_mode: RabsFeatureMode,
    config_revision: u64,
    reason: String,
) -> DaemonModeDecision {
    DaemonModeDecision {
        effective_mode,
        config_revision,
        decision_action: DaemonDecisionAction::PassThroughStock,
        quarantined: true,
        reason,
        record_corpus: false,
        compute_shadow_key: false,
        execute_shadow: false,
        serve_cache: false,
        route_canary_lane: false,
        remote_control_shadow: false,
        native_atp_control_enabled: false,
        native_atp_data_enabled: false,
        speculation_allowed: false,
        tests_cache_allowed: false,
        incremental_snapshots_allowed: false,
        require_remote_execution: false,
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn encode_overrides(out: &mut String, overrides: &[(FeatureModeScope, RabsFeatureMode)]) {
    out.push('[');
    for (idx, (scope, mode)) in overrides.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"scope\":");
        push_json_str(out, &scope.to_token());
        out.push_str(",\"mode\":");
        push_json_str(out, mode.as_str());
        out.push('}');
    }
    out.push(']');
}

fn encode_u64_vec(out: &mut String, items: &[u64]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{item}");
    }
    out.push(']');
}

fn encode_snapshot(out: &mut String, snap: &FleetRolloutSnapshot) {
    out.push_str("{\"default_mode\":");
    push_json_str(out, snap.mode_matrix.default_mode.as_str());
    out.push_str(",\"prior_default_mode\":");
    push_json_str(out, snap.mode_matrix.prior_default_mode.as_str());
    out.push_str(",\"overrides\":");
    encode_overrides(out, &snap.mode_matrix.overrides);
    out.push_str(",\"prior_overrides\":");
    encode_overrides(out, &snap.mode_matrix.prior_overrides);
    let _ = write!(
        out,
        ",\"canary_coordinator_id\":{},\"canary_worker_ids\":",
        snap.canary_coordinator_id
    );
    encode_u64_vec(out, &snap.canary_worker_ids);
    out.push_str(",\"quarantined_worker_ids\":");
    encode_u64_vec(out, &snap.quarantined_worker_ids);
    out.push_str(",\"quarantined_action_classes\":[");
    for (idx, q) in snap.quarantined_action_classes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"action_class\":");
        push_json_str(out, action_class_token(q.action_class));
        out.push_str(",\"reason\":");
        push_json_str(out, &q.reason);
        let _ = write!(
            out,
            ",\"incident_revision\":{},\"affected_workload\":",
            q.incident_revision
        );
        match &q.affected_workload {
            Some(w) => push_json_str(out, w),
            None => out.push_str("null"),
        }
        out.push('}');
    }
    let _ = write!(
        out,
        "],\"max_latency_ratio_permille\":{},\"min_required_samples\":{},\"selected_workspace_crates\":[",
        snap.max_latency_ratio_permille, snap.min_required_samples
    );
    for (idx, crate_name) in snap.selected_workspace_crates.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, crate_name);
    }
    let _ = write!(
        out,
        "],\"allow_live_fleet_promotion\":{}}}",
        snap.allow_live_fleet_promotion
    );
}

fn decode_mode_field(obj: &JsonVal, key: &str) -> Result<RabsFeatureMode, RolloutConfigError> {
    let tok = obj
        .get(key)
        .and_then(JsonVal::as_str)
        .ok_or_else(|| RolloutConfigError::Malformed(format!("missing string field `{key}`")))?;
    RabsFeatureMode::from_token(tok)
        .ok_or_else(|| RolloutConfigError::Malformed(format!("unknown feature mode `{tok}`")))
}

fn decode_overrides(
    obj: &JsonVal,
    key: &str,
) -> Result<Vec<(FeatureModeScope, RabsFeatureMode)>, RolloutConfigError> {
    let arr = obj
        .get(key)
        .and_then(JsonVal::as_array)
        .ok_or_else(|| RolloutConfigError::Malformed(format!("missing array `{key}`")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let scope_tok = item
            .get("scope")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| RolloutConfigError::Malformed("override missing scope".to_owned()))?;
        let scope =
            FeatureModeScope::parse_token(scope_tok).map_err(RolloutConfigError::Malformed)?;
        let mode = decode_mode_field(item, "mode")?;
        out.push((scope, mode));
    }
    Ok(out)
}

fn decode_u64_vec(obj: &JsonVal, key: &str) -> Result<Vec<u64>, RolloutConfigError> {
    let arr = obj
        .get(key)
        .and_then(JsonVal::as_array)
        .ok_or_else(|| RolloutConfigError::Malformed(format!("missing array `{key}`")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let v = item
            .as_u64()
            .ok_or_else(|| RolloutConfigError::Malformed(format!("non-u64 entry in `{key}`")))?;
        out.push(v);
    }
    Ok(out)
}

fn decode_snapshot(val: &JsonVal) -> Result<FleetRolloutSnapshot, RolloutConfigError> {
    let default_mode = decode_mode_field(val, "default_mode")?;
    let prior_default_mode = decode_mode_field(val, "prior_default_mode")?;
    let overrides = decode_overrides(val, "overrides")?;
    let prior_overrides = decode_overrides(val, "prior_overrides")?;
    let canary_coordinator_id = val
        .get("canary_coordinator_id")
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| RolloutConfigError::Malformed("missing canary_coordinator_id".to_owned()))?;
    let canary_worker_ids = decode_u64_vec(val, "canary_worker_ids")?;
    let quarantined_worker_ids = decode_u64_vec(val, "quarantined_worker_ids")?;

    let q_arr = val
        .get("quarantined_action_classes")
        .and_then(JsonVal::as_array)
        .ok_or_else(|| {
            RolloutConfigError::Malformed("missing quarantined_action_classes".to_owned())
        })?;
    let mut quarantined_action_classes = Vec::with_capacity(q_arr.len());
    for item in q_arr {
        let class_tok = item
            .get("action_class")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| {
                RolloutConfigError::Malformed("quarantine entry missing action_class".to_owned())
            })?;
        let action_class = parse_action_class_token(class_tok).ok_or_else(|| {
            RolloutConfigError::Malformed(format!("unknown quarantined action_class `{class_tok}`"))
        })?;
        let reason = item
            .get("reason")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| {
                RolloutConfigError::Malformed("quarantine entry missing reason".to_owned())
            })?
            .to_owned();
        let incident_revision = item
            .get("incident_revision")
            .and_then(JsonVal::as_u64)
            .ok_or_else(|| {
                RolloutConfigError::Malformed(
                    "quarantine entry missing incident_revision".to_owned(),
                )
            })?;
        let affected_workload = match item.get("affected_workload") {
            None | Some(JsonVal::Null) => None,
            Some(w) => Some(
                w.as_str()
                    .ok_or_else(|| {
                        RolloutConfigError::Malformed(
                            "quarantine affected_workload must be string".to_owned(),
                        )
                    })?
                    .to_owned(),
            ),
        };
        quarantined_action_classes.push(ActionClassQuarantine {
            action_class,
            reason,
            incident_revision,
            affected_workload,
        });
    }

    let max_permille_u64 = val
        .get("max_latency_ratio_permille")
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| {
            RolloutConfigError::Malformed("missing max_latency_ratio_permille".to_owned())
        })?;
    let max_latency_ratio_permille = u32::try_from(max_permille_u64).map_err(|_| {
        RolloutConfigError::Malformed("max_latency_ratio_permille overflow".to_owned())
    })?;
    if max_latency_ratio_permille == 0 {
        return Err(RolloutConfigError::Malformed(
            "max_latency_ratio_permille must be >= 1".to_owned(),
        ));
    }

    let min_req_u64 = val
        .get("min_required_samples")
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| RolloutConfigError::Malformed("missing min_required_samples".to_owned()))?;
    let min_required_samples = usize::try_from(min_req_u64)
        .map_err(|_| RolloutConfigError::Malformed("min_required_samples overflow".to_owned()))?;
    if min_required_samples == 0 {
        return Err(RolloutConfigError::Malformed(
            "min_required_samples must be >= 1".to_owned(),
        ));
    }

    let crates_arr = val
        .get("selected_workspace_crates")
        .and_then(JsonVal::as_array)
        .ok_or_else(|| {
            RolloutConfigError::Malformed("missing selected_workspace_crates".to_owned())
        })?;
    let mut selected_workspace_crates = Vec::with_capacity(crates_arr.len());
    for item in crates_arr {
        let name = item.as_str().ok_or_else(|| {
            RolloutConfigError::Malformed(
                "selected_workspace_crates entry must be string".to_owned(),
            )
        })?;
        selected_workspace_crates.push(name.to_owned());
    }

    let allow_live_fleet_promotion = val
        .get("allow_live_fleet_promotion")
        .and_then(JsonVal::as_bool)
        .ok_or_else(|| {
            RolloutConfigError::Malformed("missing bool allow_live_fleet_promotion".to_owned())
        })?;

    Ok(FleetRolloutSnapshot {
        mode_matrix: ScopedFeatureModeMatrix {
            default_mode,
            prior_default_mode,
            overrides,
            prior_overrides,
        },
        canary_coordinator_id,
        canary_worker_ids,
        quarantined_worker_ids,
        quarantined_action_classes,
        max_latency_ratio_permille,
        min_required_samples,
        selected_workspace_crates,
        allow_live_fleet_promotion,
    })
}

fn decode_drain_receipt(val: &JsonVal) -> Result<RolloutDrainReceipt, RolloutConfigError> {
    let drained = val
        .get("in_flight_drained")
        .and_then(JsonVal::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| {
            RolloutConfigError::Malformed("drain missing in_flight_drained".to_owned())
        })?;
    let remaining = val
        .get("in_flight_remaining")
        .and_then(JsonVal::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| {
            RolloutConfigError::Malformed("drain missing in_flight_remaining".to_owned())
        })?;
    let drain_confirmed = val
        .get("drain_confirmed")
        .and_then(JsonVal::as_bool)
        .ok_or_else(|| RolloutConfigError::Malformed("drain missing drain_confirmed".to_owned()))?;
    let ownership_preserved = val
        .get("ownership_preserved")
        .and_then(JsonVal::as_bool)
        .ok_or_else(|| {
            RolloutConfigError::Malformed("drain missing ownership_preserved".to_owned())
        })?;
    let duplicate_work_detected = val
        .get("duplicate_work_detected")
        .and_then(JsonVal::as_bool)
        .ok_or_else(|| {
            RolloutConfigError::Malformed("drain missing duplicate_work_detected".to_owned())
        })?;
    Ok(RolloutDrainReceipt {
        in_flight_drained: drained,
        in_flight_remaining: remaining,
        drain_confirmed,
        ownership_preserved,
        duplicate_work_detected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat_doctor::{NodeReport, diagnose};

    /// Hello at application version `v` (N-1 floor), transport 2.
    fn hello(v: u32) -> VersionHello {
        VersionHello {
            transport: VersionRange {
                minimum_compatible: 1,
                current: 2,
            },
            application: VersionRange {
                minimum_compatible: v.saturating_sub(1).max(1),
                current: v,
            },
        }
    }

    fn node(node_id: u64, app: u32) -> NodeReport {
        NodeReport {
            node_id,
            hello: hello(app),
            schema_fingerprint: 0xFEED,
            wrapper_contract: 4,
        }
    }

    #[test]
    fn the_upgrade_matrix_is_green_through_every_intermediate_state() {
        // THE acceptance matrix: coordinator/edge/worker at every
        // N/N-1 combination of application v5/v6 — all nine
        // intermediate fleet states negotiate and diagnose healthy;
        // any node at N-2 (v4) refuses or flags.
        for coordinator_v in [5, 6] {
            for edge_v in [5, 6] {
                for worker_v in [5, 6] {
                    let coordinator = node(0, coordinator_v);
                    let fleet = [node(1, edge_v), node(2, worker_v)];
                    let report = diagnose(&coordinator, &fleet);
                    assert!(
                        report.healthy(),
                        "N/N-1 state ({coordinator_v},{edge_v},{worker_v}) must be green: \
                         {:?}",
                        report.findings
                    );
                }
            }
        }
        // N-2 in the mix: the doctor flags it (matrix edge).
        let report = diagnose(&node(0, 6), &[node(1, 4)]);
        assert!(!report.healthy(), "v6 coordinator + v4 node is not green");
    }

    #[test]
    fn incompatible_worker_replacement_requires_drain() {
        // Old worker speaks 4..=5; the replacement dropped v5 support
        // entirely (7..=8): in-flight clients would strand.
        let old = hello(5);
        let incompatible = VersionHello {
            transport: old.transport,
            application: VersionRange {
                minimum_compatible: 7,
                current: 8,
            },
        };
        assert_eq!(
            admit_replacement(&old, &incompatible, 12),
            Err(UpgradeRefusal::DrainRequired { in_flight: 12 })
        );
        // Drained: replacement admissible.
        assert_eq!(
            admit_replacement(&old, &incompatible, 0),
            Ok(Replacement::ReplaceAfterDrain)
        );
        // A compatible N/N-1 replacement goes live with jobs in
        // flight — live wrappers survive the upgrade.
        assert_eq!(
            admit_replacement(&hello(5), &hello(6), 12),
            Ok(Replacement::LiveReplace)
        );
    }

    #[test]
    fn rollback_stops_at_the_compatibility_floor() {
        let coordinator = VersionRange {
            minimum_compatible: 5,
            current: 6,
        };
        assert_eq!(admit_rollback(5, coordinator), Ok(5), "N-1 rollback fine");
        assert_eq!(
            admit_rollback(4, coordinator),
            Err(UpgradeRefusal::RollbackPastCompatibilityFloor {
                target: 4,
                floor: 5
            })
        );
    }

    #[test]
    fn migrations_require_backup_and_clean_differential() {
        assert_eq!(
            admit_migration(false, true),
            Err(UpgradeRefusal::MigrationBackupMissing)
        );
        assert_eq!(
            admit_migration(true, false),
            Err(UpgradeRefusal::MigrationDifferentialNotClean)
        );
        assert_eq!(admit_migration(true, true), Ok(()));
    }

    #[test]
    fn canaries_promote_only_clean_and_sufficient() {
        assert_eq!(
            canary_verdict(&[true, true, true], 3),
            CanaryDecision::Promote
        );
        // One failure rolls back regardless of successes.
        assert_eq!(
            canary_verdict(&[true, true, true, false], 3),
            CanaryDecision::RollBack
        );
        // Too few canaries is not promotion.
        assert_eq!(canary_verdict(&[true, true], 3), CanaryDecision::RollBack);
        assert_eq!(canary_verdict(&[], 1), CanaryDecision::RollBack);
    }

    #[test]
    fn key_and_projection_epochs_are_separate_from_upgrades() {
        // Structural: NO type in the upgrade path carries an epoch —
        // NodeReport's exhaustive destructure proves an application
        // upgrade has no epoch field to touch. Epochs move only by
        // explicit F002 bumps in the descriptor.
        let NodeReport {
            node_id: _,
            hello: _,
            schema_fingerprint: _,
            wrapper_contract: _,
        } = node(1, 6); // a new field lands here for review first
    }

    #[test]
    fn r012_canary_orchestration_feature_modes_and_one_command_rollback_rehearsed() {
        assert_eq!(ALL_FEATURE_MODES.len(), 14);
        for mode in ALL_FEATURE_MODES {
            assert_eq!(RabsFeatureMode::from_token(mode.as_str()), Some(mode));
        }

        let mut matrix = ScopedFeatureModeMatrix {
            default_mode: RabsFeatureMode::ShadowExecute,
            prior_default_mode: RabsFeatureMode::ShadowKey,
            overrides: Vec::new(),
            prior_overrides: Vec::new(),
        };
        matrix.set_scoped_override(
            FeatureModeScope::Repo("repo-alpha".to_owned()),
            RabsFeatureMode::ServeDependencies,
        );
        matrix.set_scoped_override(
            FeatureModeScope::ActionClass(ActionClass::RustcWorkspaceCompile),
            RabsFeatureMode::ServeSelectedWorkspace,
        );
        matrix.set_scoped_override(
            FeatureModeScope::TrustTier(TrustEvidenceTier::ReproducibleCrossWorker),
            RabsFeatureMode::ServeAllEligible,
        );
        matrix.set_scoped_override(FeatureModeScope::Worker(99), RabsFeatureMode::RecordOnly);

        // Specificity order: Worker -> TrustTier -> ActionClass -> Repo -> default.
        assert_eq!(
            matrix.resolve(
                "repo-alpha",
                ActionClass::RustcWorkspaceCompile,
                99,
                TrustEvidenceTier::ReproducibleCrossWorker,
            ),
            RabsFeatureMode::RecordOnly
        );
        assert_eq!(
            matrix.resolve(
                "repo-alpha",
                ActionClass::RustcWorkspaceCompile,
                10,
                TrustEvidenceTier::ReproducibleCrossWorker,
            ),
            RabsFeatureMode::ServeAllEligible
        );
        assert_eq!(
            matrix.resolve(
                "repo-alpha",
                ActionClass::RustcWorkspaceCompile,
                10,
                TrustEvidenceTier::ShadowMatched,
            ),
            RabsFeatureMode::ServeSelectedWorkspace
        );
        assert_eq!(
            matrix.resolve(
                "repo-alpha",
                ActionClass::RustcDependencyCompile,
                10,
                TrustEvidenceTier::ShadowMatched,
            ),
            RabsFeatureMode::ServeDependencies
        );

        let mut orchestrator = CanaryOrchestrator {
            canary_coordinator_id: 1,
            canary_worker_ids: vec![101, 102],
            quarantined_worker_ids: Vec::new(),
            max_latency_ratio_permille: 1_050,
            min_required_samples: 2,
            mode_matrix: matrix,
        };

        // Low-risk dependency compiles on canary workers route first; workspace compiles do not.
        assert!(orchestrator.should_route_to_canary(ActionClass::RustcDependencyCompile, 101));
        assert!(!orchestrator.should_route_to_canary(ActionClass::RustcWorkspaceCompile, 101));
        assert!(!orchestrator.should_route_to_canary(ActionClass::RustcDependencyCompile, 202));

        // Clean canary samples promote to ServeDependencies.
        let clean_samples = [
            CanaryComparisonSample {
                action_class: ActionClass::RustcDependencyCompile,
                baseline_rch_latency_ms: 400,
                canary_rabs_latency_ms: 360,
                correctness_matched: true,
                cleanup_incident: false,
                corruption_incident: false,
                identity_incident: false,
                divergence_incident: false,
            },
            CanaryComparisonSample {
                action_class: ActionClass::RustcDependencyCompile,
                baseline_rch_latency_ms: 500,
                canary_rabs_latency_ms: 450,
                correctness_matched: true,
                cleanup_incident: false,
                corruption_incident: false,
                identity_incident: false,
                divergence_incident: false,
            },
        ];
        assert_eq!(
            orchestrator
                .evaluate_and_orchestrate(&clean_samples, RabsFeatureMode::ServeDependencies),
            CanaryOrchestrationOutcome::Promoted {
                promoted_to: RabsFeatureMode::ServeDependencies,
                samples_evaluated: 2,
            }
        );
        assert_eq!(
            orchestrator.mode_matrix.default_mode,
            RabsFeatureMode::ServeDependencies
        );

        // Next canary wave encounters a divergence incident -> immediate quarantine + one-command rollback.
        let divergence_samples = [CanaryComparisonSample {
            action_class: ActionClass::RustcDependencyCompile,
            baseline_rch_latency_ms: 400,
            canary_rabs_latency_ms: 350,
            correctness_matched: false,
            cleanup_incident: false,
            corruption_incident: false,
            identity_incident: false,
            divergence_incident: true,
        }];
        assert_eq!(
            orchestrator
                .evaluate_and_orchestrate(&divergence_samples, RabsFeatureMode::ServeAllEligible,),
            CanaryOrchestrationOutcome::QuarantinedAndRolledBack {
                trigger: CanaryIncidentTrigger::DivergenceIncident,
                restored_mode: RabsFeatureMode::ShadowExecute,
                quarantined_workers: vec![101, 102],
            }
        );
        assert_eq!(
            orchestrator.mode_matrix.default_mode,
            RabsFeatureMode::ShadowExecute
        );
        // Quarantined canary workers are no longer routed canary work.
        assert!(!orchestrator.should_route_to_canary(ActionClass::RustcDependencyCompile, 101));
    }

    #[test]
    fn r012_persisted_config_all_14_modes_cohort_matching_quarantine_and_idempotency() {
        let mut cfg = FleetRolloutConfig::default();
        assert_eq!(cfg.schema_version, FLEET_ROLLOUT_CONFIG_SCHEMA_VERSION);
        assert_eq!(cfg.revision, 1);

        // Configure canary cohort & selected workspace crates idempotently.
        let r1 = cfg
            .configure_canary(
                1,
                vec![7],
                2,
                1_050,
                vec!["core-crate".to_owned()],
                Some("op-cfg-1"),
                Some(1),
            )
            .unwrap();
        assert_eq!(r1, RolloutApplyResult::Applied { revision: 2 });
        let r1_dup = cfg
            .configure_canary(
                1,
                vec![7],
                2,
                1_050,
                vec!["core-crate".to_owned()],
                Some("op-cfg-1"),
                Some(1),
            )
            .unwrap();
        assert_eq!(r1_dup, RolloutApplyResult::IdempotentReplay { revision: 2 });
        assert_eq!(cfg.revision, 2);

        // Stale revision fails closed.
        assert!(matches!(
            cfg.apply_mode_change(None, RabsFeatureMode::ShadowKey, Some("op-stale"), Some(1)),
            Err(RolloutConfigError::RevisionConflict {
                expected: 1,
                actual: 2
            })
        ));

        // Verify ALL 14 modes produce concrete, distinct daemon decisions.
        for mode in ALL_FEATURE_MODES {
            let mut probe_cfg = cfg.clone();
            probe_cfg
                .apply_mode_change(None, mode, None, None)
                .expect("apply mode");
            let dep_ctx = DaemonRoutingContext {
                repo: "repo-a",
                action_class: ActionClass::RustcDependencyCompile,
                worker_id: 7,
                trust_tier: TrustEvidenceTier::ReproducibleCrossWorker,
                crate_name: Some("serde"),
                remote_worker_available: false,
            };
            let ws_selected_ctx = DaemonRoutingContext {
                repo: "repo-a",
                action_class: ActionClass::RustcWorkspaceCompile,
                worker_id: 7,
                trust_tier: TrustEvidenceTier::ReproducibleCrossWorker,
                crate_name: Some("core-crate"),
                remote_worker_available: true,
            };
            let ws_unselected_ctx = DaemonRoutingContext {
                crate_name: Some("other-crate"),
                ..ws_selected_ctx.clone()
            };
            let test_ctx = DaemonRoutingContext {
                action_class: ActionClass::NextestTestCase,
                ..ws_selected_ctx.clone()
            };

            let dep_dec = evaluate_daemon_routing(&probe_cfg, &dep_ctx);
            assert_eq!(dep_dec.effective_mode, mode);
            match mode {
                RabsFeatureMode::Off => {
                    assert_eq!(
                        dep_dec.decision_action,
                        DaemonDecisionAction::PassThroughStock
                    );
                    assert!(!dep_dec.serve_cache);
                }
                RabsFeatureMode::RecordOnly => {
                    assert_eq!(dep_dec.decision_action, DaemonDecisionAction::RecordOnly);
                    assert!(dep_dec.record_corpus && !dep_dec.compute_shadow_key);
                }
                RabsFeatureMode::ShadowKey => {
                    assert_eq!(dep_dec.decision_action, DaemonDecisionAction::ShadowOnly);
                    assert!(dep_dec.compute_shadow_key && !dep_dec.execute_shadow);
                }
                RabsFeatureMode::ShadowExecute => {
                    assert_eq!(dep_dec.decision_action, DaemonDecisionAction::ShadowOnly);
                    assert!(dep_dec.execute_shadow && !dep_dec.serve_cache);
                }
                RabsFeatureMode::ServeDependencies => {
                    assert_eq!(
                        dep_dec.decision_action,
                        DaemonDecisionAction::ServeOrExecute
                    );
                    assert!(dep_dec.serve_cache && dep_dec.route_canary_lane);
                    assert_eq!(
                        evaluate_daemon_routing(&probe_cfg, &ws_selected_ctx).decision_action,
                        DaemonDecisionAction::ShadowOnly
                    );
                }
                RabsFeatureMode::ServeSelectedWorkspace => {
                    assert_eq!(
                        evaluate_daemon_routing(&probe_cfg, &ws_selected_ctx).decision_action,
                        DaemonDecisionAction::ServeOrExecute
                    );
                    assert_eq!(
                        evaluate_daemon_routing(&probe_cfg, &ws_unselected_ctx).decision_action,
                        DaemonDecisionAction::ShadowOnly
                    );
                }
                RabsFeatureMode::ServeAllEligible => {
                    assert_eq!(
                        evaluate_daemon_routing(&probe_cfg, &ws_unselected_ctx).decision_action,
                        DaemonDecisionAction::ServeOrExecute
                    );
                }
                RabsFeatureMode::RemoteControlShadow => {
                    assert!(dep_dec.remote_control_shadow && !dep_dec.serve_cache);
                }
                RabsFeatureMode::NativeAtpControl => {
                    assert!(dep_dec.native_atp_control_enabled && !dep_dec.native_atp_data_enabled);
                }
                RabsFeatureMode::NativeAtpData => {
                    assert!(dep_dec.native_atp_control_enabled && dep_dec.native_atp_data_enabled);
                }
                RabsFeatureMode::SpeculationEnabled => {
                    assert!(dep_dec.speculation_allowed);
                }
                RabsFeatureMode::TestsEnabled => {
                    let td = evaluate_daemon_routing(&probe_cfg, &test_ctx);
                    assert!(td.tests_cache_allowed && td.serve_cache);
                }
                RabsFeatureMode::IncrementalSnapshotsEnabled => {
                    assert!(dep_dec.incremental_snapshots_allowed);
                }
                RabsFeatureMode::RequireRemote => {
                    assert_eq!(
                        dep_dec.decision_action,
                        DaemonDecisionAction::RefuseRemoteRequired
                    );
                    assert_eq!(
                        evaluate_daemon_routing(&probe_cfg, &ws_selected_ctx).decision_action,
                        DaemonDecisionAction::ServeOrExecute
                    );
                }
            }
        }

        // Set unaffected cohort B to ServeDependencies before isolated cohort A canary evaluation.
        cfg.apply_mode_change(
            Some(FeatureModeScope::Repo("cohort-b".to_owned())),
            RabsFeatureMode::ServeDependencies,
            Some("op-cohort-b"),
            None,
        )
        .unwrap();

        let cohort_a = CanaryCohortSpec {
            workload: "cohort-a".to_owned(),
            build_id: "rabs-2.1.43+test".to_owned(),
            worker_id: 7,
            trust_tier: TrustEvidenceTier::ReproducibleCrossWorker,
            action_class: ActionClass::RustcDependencyCompile,
            window_start_unix_secs: 1_000,
            window_end_unix_secs: 2_000,
        };
        let make_sample = |base: Option<u64>, can: Option<u64>, outcome: CanarySampleOutcome| {
            MatchedCanarySample {
                cohort: cohort_a.clone(),
                sample_timestamp_unix_secs: 1_500,
                baseline_rch_latency_ms: base,
                canary_rabs_latency_ms: can,
                outcome,
                coverage_complete: true,
                cleanup_incident: false,
                corruption_incident: false,
                identity_incident: false,
                divergence_incident: false,
            }
        };

        // Missing/zero baseline, incomplete coverage, unknown result, mismatched cohort, and
        // live-fleet promotion without opt-in MUST ALL refuse promotion!
        let zero_base = [
            make_sample(Some(0), Some(100), CanarySampleOutcome::Matched),
            make_sample(Some(200), Some(100), CanarySampleOutcome::Matched),
        ];
        assert!(matches!(
            cfg.evaluate_matched_canary(
                &cohort_a,
                &zero_base,
                RabsFeatureMode::ServeDependencies,
                Some(FeatureModeScope::Repo("cohort-a".to_owned())),
                false,
                None,
                None,
                None
            )
            .unwrap(),
            MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::MissingOrZeroBaseline,
                ..
            }
        ));

        let unknown = [
            make_sample(Some(200), Some(150), CanarySampleOutcome::Unknown),
            make_sample(Some(200), Some(150), CanarySampleOutcome::Matched),
        ];
        assert!(matches!(
            cfg.evaluate_matched_canary(
                &cohort_a,
                &unknown,
                RabsFeatureMode::ServeDependencies,
                Some(FeatureModeScope::Repo("cohort-a".to_owned())),
                false,
                None,
                None,
                None
            )
            .unwrap(),
            MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::UnknownResult,
                ..
            }
        ));

        let mut incomplete = make_sample(Some(200), Some(150), CanarySampleOutcome::Matched);
        incomplete.coverage_complete = false;
        assert!(matches!(
            cfg.evaluate_matched_canary(
                &cohort_a,
                &[
                    incomplete,
                    make_sample(Some(200), Some(150), CanarySampleOutcome::Matched)
                ],
                RabsFeatureMode::ServeDependencies,
                Some(FeatureModeScope::Repo("cohort-a".to_owned())),
                false,
                None,
                None,
                None
            )
            .unwrap(),
            MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::IncompleteCoverage,
                ..
            }
        ));

        let mut out_of_window = make_sample(Some(200), Some(150), CanarySampleOutcome::Matched);
        out_of_window.sample_timestamp_unix_secs = 2_500;
        assert!(matches!(
            cfg.evaluate_matched_canary(
                &cohort_a,
                &[
                    out_of_window,
                    make_sample(Some(200), Some(150), CanarySampleOutcome::Matched)
                ],
                RabsFeatureMode::ServeDependencies,
                Some(FeatureModeScope::Repo("cohort-a".to_owned())),
                false,
                None,
                None,
                None
            )
            .unwrap(),
            MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::MismatchedCohort { .. },
                ..
            }
        ));

        let clean = [
            make_sample(Some(200), Some(180), CanarySampleOutcome::Matched),
            make_sample(Some(200), Some(190), CanarySampleOutcome::Matched),
        ];
        // Fleet-wide live promotion refused without opt-in!
        assert!(matches!(
            cfg.evaluate_matched_canary(
                &cohort_a,
                &clean,
                RabsFeatureMode::ServeDependencies,
                None,
                false,
                None,
                None,
                None
            )
            .unwrap(),
            MatchedCanaryOutcome::Refused {
                reason: CanaryEvaluationRefusal::LiveFleetPromotionBlocked,
                ..
            }
        ));

        // Isolated cohort A promotion succeeds.
        assert!(matches!(
            cfg.evaluate_matched_canary(
                &cohort_a,
                &clean,
                RabsFeatureMode::ServeDependencies,
                Some(FeatureModeScope::Repo("cohort-a".to_owned())),
                false,
                None,
                Some("op-promote-a"),
                None
            )
            .unwrap(),
            MatchedCanaryOutcome::Promoted {
                promoted_to: RabsFeatureMode::ServeDependencies,
                ..
            }
        ));

        // Divergence on cohort A quarantines cohort A + worker 7 & rolls back, leaving cohort B on worker 8 untouched!
        let mut div = make_sample(Some(200), Some(180), CanarySampleOutcome::Diverged);
        div.divergence_incident = true;
        let clean_drain = RolloutDrainReceipt {
            in_flight_drained: 2,
            in_flight_remaining: 0,
            drain_confirmed: true,
            ownership_preserved: true,
            duplicate_work_detected: false,
        };
        assert!(matches!(
            cfg.evaluate_matched_canary(
                &cohort_a,
                &[div],
                RabsFeatureMode::ServeAllEligible,
                Some(FeatureModeScope::Repo("cohort-a".to_owned())),
                false,
                Some(clean_drain),
                Some("op-div-a"),
                None
            )
            .unwrap(),
            MatchedCanaryOutcome::QuarantinedAndRolledBack {
                trigger: CanaryIncidentTrigger::DivergenceIncident,
                ..
            }
        ));

        let dec_a = evaluate_daemon_routing(
            &cfg,
            &DaemonRoutingContext {
                repo: "cohort-a",
                action_class: ActionClass::RustcDependencyCompile,
                worker_id: 7,
                trust_tier: TrustEvidenceTier::ReproducibleCrossWorker,
                crate_name: Some("serde"),
                remote_worker_available: true,
            },
        );
        assert!(dec_a.quarantined);
        assert_eq!(
            dec_a.decision_action,
            DaemonDecisionAction::PassThroughStock
        );

        let dec_b = evaluate_daemon_routing(
            &cfg,
            &DaemonRoutingContext {
                repo: "cohort-b",
                action_class: ActionClass::RustcDependencyCompile,
                worker_id: 8,
                trust_tier: TrustEvidenceTier::ReproducibleCrossWorker,
                crate_name: Some("serde"),
                remote_worker_available: true,
            },
        );
        assert!(!dec_b.quarantined);
        assert_eq!(dec_b.decision_action, DaemonDecisionAction::ServeOrExecute);

        // Partial rollout & peer loss tracking + JSON round-trip + fail-closed malformed rejection.
        let summary = cfg.record_peer_ack(PeerRolloutAck {
            peer_id: "worker-8".to_owned(),
            applied_revision: cfg.revision,
            status: PeerRolloutStatus::Applied,
            detail: None,
        });
        assert!(summary.fully_converged());
        let degraded = cfg.record_peer_ack(PeerRolloutAck {
            peer_id: "worker-9".to_owned(),
            applied_revision: 1,
            status: PeerRolloutStatus::Lost,
            detail: Some("connection reset".to_owned()),
        });
        assert!(!degraded.fully_converged());
        assert_eq!(degraded.lost_peers, vec!["worker-9".to_owned()]);

        let serialized = cfg.to_json_string();
        let reparsed = FleetRolloutConfig::from_json_str(&serialized).unwrap();
        assert_eq!(reparsed, cfg);

        // Malformed settings fail closed.
        assert!(FleetRolloutConfig::from_json_str("{broken").is_err());
        assert!(matches!(
            FleetRolloutConfig::from_json_str(
                &serialized.replace("\"schema_version\":1", "\"schema_version\":99")
            ),
            Err(RolloutConfigError::UnsupportedSchemaVersion {
                found: 99,
                expected: 1
            })
        ));
        assert!(
            FleetRolloutConfig::from_json_str(
                &serialized.replace("\"serve-dependencies\"", "\"serve-everything-magic\"")
            )
            .is_err()
        );
    }
}
