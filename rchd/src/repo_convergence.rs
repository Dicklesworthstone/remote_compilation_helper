//! Daemon-side RepoConvergence state tracker (`bd-vvmd.3.2`).
//!
//! Tracks per-worker repository convergence from authenticated per-build
//! observations (`POST /repo-convergence/observe`), keyed by `(worker,
//! namespace, closure_key)` with order-independent closure version digests.
//!
//! - Derives each worker's required repo convex hull from actual admitted
//!   project closures without colliding identical package names across projects.
//! - Rejects stale/reordered replies and cross-incarnation (pre-restart)
//!   reports.
//! - Lazily expires observations past `staleness_threshold_secs` on read/write
//!   without spawning a background timer over an empty map, and never promotes
//!   an unknown or expired worker to `Ready`.
//! - Invalidates worker/namespace observations on drift, ownership/topology
//!   changes, worker faults, or operator repair.
//!
//! Actual repository synchronization remains on demand per build inside `rch`
//! (`rch/src/hook/repo_updater.rs` + `rch/src/hook/transfer_orchestration.rs`).
//! The production background [`ConvergenceLoop`] (`bd-vvmd.3.4`) runs bounded,
//! read-only presence/revision probes on recently active canonical bound
//! closures only (skipping busy workers and never authorizing repair or mutating
//! sources), emitting debounced drift alerts and recovery clears to both
//! [`EventBus`] and [`crate::alerts::AlertManager`].

use rch_common::WorkerId;
use rch_common::remediation_config::ReconciliationConfig;
use rch_common::repo_updater_contract::{
    RepoConvergenceObservationRequest, SelectionConvergenceScope, normalize_convergence_repo_path,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::alerts::AlertManager;
use crate::events::EventBus;

// ── Constants ──────────────────────────────────────────────────────────────
//
// bd-28xs5: the reconciliation knobs below are now sourced at runtime from the
// central `RemediationConfig` (`remediation.reconciliation`) and threaded into
// the service via [`RepoConvergenceService::with_reconciliation`]. These
// module consts remain only as the documented default values the tests pin;
// `drift_guard_reconciliation` asserts they still match the central defaults.

/// Maximum convergence attempts per worker before entering Failed state.
#[cfg(test)]
const MAX_CONVERGENCE_ATTEMPTS: u32 = 3;

/// Maximum wall-clock time budget per convergence cycle (seconds).
#[cfg(test)]
const CONVERGENCE_TIME_BUDGET_SECS: u64 = 120;

/// Minimum dwell time in a state before allowing transition (hysteresis, ms).
#[cfg(test)]
const STATE_HYSTERESIS_MS: u64 = 5_000;

/// Maximum retained transition history entries per worker.
#[cfg(test)]
const MAX_TRANSITION_HISTORY: usize = 64;

/// Maximum retained convergence outcomes globally.
#[cfg(test)]
const MAX_OUTCOME_HISTORY: usize = 256;

/// Staleness threshold: if last status check is older than this, mark Stale.
#[cfg(test)]
const STALENESS_THRESHOLD_SECS: u64 = 300;

// ── Drift State ────────────────────────────────────────────────────────────

/// Deterministic drift states for per-worker repo convergence.
///
/// Transitions follow hysteresis rules to avoid flapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConvergenceDriftState {
    /// All required repos are present and fresh on the worker.
    Ready,
    /// Some required repos are missing or stale.
    Drifting,
    /// A sync operation is in progress.
    Converging,
    /// Sync failed after exhausting retry/time budgets.
    Failed,
    /// No convergence status available (timeout, adapter unavailable).
    Stale,
}

impl std::fmt::Display for ConvergenceDriftState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready => write!(f, "ready"),
            Self::Drifting => write!(f, "drifting"),
            Self::Converging => write!(f, "converging"),
            Self::Failed => write!(f, "failed"),
            Self::Stale => write!(f, "stale"),
        }
    }
}

// ── State Transition ───────────────────────────────────────────────────────

/// Record of a drift state transition with reason code and timestamp.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftStateTransition {
    pub from_state: ConvergenceDriftState,
    pub to_state: ConvergenceDriftState,
    pub reason_code: String,
    pub transitioned_at_unix_ms: i64,
}

// ── Per-Worker Convergence State ───────────────────────────────────────────

/// Tracks the convergence posture for a single worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerConvergenceState {
    pub worker_id: String,
    pub current_state: ConvergenceDriftState,
    pub required_repos: Vec<String>,
    pub synced_repos: Vec<String>,
    pub missing_repos: Vec<String>,
    pub last_status_check_unix_ms: i64,
    pub last_convergence_attempt_unix_ms: i64,
    pub convergence_attempts: u32,
    pub time_budget_remaining_ms: u64,
    pub attempt_budget_remaining: u32,
    /// Monotonic instant of last state transition (not serialized).
    #[serde(skip)]
    pub last_transition_at: Option<Instant>,
}

impl WorkerConvergenceState {
    /// Create initial per-worker state with budgets seeded from the central
    /// reconciliation config (bd-28xs5) rather than module constants.
    fn new(worker_id: &str, reconciliation: &ReconciliationConfig) -> Self {
        Self {
            worker_id: worker_id.to_string(),
            current_state: ConvergenceDriftState::Stale,
            required_repos: Vec::new(),
            synced_repos: Vec::new(),
            missing_repos: Vec::new(),
            last_status_check_unix_ms: 0,
            last_convergence_attempt_unix_ms: 0,
            convergence_attempts: 0,
            time_budget_remaining_ms: reconciliation.time_budget_secs.saturating_mul(1000),
            attempt_budget_remaining: reconciliation.max_attempts,
            last_transition_at: None,
        }
    }

    /// Returns `true` if the hysteresis interval has elapsed since the last
    /// state transition, allowing a new transition. `hysteresis_ms` is the
    /// configured minimum dwell time (`remediation.reconciliation`).
    fn can_transition(&self, hysteresis_ms: u64) -> bool {
        match self.last_transition_at {
            Some(last) => last.elapsed() >= Duration::from_millis(hysteresis_ms),
            None => true,
        }
    }

    /// Compute drift confidence score (0.0 = fully converged, 1.0 = fully drifted).
    pub(crate) fn drift_confidence(&self) -> f64 {
        if self.required_repos.is_empty() {
            return 0.0;
        }
        let missing = self.missing_repos.len() as f64;
        let total = self.required_repos.len() as f64;
        (missing / total).clamp(0.0, 1.0)
    }

    /// Reset budgets for a new convergence cycle from the central reconciliation
    /// config (bd-28xs5).
    fn reset_budgets(&mut self, reconciliation: &ReconciliationConfig) {
        self.convergence_attempts = 0;
        self.time_budget_remaining_ms = reconciliation.time_budget_secs.saturating_mul(1000);
        self.attempt_budget_remaining = reconciliation.max_attempts;
    }
}

// ── Scheduling Context ─────────────────────────────────────────────────────

/// Represents the set of repos needed by currently-active builds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulingContext {
    pub context_id: String,
    pub active_build_count: u32,
    pub required_repos: Vec<String>,
    pub hull_computed_at_unix_ms: i64,
}

// ── Convergence Outcome ────────────────────────────────────────────────────

/// Structured outcome emitted after a convergence attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceOutcome {
    pub worker_id: String,
    pub drift_state_before: ConvergenceDriftState,
    pub drift_state_after: ConvergenceDriftState,
    pub synced_count: u32,
    pub failed_count: u32,
    pub skipped_count: u32,
    pub duration_ms: u64,
    pub reason_code: String,
    pub failure: Option<String>,
    pub emitted_at_unix_ms: i64,
}

// ── Error Types ────────────────────────────────────────────────────────────

/// Convergence operation errors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConvergenceError {
    /// The repo_updater adapter is not available.
    AdapterUnavailable,
    /// Time budget for convergence has been exceeded.
    TimeBudgetExceeded,
    /// Attempt budget for convergence has been exceeded.
    AttemptBudgetExceeded,
    /// Authentication/credential failure.
    AuthFailure(String),
    /// Partial failure during sync.
    PartialFailure { synced: u32, failed: u32 },
    /// Hysteresis guard prevents transition.
    HysteresisBlocked,
}

impl std::fmt::Display for ConvergenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AdapterUnavailable => write!(f, "repo_updater adapter unavailable"),
            Self::TimeBudgetExceeded => write!(f, "convergence time budget exceeded"),
            Self::AttemptBudgetExceeded => write!(f, "convergence attempt budget exceeded"),
            Self::AuthFailure(msg) => write!(f, "auth failure: {}", msg),
            Self::PartialFailure { synced, failed } => {
                write!(f, "partial failure: {} synced, {} failed", synced, failed)
            }
            Self::HysteresisBlocked => write!(f, "state transition blocked by hysteresis"),
        }
    }
}

// ── Keyed Closure Observations (bd-vvmd.3.2) ───────────────────────────────

/// Unique per-worker observation slot keyed by source namespace and canonical
/// primary project root (`closure_key`). Distinct namespaces and distinct
/// projects sharing a package directory name stay isolated.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClosureObservationKey {
    pub namespace: String,
    pub closure_key: String,
}

/// Authenticated per-closure observation recorded from a real build on a worker.
#[derive(Debug, Clone)]
pub struct ClosureObservation {
    pub namespace: String,
    pub closure_key: String,
    pub closure_version: String,
    pub required_repos: BTreeSet<String>,
    pub observed_repos: BTreeSet<String>,
    pub missing_repos: BTreeSet<String>,
    pub failure: Option<String>,
    pub consecutive_failures: u32,
    pub build_id: u64,
    pub report_seq: u64,
    pub observed_at_unix_ms: i64,
    pub observed_at: Instant,
}

/// Fast read-only convergence evidence evaluated during worker selection
/// (`bd-vvmd.3.3`) without issuing any remote calls or taking write locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionConvergenceEvidence {
    pub state: ConvergenceDriftState,
    pub closure_scoped: bool,
    pub missing_repos: Vec<String>,
    pub reason_code: &'static str,
}

impl ClosureObservation {
    fn freshness_tuple(&self) -> (i64, u64, u64) {
        (self.observed_at_unix_ms, self.build_id, self.report_seq)
    }
}

/// Result returned when ingesting an authenticated build convergence observation.
#[derive(Debug, Clone)]
pub struct ObservationRecordResult {
    pub accepted: bool,
    pub drift_state: ConvergenceDriftState,
    pub reason: String,
    pub outcome: Option<ConvergenceOutcome>,
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

fn compute_worker_hull_from_observations(
    closures: &HashMap<ClosureObservationKey, ClosureObservation>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    // Map each required canonical repo path to its freshest observation:
    // (freshness_tuple, is_missing). Ties are broken conservatively (missing wins).
    let mut per_repo: HashMap<String, ((i64, u64, u64), bool)> = HashMap::new();
    for obs in closures.values() {
        let freshness = obs.freshness_tuple();
        for repo in &obs.required_repos {
            let is_missing = obs.missing_repos.contains(repo) || !obs.observed_repos.contains(repo);
            per_repo
                .entry(repo.clone())
                .and_modify(|(prev_freshness, prev_missing)| {
                    if freshness > *prev_freshness {
                        *prev_freshness = freshness;
                        *prev_missing = is_missing;
                    } else if freshness == *prev_freshness {
                        *prev_missing |= is_missing;
                    }
                })
                .or_insert((freshness, is_missing));
        }
    }

    let mut required: Vec<String> = per_repo.keys().cloned().collect();
    required.sort();
    let mut synced = Vec::new();
    let mut missing = Vec::new();
    for repo in &required {
        if per_repo
            .get(repo)
            .is_some_and(|(_, is_missing)| *is_missing)
        {
            missing.push(repo.clone());
        } else {
            synced.push(repo.clone());
        }
    }
    (required, synced, missing)
}

// ── Service ────────────────────────────────────────────────────────────────

/// Core daemon service for tracking and driving repo convergence.
///
/// Maintains per-worker convergence state with deterministic transitions,
/// computes required repo hulls from active builds, and emits structured
/// events for observability.
///
/// Lock acquisition order (strictly preserved across every method to avoid
/// deadlock): `state` -> `observations` -> `bound_closures` -> `transitions` -> `outcomes`.
pub struct RepoConvergenceService {
    events: EventBus,
    /// Reconciliation windows/bounds sourced from the central remediation config
    /// (`remediation.reconciliation`, bd-28xs5). `Copy`, so methods snapshot it.
    reconciliation: ReconciliationConfig,
    /// Incarnation identifier of the daemon owning this service. Reports from a
    /// previous daemon incarnation are rejected after restart.
    daemon_incarnation: String,
    /// Per-worker convergence tracking.
    state: RwLock<HashMap<String, WorkerConvergenceState>>,
    /// Per-worker keyed closure observations from authenticated builds.
    observations: RwLock<HashMap<String, HashMap<ClosureObservationKey, ClosureObservation>>>,
    /// Recently active canonical closures bound to each worker by real builds
    /// (`bd-vvmd.3.4`). Background refresh inspects ONLY active entries here
    /// and never polls inactive closures or an empty map.
    bound_closures: RwLock<HashMap<String, HashMap<ClosureObservationKey, BoundClosure>>>,
    /// Global convergence outcome log (bounded).
    outcomes: RwLock<VecDeque<ConvergenceOutcome>>,
    /// Per-worker transition history (bounded per worker).
    transitions: RwLock<HashMap<String, VecDeque<DriftStateTransition>>>,
    /// Optional read-only observation prober (`bd-vvmd.3.5`) used by targeted
    /// operator repair to refresh convergence from independent observation.
    prober: RwLock<Option<Arc<dyn ConvergenceClosureProber>>>,
    /// Configured allowed canonical roots enforced before any preview/probe/repair.
    allowed_roots: RwLock<Vec<String>>,
}

impl RepoConvergenceService {
    /// Create a new service wired to the daemon event bus, using the default
    /// reconciliation windows/bounds.
    pub fn new(events: EventBus) -> Self {
        Self::with_reconciliation(events, ReconciliationConfig::default())
    }

    /// Create a service whose reconciliation windows/bounds come from the central
    /// remediation config (`remediation.reconciliation`, bd-28xs5).
    pub fn with_reconciliation(events: EventBus, reconciliation: ReconciliationConfig) -> Self {
        Self::with_reconciliation_and_incarnation(
            events,
            reconciliation,
            Uuid::new_v4().to_string(),
        )
    }

    /// Create a service bound to an explicit daemon incarnation so reports from
    /// prior incarnations are rejected after restart.
    pub fn with_reconciliation_and_incarnation(
        events: EventBus,
        reconciliation: ReconciliationConfig,
        daemon_incarnation: impl Into<String>,
    ) -> Self {
        Self {
            events,
            reconciliation,
            daemon_incarnation: daemon_incarnation.into(),
            state: RwLock::new(HashMap::new()),
            observations: RwLock::new(HashMap::new()),
            bound_closures: RwLock::new(HashMap::new()),
            outcomes: RwLock::new(VecDeque::new()),
            transitions: RwLock::new(HashMap::new()),
            prober: RwLock::new(None),
            allowed_roots: RwLock::new(Vec::new()),
        }
    }

    /// Configure the read-only observation prober used for independent
    /// post-repair refresh (`bd-vvmd.3.5`).
    pub async fn set_prober(&self, prober: Option<Arc<dyn ConvergenceClosureProber>>) {
        *self.prober.write().await = prober;
    }

    /// Return the configured read-only observation prober, if any.
    pub async fn prober(&self) -> Option<Arc<dyn ConvergenceClosureProber>> {
        self.prober.read().await.clone()
    }

    /// Configure the allowlisted canonical roots for operator preview and repair.
    pub async fn set_allowed_roots(&self, roots: Vec<String>) {
        *self.allowed_roots.write().await = roots
            .into_iter()
            .map(|r| normalize_convergence_repo_path(&r))
            .filter(|r| !r.is_empty())
            .collect();
    }

    /// Return the configured allowlisted canonical roots.
    pub async fn allowed_roots(&self) -> Vec<String> {
        self.allowed_roots.read().await.clone()
    }

    /// Read-only snapshot of canonical bound closures for `worker_id` (zero mutations).
    pub async fn bound_closures_for_worker(&self, worker_id: &WorkerId) -> Vec<BoundClosure> {
        let bound_guard = self.bound_closures.read().await;
        let mut closures: Vec<BoundClosure> = bound_guard
            .get(worker_id.as_str())
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        closures.sort_by(|a, b| {
            b.last_active_unix_ms
                .cmp(&a.last_active_unix_ms)
                .then_with(|| a.closure_key.cmp(&b.closure_key))
        });
        closures
    }

    /// Return the configured reconciliation policy for this service.
    #[must_use]
    pub fn reconciliation(&self) -> &ReconciliationConfig {
        &self.reconciliation
    }

    /// Effective allowlisted roots for validating `closure`'s repo paths.
    ///
    /// Fails closed when no explicit allowlist roots are configured — never
    /// trusts client-supplied `closure.namespace` strings as allowlist roots.
    pub async fn effective_allowed_roots_for_closure(
        &self,
        _closure: &BoundClosure,
    ) -> Vec<String> {
        self.allowed_roots.read().await.clone()
    }

    /// Emit a structured audit event for an operator convergence repair attempt.
    pub fn emit_repair_audit(&self, audit: &ConvergenceRepairAuditEvent) {
        self.events.emit("repo_convergence.repair_audit", audit);
    }

    /// Return the daemon incarnation bound to this service.
    #[must_use]
    pub fn daemon_incarnation(&self) -> &str {
        &self.daemon_incarnation
    }

    // ── Hull Computation ───────────────────────────────────────────────

    /// Compute the convex hull of required repos from a set of project roots.
    ///
    /// The hull is the deduplicated, sorted set of all project paths that
    /// active builds depend on. This determines what repos must be present
    /// on each worker.
    pub fn compute_required_hull(project_roots: &[String]) -> SchedulingContext {
        let mut hull: Vec<String> = project_roots.to_vec();
        hull.sort();
        hull.dedup();

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or_default();

        SchedulingContext {
            context_id: format!("hull-{}", now_ms),
            active_build_count: project_roots.len() as u32,
            required_repos: hull,
            hull_computed_at_unix_ms: now_ms,
        }
    }

    // ── State Queries ──────────────────────────────────────────────────

    /// Evaluate convergence readiness for worker selection (`bd-vvmd.3.3`) using
    /// pure in-memory read locks (zero remote I/O, zero write-lock contention).
    ///
    /// When `scope` is provided, only fresh evidence for that exact
    /// `(namespace, closure_key)` (and `closure_version`, when specified) affects
    /// the verdict: cold starts, expired reports, and adverse reports from
    /// unrelated projects or namespaces return `Stale` (fail-open, allowing
    /// on-demand first-use synchronization).
    pub async fn evaluate_for_selection(
        &self,
        worker_id: &WorkerId,
        scope: Option<&SelectionConvergenceScope>,
    ) -> SelectionConvergenceEvidence {
        let staleness_threshold = Duration::from_secs(self.reconciliation.staleness_threshold_secs);
        let staleness_threshold_ms = i64::try_from(
            self.reconciliation
                .staleness_threshold_secs
                .saturating_mul(1000),
        )
        .unwrap_or(i64::MAX);
        let now_inst = Instant::now();
        let now_ms = current_unix_ms();

        let is_obs_expired = |obs: &ClosureObservation| -> bool {
            now_inst.saturating_duration_since(obs.observed_at) >= staleness_threshold
                || (obs.observed_at_unix_ms > 0
                    && now_ms.saturating_sub(obs.observed_at_unix_ms) > staleness_threshold_ms)
        };

        // Maintain strict global lock order: `state` -> `observations`.
        let state_guard = self.state.read().await;
        let obs_guard = self.observations.read().await;
        let worker_state = state_guard.get(worker_id.as_str());

        if let Some(scope) = scope {
            if worker_state.is_some_and(|ws| ws.current_state == ConvergenceDriftState::Converging)
            {
                return SelectionConvergenceEvidence {
                    state: ConvergenceDriftState::Converging,
                    closure_scoped: true,
                    missing_repos: Vec::new(),
                    reason_code: "worker_converging",
                };
            }

            let key = ClosureObservationKey {
                namespace: scope.namespace.trim().to_string(),
                closure_key: normalize_convergence_repo_path(&scope.closure_key),
            };
            let Some(obs) = obs_guard
                .get(worker_id.as_str())
                .and_then(|map| map.get(&key))
            else {
                return SelectionConvergenceEvidence {
                    state: ConvergenceDriftState::Stale,
                    closure_scoped: true,
                    missing_repos: Vec::new(),
                    reason_code: "closure_unobserved_allow_first_use",
                };
            };

            if is_obs_expired(obs) {
                return SelectionConvergenceEvidence {
                    state: ConvergenceDriftState::Stale,
                    closure_scoped: true,
                    missing_repos: Vec::new(),
                    reason_code: "closure_observation_expired",
                };
            }

            if let Some(requested_version) = scope
                .closure_version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                && obs.closure_version != requested_version
            {
                return SelectionConvergenceEvidence {
                    state: ConvergenceDriftState::Stale,
                    closure_scoped: true,
                    missing_repos: Vec::new(),
                    reason_code: "closure_version_changed",
                };
            }

            if obs.missing_repos.is_empty() && obs.failure.is_none() {
                return SelectionConvergenceEvidence {
                    state: ConvergenceDriftState::Ready,
                    closure_scoped: true,
                    missing_repos: Vec::new(),
                    reason_code: "closure_ready",
                };
            }

            let missing_repos: Vec<String> = obs.missing_repos.iter().cloned().collect();
            let budget_exhausted = worker_state.is_some_and(|ws| {
                ws.current_state == ConvergenceDriftState::Failed
                    && (ws.attempt_budget_remaining == 0 || ws.time_budget_remaining_ms == 0)
            });
            if budget_exhausted && obs.failure.is_some() {
                return SelectionConvergenceEvidence {
                    state: ConvergenceDriftState::Failed,
                    closure_scoped: true,
                    missing_repos,
                    reason_code: "closure_failed_budget_exhausted",
                };
            }

            return SelectionConvergenceEvidence {
                state: ConvergenceDriftState::Drifting,
                closure_scoped: true,
                missing_repos,
                reason_code: "closure_missing_repos",
            };
        }

        // Legacy/unscoped path: preserve aggregate worker convergence state while
        // still honoring lazy expiry of closure observations.
        let Some(ws) = worker_state else {
            return SelectionConvergenceEvidence {
                state: ConvergenceDriftState::Stale,
                closure_scoped: false,
                missing_repos: Vec::new(),
                reason_code: "worker_unobserved",
            };
        };

        if ws.current_state != ConvergenceDriftState::Converging
            && let Some(map) = obs_guard.get(worker_id.as_str())
            && !map.is_empty()
            && map.values().all(is_obs_expired)
        {
            return SelectionConvergenceEvidence {
                state: ConvergenceDriftState::Stale,
                closure_scoped: false,
                missing_repos: Vec::new(),
                reason_code: "worker_observations_expired",
            };
        }

        let reason_code = match ws.current_state {
            ConvergenceDriftState::Ready => "worker_ready",
            ConvergenceDriftState::Drifting => "worker_drifting",
            ConvergenceDriftState::Converging => "worker_converging",
            ConvergenceDriftState::Failed => "worker_failed",
            ConvergenceDriftState::Stale => "worker_stale",
        };
        SelectionConvergenceEvidence {
            state: ws.current_state,
            closure_scoped: false,
            missing_repos: ws.missing_repos.clone(),
            reason_code,
        }
    }

    /// Get the current drift state for a worker (lazily expiring stale closure
    /// observations without spawning a background timer).
    pub async fn get_drift_state(&self, worker_id: &WorkerId) -> ConvergenceDriftState {
        self.expire_stale_for_worker(worker_id.as_str()).await;
        let state = self.state.read().await;
        state
            .get(worker_id.as_str())
            .map(|s| s.current_state)
            .unwrap_or(ConvergenceDriftState::Stale)
    }

    /// Get full convergence state for a worker (lazily expiring stale closure
    /// observations).
    pub async fn get_worker_state(&self, worker_id: &WorkerId) -> Option<WorkerConvergenceState> {
        self.expire_stale_for_worker(worker_id.as_str()).await;
        let state = self.state.read().await;
        state.get(worker_id.as_str()).cloned()
    }

    /// Get convergence state for all tracked workers (lazily expiring stale
    /// closure observations across tracked workers).
    pub async fn get_all_worker_states(&self) -> Vec<WorkerConvergenceState> {
        self.expire_stale_observations().await;
        let state = self.state.read().await;
        let mut states: Vec<WorkerConvergenceState> = state.values().cloned().collect();
        states.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));
        states
    }

    /// Get all fresh (non-expired) keyed closure observations for a worker.
    pub async fn get_worker_closure_observations(
        &self,
        worker_id: &WorkerId,
    ) -> Vec<ClosureObservation> {
        self.expire_stale_for_worker(worker_id.as_str()).await;
        let observations = self.observations.read().await;
        let mut list: Vec<ClosureObservation> = observations
            .get(worker_id.as_str())
            .map(|map| map.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by(|a, b| {
            a.namespace
                .cmp(&b.namespace)
                .then_with(|| a.closure_key.cmp(&b.closure_key))
        });
        list
    }

    /// Get recent convergence outcomes (most recent first).
    pub async fn get_recent_outcomes(&self, limit: usize) -> Vec<ConvergenceOutcome> {
        let outcomes = self.outcomes.read().await;
        outcomes.iter().rev().take(limit).cloned().collect()
    }

    /// Get state transitions for a specific worker.
    pub async fn get_worker_transitions(&self, worker_id: &WorkerId) -> Vec<DriftStateTransition> {
        let transitions = self.transitions.read().await;
        transitions
            .get(worker_id.as_str())
            .map(|t| t.iter().cloned().collect())
            .unwrap_or_default()
    }

    // ── State Updates ──────────────────────────────────────────────────

    /// Update the required repo set for a worker and recompute drift.
    ///
    /// Called when the scheduling context changes (new builds started,
    /// builds completed, etc.).
    pub async fn update_required_repos(
        &self,
        worker_id: &WorkerId,
        required_repos: Vec<String>,
        synced_repos: Vec<String>,
    ) {
        let reconciliation = self.reconciliation;
        let mut state = self.state.write().await;
        let entry = state
            .entry(worker_id.as_str().to_string())
            .or_insert_with(|| WorkerConvergenceState::new(worker_id.as_str(), &reconciliation));

        entry.required_repos = required_repos;
        entry.synced_repos = synced_repos.clone();

        // Compute missing repos.
        let synced_set: std::collections::HashSet<&str> =
            synced_repos.iter().map(String::as_str).collect();
        entry.missing_repos = entry
            .required_repos
            .iter()
            .filter(|r| !synced_set.contains(r.as_str()))
            .cloned()
            .collect();

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or_default();
        entry.last_status_check_unix_ms = now_ms;

        // Determine new drift state. Unknown (no required repos) can never
        // become Ready.
        let new_state = if entry.required_repos.is_empty() {
            ConvergenceDriftState::Stale
        } else if entry.missing_repos.is_empty() {
            ConvergenceDriftState::Ready
        } else {
            ConvergenceDriftState::Drifting
        };

        // Apply state transition with hysteresis.
        if new_state != entry.current_state
            && entry.can_transition(reconciliation.state_hysteresis_ms)
        {
            let old_state = entry.current_state;
            let reason = match new_state {
                ConvergenceDriftState::Ready => "all_repos_present".to_string(),
                ConvergenceDriftState::Stale => "no_required_repos".to_string(),
                _ => format!("missing_{}_repos", entry.missing_repos.len()),
            };
            {
                let mut trans_guard = self.transitions.write().await;
                self.record_transition_locked(
                    &mut trans_guard,
                    worker_id.as_str(),
                    old_state,
                    new_state,
                    &reason,
                    now_ms,
                );
            }
            entry.current_state = new_state;
            entry.last_transition_at = Some(Instant::now());

            if new_state == ConvergenceDriftState::Ready {
                entry.reset_budgets(&reconciliation);
            }
        }
    }

    /// Record a convergence attempt outcome.
    ///
    /// Drives state transitions based on the attempt result and remaining
    /// budgets.
    pub async fn record_convergence_attempt(
        &self,
        worker_id: &WorkerId,
        synced_count: u32,
        failed_count: u32,
        skipped_count: u32,
        duration_ms: u64,
        failure: Option<String>,
    ) -> Result<ConvergenceOutcome, ConvergenceError> {
        let reconciliation = self.reconciliation;
        let mut state = self.state.write().await;
        let entry = state
            .entry(worker_id.as_str().to_string())
            .or_insert_with(|| WorkerConvergenceState::new(worker_id.as_str(), &reconciliation));

        let drift_state_before = entry.current_state;

        // Consume budgets.
        entry.convergence_attempts += 1;
        entry.attempt_budget_remaining = entry.attempt_budget_remaining.saturating_sub(1);
        entry.time_budget_remaining_ms = entry.time_budget_remaining_ms.saturating_sub(duration_ms);

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or_default();
        entry.last_convergence_attempt_unix_ms = now_ms;

        // Determine new state based on outcome.
        let (new_state, reason_code) = if failure.is_some() {
            if entry.attempt_budget_remaining == 0 {
                (
                    ConvergenceDriftState::Failed,
                    "attempt_budget_exhausted".to_string(),
                )
            } else if entry.time_budget_remaining_ms == 0 {
                (
                    ConvergenceDriftState::Failed,
                    "time_budget_exhausted".to_string(),
                )
            } else {
                (
                    ConvergenceDriftState::Drifting,
                    "sync_failed_retryable".to_string(),
                )
            }
        } else if failed_count > 0 {
            (
                ConvergenceDriftState::Drifting,
                format!("partial_failure_{}_repos", failed_count),
            )
        } else if entry.required_repos.is_empty() && synced_count == 0 {
            (
                ConvergenceDriftState::Stale,
                "no_required_repos".to_string(),
            )
        } else {
            (ConvergenceDriftState::Ready, "sync_complete".to_string())
        };

        // Apply transition unconditionally — convergence attempts are
        // deliberate actions that bypass hysteresis (hysteresis only
        // guards the passive Ready ↔ Drifting observation path).
        if new_state != entry.current_state {
            {
                let mut trans_guard = self.transitions.write().await;
                self.record_transition_locked(
                    &mut trans_guard,
                    worker_id.as_str(),
                    entry.current_state,
                    new_state,
                    &reason_code,
                    now_ms,
                );
            }
            entry.current_state = new_state;
            entry.last_transition_at = Some(Instant::now());
        }
        if new_state == ConvergenceDriftState::Ready {
            entry.reset_budgets(&reconciliation);
        }

        let outcome = ConvergenceOutcome {
            worker_id: worker_id.as_str().to_string(),
            drift_state_before,
            drift_state_after: entry.current_state,
            synced_count,
            failed_count,
            skipped_count,
            duration_ms,
            reason_code: reason_code.clone(),
            failure,
            emitted_at_unix_ms: now_ms,
        };

        // Emit event.
        self.events.emit("repo_convergence.outcome", &outcome);

        // Store outcome.
        let mut outcomes = self.outcomes.write().await;
        if outcomes.len() >= reconciliation.max_outcome_history {
            outcomes.pop_front();
        }
        outcomes.push_back(outcome.clone());

        Ok(outcome)
    }

    /// Mark a worker as entering the Converging state (sync starting).
    pub async fn mark_converging(&self, worker_id: &WorkerId) {
        let reconciliation = self.reconciliation;
        let mut state = self.state.write().await;
        let entry = state
            .entry(worker_id.as_str().to_string())
            .or_insert_with(|| WorkerConvergenceState::new(worker_id.as_str(), &reconciliation));

        // No hysteresis — mark_converging is a deliberate action.
        let now_ms = current_unix_ms();
        entry.last_status_check_unix_ms = now_ms;
        if entry.current_state != ConvergenceDriftState::Converging {
            {
                let mut trans_guard = self.transitions.write().await;
                self.record_transition_locked(
                    &mut trans_guard,
                    worker_id.as_str(),
                    entry.current_state,
                    ConvergenceDriftState::Converging,
                    "sync_started",
                    now_ms,
                );
            }
            entry.current_state = ConvergenceDriftState::Converging;
            entry.last_transition_at = Some(Instant::now());
        }
    }

    /// Ingest an authenticated per-build convergence observation keyed by
    /// `(worker_id, namespace, closure_key)` with order-independent
    /// `closure_version`.
    ///
    /// - Rejects cross-incarnation reports (e.g. from before daemon restart).
    /// - Ignores stale/reordered observations for the same `(namespace, closure_key)`.
    /// - Preserves disjoint closures and namespaces on the same worker and
    ///   projects their fresh convex hull into `WorkerConvergenceState`.
    /// - Never promotes unknown/empty observations to `Ready`.
    pub async fn record_build_observation(
        &self,
        obs: &RepoConvergenceObservationRequest,
    ) -> Result<ObservationRecordResult, String> {
        obs.validate()?;
        if let Some(incarnation) = obs.daemon_incarnation.as_deref()
            && incarnation != self.daemon_incarnation
        {
            let current = self.get_drift_state(&WorkerId::new(&obs.worker_id)).await;
            return Ok(ObservationRecordResult {
                accepted: false,
                drift_state: current,
                reason: "daemon_incarnation_mismatch".to_string(),
                outcome: None,
            });
        }

        let namespace = obs.namespace.trim().to_string();
        let closure_key = normalize_convergence_repo_path(&obs.closure_key);
        if closure_key.is_empty() {
            return Err("normalized closure_key cannot be empty".to_string());
        }

        let required_set: BTreeSet<String> = obs
            .required_repos
            .iter()
            .map(|r| normalize_convergence_repo_path(r))
            .filter(|r| !r.is_empty())
            .collect();
        if required_set.is_empty() {
            return Err("normalized required_repos cannot be empty".to_string());
        }

        let explicit_missing: BTreeSet<String> = obs
            .missing_repos
            .iter()
            .map(|r| normalize_convergence_repo_path(r))
            .filter(|r| required_set.contains(r))
            .collect();
        let observed_set: BTreeSet<String> = obs
            .observed_repos
            .iter()
            .map(|r| normalize_convergence_repo_path(r))
            .filter(|r| required_set.contains(r) && !explicit_missing.contains(r))
            .collect();
        let mut missing_set: BTreeSet<String> =
            required_set.difference(&observed_set).cloned().collect();
        missing_set.extend(explicit_missing);

        let key = ClosureObservationKey {
            namespace: namespace.clone(),
            closure_key: closure_key.clone(),
        };
        let incoming_freshness = (obs.observed_at_unix_ms, obs.build_id, obs.report_seq);

        const MAX_FUTURE_OBSERVATION_SKEW_MS: i64 = 60_000;
        const MAX_CLOSURES_PER_WORKER: usize = 256;

        let reconciliation = self.reconciliation;
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        let threshold_ms =
            i64::try_from(reconciliation.staleness_threshold_secs.saturating_mul(1000))
                .unwrap_or(i64::MAX);
        if obs.observed_at_unix_ms > now_ms.saturating_add(MAX_FUTURE_OBSERVATION_SKEW_MS) {
            let current = self.get_drift_state(&WorkerId::new(&obs.worker_id)).await;
            return Ok(ObservationRecordResult {
                accepted: false,
                drift_state: current,
                reason: "observation_timestamp_in_future".to_string(),
                outcome: None,
            });
        }
        if now_ms.saturating_sub(obs.observed_at_unix_ms) > threshold_ms {
            let current = self.get_drift_state(&WorkerId::new(&obs.worker_id)).await;
            return Ok(ObservationRecordResult {
                accepted: false,
                drift_state: current,
                reason: "observation_already_expired".to_string(),
                outcome: None,
            });
        }

        let mut state_guard = self.state.write().await;
        let mut obs_guard = self.observations.write().await;
        let mut bound_guard = self.bound_closures.write().await;
        let mut trans_guard = self.transitions.write().await;

        // First lazily drop any expired observations for this worker so stale
        // data never leaks into the convex hull.
        self.expire_stale_worker_locked(
            &obs.worker_id,
            now_ms,
            now_inst,
            &mut state_guard,
            &mut obs_guard,
            &mut trans_guard,
        );

        let worker_obs = obs_guard.entry(obs.worker_id.clone()).or_default();

        // Guard against reordered/stale replies for the same (namespace, closure_key).
        if let Some(existing) = worker_obs.get(&key) {
            let is_stale_reorder = if existing.build_id == obs.build_id {
                obs.report_seq < existing.report_seq
            } else {
                incoming_freshness < existing.freshness_tuple()
            };
            if is_stale_reorder {
                let current_state = state_guard
                    .get(&obs.worker_id)
                    .map(|s| s.current_state)
                    .unwrap_or(ConvergenceDriftState::Stale);
                return Ok(ObservationRecordResult {
                    accepted: false,
                    drift_state: current_state,
                    reason: "stale_reordered_observation".to_string(),
                    outcome: None,
                });
            }
        }

        let has_failure = obs.failure.is_some() || obs.failed_count > 0;
        let consecutive_failures = if has_failure {
            worker_obs
                .get(&key)
                .map_or(1, |prev| prev.consecutive_failures.saturating_add(1))
        } else {
            0
        };

        let bound_required_repos: Vec<String> = required_set.iter().cloned().collect();
        let record = ClosureObservation {
            namespace: namespace.clone(),
            closure_key: closure_key.clone(),
            closure_version: obs.closure_version.trim().to_string(),
            required_repos: required_set,
            observed_repos: observed_set,
            missing_repos: missing_set,
            failure: obs.failure.clone(),
            consecutive_failures,
            build_id: obs.build_id,
            report_seq: obs.report_seq,
            observed_at_unix_ms: obs.observed_at_unix_ms,
            observed_at: now_inst,
        };
        let is_clean_observation =
            record.missing_repos.is_empty() && record.failure.is_none() && obs.failed_count == 0;
        worker_obs.insert(key.clone(), record);
        while worker_obs.len() > MAX_CLOSURES_PER_WORKER {
            if let Some(oldest_key) = worker_obs
                .iter()
                .min_by_key(|(_, o)| (o.observed_at_unix_ms, o.build_id, o.report_seq))
                .map(|(k, _)| k.clone())
            {
                worker_obs.remove(&oldest_key);
            } else {
                break;
            }
        }

        // Register canonical closures as active background-refresh targets
        // (`bd-vvmd.3.4`). Isolated and private-lane builds are ephemeral and
        // intentionally excluded from periodic canonical hull polling.
        if namespace.starts_with("canonical:") {
            let worker_bound = bound_guard.entry(obs.worker_id.clone()).or_default();
            // Clamp active timestamp to local daemon clock so client skew
            // cannot pin an inactive closure permanently.
            let active_ts = obs.observed_at_unix_ms.min(now_ms);
            let bound = worker_bound.entry(key).or_insert_with(|| BoundClosure {
                worker_id: obs.worker_id.clone(),
                namespace: namespace.clone(),
                closure_key: closure_key.clone(),
                closure_version: obs.closure_version.trim().to_string(),
                required_repos: bound_required_repos.clone(),
                last_active_unix_ms: active_ts,
                last_probed_unix_ms: 0,
                consecutive_probe_failures: 0,
                next_probe_after_unix_ms: 0,
                observed_revisions: BTreeMap::new(),
            });
            bound.closure_version = obs.closure_version.trim().to_string();
            bound.required_repos = bound_required_repos;
            bound.last_active_unix_ms = bound.last_active_unix_ms.max(active_ts);
            bound.consecutive_probe_failures = 0;
            bound.next_probe_after_unix_ms = 0;
            if is_clean_observation {
                // Fresh build established a new source baseline; capture new
                // revision baselines on the next read-only refresh.
                bound.observed_revisions.clear();
            }
            while worker_bound.len() > MAX_CLOSURES_PER_WORKER {
                if let Some(oldest_key) = worker_bound
                    .iter()
                    .min_by_key(|(_, b)| b.last_active_unix_ms)
                    .map(|(k, _)| k.clone())
                {
                    worker_bound.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }

        let (hull_required, hull_synced, hull_missing) =
            compute_worker_hull_from_observations(worker_obs);
        let any_closure_failing = worker_obs.values().any(|o| o.failure.is_some());

        let entry = state_guard
            .entry(obs.worker_id.clone())
            .or_insert_with(|| WorkerConvergenceState::new(&obs.worker_id, &reconciliation));
        let drift_state_before = entry.current_state;

        entry.required_repos = hull_required;
        entry.synced_repos = hull_synced;
        entry.missing_repos = hull_missing;
        entry.last_status_check_unix_ms = now_ms.max(obs.observed_at_unix_ms);
        entry.last_convergence_attempt_unix_ms = now_ms.max(obs.observed_at_unix_ms);

        // Per-build observations are scoped to one project closure (`bd-t1jah`).
        // A single project's failing sync must NEVER exhaust the worker-wide
        // convergence budget or hard-exclude the worker (`Failed`) for
        // unrelated projects or `--require-remote` queue candidates.
        // Worker-wide `Failed` remains owned by worker-level
        // `record_convergence_attempt`.
        let (new_state, reason_code) = if entry.required_repos.is_empty() {
            (
                ConvergenceDriftState::Stale,
                "no_required_repos".to_string(),
            )
        } else if obs.failure.is_some() {
            if entry.current_state == ConvergenceDriftState::Failed {
                (
                    ConvergenceDriftState::Failed,
                    "worker_convergence_failed".to_string(),
                )
            } else {
                (
                    ConvergenceDriftState::Drifting,
                    "build_observation_failed_retryable".to_string(),
                )
            }
        } else if obs.failed_count > 0 || !entry.missing_repos.is_empty() {
            if entry.current_state == ConvergenceDriftState::Failed {
                (
                    ConvergenceDriftState::Failed,
                    "worker_convergence_failed".to_string(),
                )
            } else {
                (
                    ConvergenceDriftState::Drifting,
                    format!(
                        "missing_{}_repos",
                        entry.missing_repos.len().max(obs.failed_count as usize)
                    ),
                )
            }
        } else if any_closure_failing {
            if entry.current_state == ConvergenceDriftState::Failed {
                (
                    ConvergenceDriftState::Failed,
                    "worker_convergence_failed".to_string(),
                )
            } else {
                (
                    ConvergenceDriftState::Drifting,
                    "other_closure_failing".to_string(),
                )
            }
        } else {
            (
                ConvergenceDriftState::Ready,
                "build_observation_converged".to_string(),
            )
        };

        if new_state != entry.current_state {
            self.record_transition_locked(
                &mut trans_guard,
                &obs.worker_id,
                entry.current_state,
                new_state,
                &reason_code,
                now_ms,
            );
            entry.current_state = new_state;
            entry.last_transition_at = Some(now_inst);
            if new_state == ConvergenceDriftState::Ready {
                entry.reset_budgets(&reconciliation);
            }
        }

        let drift_state_after = entry.current_state;
        let outcome = ConvergenceOutcome {
            worker_id: obs.worker_id.clone(),
            drift_state_before,
            drift_state_after,
            synced_count: obs.synced_count,
            failed_count: obs.failed_count,
            skipped_count: obs.skipped_count,
            duration_ms: obs.duration_ms,
            reason_code: reason_code.clone(),
            failure: obs.failure.clone(),
            emitted_at_unix_ms: now_ms,
        };

        self.events.emit("repo_convergence.outcome", &outcome);

        let mut outcomes = self.outcomes.write().await;
        if outcomes.len() >= reconciliation.max_outcome_history {
            outcomes.pop_front();
        }
        outcomes.push_back(outcome.clone());

        Ok(ObservationRecordResult {
            accepted: true,
            drift_state: drift_state_after,
            reason: reason_code,
            outcome: Some(outcome),
        })
    }

    /// Expire/invalidate all cached convergence observations for a worker
    /// (for example after ownership change, topology conflict, worker fault,
    /// or worker drain/disable). Transitions tracked workers to `Stale`
    /// immediately (never `Ready`).
    pub async fn invalidate_worker(&self, worker_id: &WorkerId, reason: &str) {
        let reconciliation = self.reconciliation;
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        let mut state_guard = self.state.write().await;
        let mut obs_guard = self.observations.write().await;
        let mut bound_guard = self.bound_closures.write().await;
        let mut trans_guard = self.transitions.write().await;

        obs_guard.remove(worker_id.as_str());
        if let Some(worker_bound) = bound_guard.get_mut(worker_id.as_str()) {
            for bound in worker_bound.values_mut() {
                bound.observed_revisions.clear();
                bound.consecutive_probe_failures = 0;
                bound.next_probe_after_unix_ms = 0;
            }
        }
        if let Some(entry) = state_guard.get_mut(worker_id.as_str()) {
            entry.synced_repos.clear();
            entry.missing_repos = entry.required_repos.clone();
            entry.reset_budgets(&reconciliation);
            if entry.current_state != ConvergenceDriftState::Stale {
                let old_state = entry.current_state;
                self.record_transition_locked(
                    &mut trans_guard,
                    worker_id.as_str(),
                    old_state,
                    ConvergenceDriftState::Stale,
                    reason,
                    now_ms,
                );
                entry.current_state = ConvergenceDriftState::Stale;
                entry.last_transition_at = Some(now_inst);
            }
        }
    }

    /// Expire/invalidate cached convergence observations for a specific
    /// `(worker_id, namespace)` pair (for example after a conflicting checkout
    /// ownership change in that namespace). Recomputes the worker's remaining
    /// convex hull, or marks it `Stale` if no fresh observations remain.
    pub async fn invalidate_namespace(&self, worker_id: &WorkerId, namespace: &str, reason: &str) {
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        let mut state_guard = self.state.write().await;
        let mut obs_guard = self.observations.write().await;
        let mut bound_guard = self.bound_closures.write().await;
        let mut trans_guard = self.transitions.write().await;

        if let Some(worker_bound) = bound_guard.get_mut(worker_id.as_str()) {
            for (k, bound) in worker_bound.iter_mut() {
                if k.namespace == namespace {
                    bound.observed_revisions.clear();
                    bound.consecutive_probe_failures = 0;
                    bound.next_probe_after_unix_ms = 0;
                }
            }
        }

        let Some(worker_obs) = obs_guard.get_mut(worker_id.as_str()) else {
            return;
        };
        let before = worker_obs.len();
        worker_obs.retain(|k, _| k.namespace != namespace);
        if worker_obs.len() == before {
            return;
        }
        let empty_after = worker_obs.is_empty();
        let any_closure_failing = worker_obs.values().any(|o| o.failure.is_some());
        let (hull_required, hull_synced, hull_missing) = if empty_after {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            compute_worker_hull_from_observations(worker_obs)
        };
        if empty_after {
            obs_guard.remove(worker_id.as_str());
        }

        if let Some(entry) = state_guard.get_mut(worker_id.as_str()) {
            if empty_after {
                entry.synced_repos.clear();
                entry.missing_repos = entry.required_repos.clone();
                if entry.current_state != ConvergenceDriftState::Stale
                    && entry.current_state != ConvergenceDriftState::Converging
                {
                    let old_state = entry.current_state;
                    self.record_transition_locked(
                        &mut trans_guard,
                        worker_id.as_str(),
                        old_state,
                        ConvergenceDriftState::Stale,
                        reason,
                        now_ms,
                    );
                    entry.current_state = ConvergenceDriftState::Stale;
                    entry.last_transition_at = Some(now_inst);
                }
            } else {
                entry.required_repos = hull_required;
                entry.synced_repos = hull_synced;
                entry.missing_repos = hull_missing;
                let new_state = if matches!(
                    entry.current_state,
                    ConvergenceDriftState::Failed | ConvergenceDriftState::Converging
                ) {
                    entry.current_state
                } else if entry.required_repos.is_empty() {
                    ConvergenceDriftState::Stale
                } else if !entry.missing_repos.is_empty() || any_closure_failing {
                    ConvergenceDriftState::Drifting
                } else {
                    ConvergenceDriftState::Ready
                };
                if new_state != entry.current_state {
                    let old_state = entry.current_state;
                    self.record_transition_locked(
                        &mut trans_guard,
                        worker_id.as_str(),
                        old_state,
                        new_state,
                        reason,
                        now_ms,
                    );
                    entry.current_state = new_state;
                    entry.last_transition_at = Some(now_inst);
                }
            }
        }
    }

    /// Lazily expire stale keyed observations for one worker without needing a
    /// background timer. Fast-path returns immediately when the worker has no
    /// observations.
    async fn expire_stale_for_worker(&self, worker_id: &str) {
        let threshold = Duration::from_secs(self.reconciliation.staleness_threshold_secs);
        let threshold_ms = i64::try_from(
            self.reconciliation
                .staleness_threshold_secs
                .saturating_mul(1000),
        )
        .unwrap_or(i64::MAX);
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        {
            let obs_read = self.observations.read().await;
            let Some(worker_obs) = obs_read.get(worker_id) else {
                return;
            };
            let any_expired = worker_obs.values().any(|o| {
                now_inst.saturating_duration_since(o.observed_at) >= threshold
                    || (o.observed_at_unix_ms > 0
                        && now_ms.saturating_sub(o.observed_at_unix_ms) > threshold_ms)
            });
            if !any_expired {
                return;
            }
        }
        let mut state_guard = self.state.write().await;
        let mut obs_guard = self.observations.write().await;
        let mut trans_guard = self.transitions.write().await;
        self.expire_stale_worker_locked(
            worker_id,
            now_ms,
            now_inst,
            &mut state_guard,
            &mut obs_guard,
            &mut trans_guard,
        );
    }

    /// Lazily expire stale keyed observations across all tracked workers.
    /// Fast-path returns immediately when no observations exist or none expired.
    pub async fn expire_stale_observations(&self) {
        let threshold = Duration::from_secs(self.reconciliation.staleness_threshold_secs);
        let threshold_ms = i64::try_from(
            self.reconciliation
                .staleness_threshold_secs
                .saturating_mul(1000),
        )
        .unwrap_or(i64::MAX);
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        let expired_workers: Vec<String> = {
            let obs_read = self.observations.read().await;
            if obs_read.is_empty() {
                return;
            }
            obs_read
                .iter()
                .filter(|(_, map)| {
                    map.values().any(|o| {
                        now_inst.saturating_duration_since(o.observed_at) >= threshold
                            || (o.observed_at_unix_ms > 0
                                && now_ms.saturating_sub(o.observed_at_unix_ms) > threshold_ms)
                    })
                })
                .map(|(w, _)| w.clone())
                .collect()
        };
        if expired_workers.is_empty() {
            return;
        }
        let mut state_guard = self.state.write().await;
        let mut obs_guard = self.observations.write().await;
        let mut trans_guard = self.transitions.write().await;
        for worker_id in expired_workers {
            self.expire_stale_worker_locked(
                &worker_id,
                now_ms,
                now_inst,
                &mut state_guard,
                &mut obs_guard,
                &mut trans_guard,
            );
        }
    }

    fn expire_stale_worker_locked(
        &self,
        worker_id: &str,
        now_ms: i64,
        now_inst: Instant,
        state_guard: &mut HashMap<String, WorkerConvergenceState>,
        obs_guard: &mut HashMap<String, HashMap<ClosureObservationKey, ClosureObservation>>,
        trans_guard: &mut HashMap<String, VecDeque<DriftStateTransition>>,
    ) {
        let threshold = Duration::from_secs(self.reconciliation.staleness_threshold_secs);
        let threshold_ms = i64::try_from(
            self.reconciliation
                .staleness_threshold_secs
                .saturating_mul(1000),
        )
        .unwrap_or(i64::MAX);
        let Some(worker_obs) = obs_guard.get_mut(worker_id) else {
            return;
        };
        let before = worker_obs.len();
        worker_obs.retain(|_, o| {
            now_inst.saturating_duration_since(o.observed_at) < threshold
                && (o.observed_at_unix_ms <= 0
                    || now_ms.saturating_sub(o.observed_at_unix_ms) <= threshold_ms)
        });
        if worker_obs.len() == before {
            return;
        }
        let empty_after = worker_obs.is_empty();
        let any_closure_failing = worker_obs.values().any(|o| o.failure.is_some());
        let (hull_required, hull_synced, hull_missing) = if empty_after {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            compute_worker_hull_from_observations(worker_obs)
        };
        if empty_after {
            obs_guard.remove(worker_id);
        }

        let reconciliation = self.reconciliation;
        if let Some(entry) = state_guard.get_mut(worker_id) {
            if empty_after {
                entry.synced_repos.clear();
                entry.missing_repos = entry.required_repos.clone();
                if entry.current_state != ConvergenceDriftState::Converging {
                    entry.reset_budgets(&reconciliation);
                    if entry.current_state != ConvergenceDriftState::Stale {
                        let old_state = entry.current_state;
                        self.record_transition_locked(
                            trans_guard,
                            worker_id,
                            old_state,
                            ConvergenceDriftState::Stale,
                            "observation_expired",
                            now_ms,
                        );
                        entry.current_state = ConvergenceDriftState::Stale;
                        entry.last_transition_at = Some(now_inst);
                        warn!(
                            "Worker {} repo convergence observations expired -> stale",
                            worker_id
                        );
                    }
                }
            } else {
                entry.required_repos = hull_required;
                entry.synced_repos = hull_synced;
                entry.missing_repos = hull_missing;
                let new_state = if matches!(
                    entry.current_state,
                    ConvergenceDriftState::Failed | ConvergenceDriftState::Converging
                ) {
                    entry.current_state
                } else if entry.required_repos.is_empty() {
                    ConvergenceDriftState::Stale
                } else if !entry.missing_repos.is_empty() || any_closure_failing {
                    ConvergenceDriftState::Drifting
                } else {
                    ConvergenceDriftState::Ready
                };
                if new_state != entry.current_state {
                    let old_state = entry.current_state;
                    self.record_transition_locked(
                        trans_guard,
                        worker_id,
                        old_state,
                        new_state,
                        "observation_expired",
                        now_ms,
                    );
                    entry.current_state = new_state;
                    entry.last_transition_at = Some(now_inst);
                }
            }
        }
    }

    /// Check and mark workers as Stale if their last status check is too old.
    pub async fn check_staleness(&self) {
        self.expire_stale_observations().await;
        let reconciliation = self.reconciliation;
        let now_ms = current_unix_ms();
        let threshold_ms =
            i64::try_from(reconciliation.staleness_threshold_secs.saturating_mul(1000))
                .unwrap_or(i64::MAX);

        let mut state = self.state.write().await;
        let mut transitions = self.transitions.write().await;

        for entry in state.values_mut() {
            if !matches!(
                entry.current_state,
                ConvergenceDriftState::Stale | ConvergenceDriftState::Converging
            ) && entry.last_status_check_unix_ms > 0
                && now_ms.saturating_sub(entry.last_status_check_unix_ms) > threshold_ms
                && entry.can_transition(reconciliation.state_hysteresis_ms)
            {
                let old_state = entry.current_state;
                self.record_transition_locked(
                    &mut transitions,
                    &entry.worker_id,
                    old_state,
                    ConvergenceDriftState::Stale,
                    "status_check_stale",
                    now_ms,
                );
                entry.current_state = ConvergenceDriftState::Stale;
                entry.reset_budgets(&reconciliation);
                entry.last_transition_at = Some(Instant::now());
                warn!(
                    "Worker {} repo convergence marked stale (last check {}ms ago)",
                    entry.worker_id,
                    now_ms.saturating_sub(entry.last_status_check_unix_ms)
                );
            }
        }
    }

    /// Begin an operator convergence repair atomically (`bd-vvmd.3.5`).
    ///
    /// Rejects concurrent repairs while the worker is already `Converging`.
    /// When `enter_converging` is true (live independent observation probes will
    /// run), transitions the worker to `Converging` so `/select-worker` and
    /// concurrent repairs cannot race against the in-flight refresh; callers MUST
    /// call [`finish_repair_worker`] once probing completes.
    pub async fn begin_repair_worker(
        &self,
        worker_id: &WorkerId,
        enter_converging: bool,
    ) -> Result<Option<ConvergenceDriftState>, &'static str> {
        let reconciliation = self.reconciliation;
        let mut state = self.state.write().await;
        let mut observations = self.observations.write().await;
        let mut bound_closures = self.bound_closures.write().await;
        let Some(entry) = state.get_mut(worker_id.as_str()) else {
            return Ok(None);
        };

        let old_state = entry.current_state;
        if old_state == ConvergenceDriftState::Converging {
            return Err("refused_repair_in_progress");
        }

        // Invalidate cached closure observations, clear revision baselines/backoff
        // so the refresh probes freshly, and reset budgets.
        observations.remove(worker_id.as_str());
        if let Some(worker_bound) = bound_closures.get_mut(worker_id.as_str()) {
            for bound in worker_bound.values_mut() {
                bound.consecutive_probe_failures = 0;
                bound.next_probe_after_unix_ms = 0;
                bound.observed_revisions.clear();
            }
        }
        entry.synced_repos.clear();
        entry.missing_repos = entry.required_repos.clone();
        entry.reset_budgets(&reconciliation);

        let now_ms = current_unix_ms();
        entry.last_status_check_unix_ms = now_ms;

        let new_state = if enter_converging {
            ConvergenceDriftState::Converging
        } else if entry.required_repos.is_empty() {
            ConvergenceDriftState::Stale
        } else {
            ConvergenceDriftState::Drifting
        };

        if new_state != old_state {
            let mut transitions = self.transitions.write().await;
            self.record_transition_locked(
                &mut transitions,
                worker_id.as_str(),
                old_state,
                new_state,
                "operator_repair",
                now_ms,
            );
            entry.current_state = new_state;
            entry.last_transition_at = Some(Instant::now());
        }

        Ok(Some(old_state))
    }

    /// Complete an operator convergence repair that entered `Converging`,
    /// guaranteeing the worker never remains stranded in `Converging` if
    /// independent probes failed, timed out, or yielded empty observations.
    ///
    /// If `any_probe_failed` is true, the worker will NEVER be promoted to
    /// `Ready` even if other closures succeeded, avoiding false-green status
    /// when part of the bound closure set could not be independently verified.
    pub async fn finish_repair_worker(
        &self,
        worker_id: &WorkerId,
        any_probe_failed: bool,
    ) -> ConvergenceDriftState {
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        let mut state_guard = self.state.write().await;
        let obs_guard = self.observations.read().await;
        let mut trans_guard = self.transitions.write().await;

        let Some(entry) = state_guard.get_mut(worker_id.as_str()) else {
            return ConvergenceDriftState::Stale;
        };
        if entry.current_state != ConvergenceDriftState::Converging {
            return entry.current_state;
        }
        let worker_obs = obs_guard.get(worker_id.as_str());
        let any_obs = worker_obs.is_some_and(|m| !m.is_empty());
        let any_failing = worker_obs.is_some_and(|m| m.values().any(|o| o.failure.is_some()));
        let new_state = if !entry.missing_repos.is_empty() || any_failing {
            ConvergenceDriftState::Drifting
        } else if any_probe_failed || !any_obs || entry.required_repos.is_empty() {
            ConvergenceDriftState::Stale
        } else {
            ConvergenceDriftState::Ready
        };
        self.record_transition_locked(
            &mut trans_guard,
            worker_id.as_str(),
            ConvergenceDriftState::Converging,
            new_state,
            "operator_repair_complete",
            now_ms,
        );
        entry.current_state = new_state;
        entry.last_transition_at = Some(now_inst);
        entry.last_status_check_unix_ms = now_ms;
        if new_state == ConvergenceDriftState::Ready {
            entry.reset_budgets(&self.reconciliation);
        }
        entry.current_state
    }

    /// Operator repair: force-reset a worker's convergence state to Drifting
    /// (or Stale if no required repos are known — never Ready) with fresh
    /// budgets. Bypasses hysteresis since this is a deliberate action.
    ///
    /// Returns the previous drift state, or `None` if the worker is not tracked.
    pub async fn repair_worker(&self, worker_id: &WorkerId) -> Option<ConvergenceDriftState> {
        let reconciliation = self.reconciliation;
        let mut state = self.state.write().await;
        let mut observations = self.observations.write().await;
        let mut bound_closures = self.bound_closures.write().await;
        let entry = state.get_mut(worker_id.as_str())?;

        let old_state = entry.current_state;

        // Invalidate cached closure observations, clear revision baselines/backoff
        // so the next background refresh probes freshly, and reset budgets.
        observations.remove(worker_id.as_str());
        if let Some(worker_bound) = bound_closures.get_mut(worker_id.as_str()) {
            for bound in worker_bound.values_mut() {
                bound.consecutive_probe_failures = 0;
                bound.next_probe_after_unix_ms = 0;
                bound.observed_revisions.clear();
            }
        }
        entry.synced_repos.clear();
        entry.missing_repos = entry.required_repos.clone();
        entry.reset_budgets(&reconciliation);

        let new_state = if entry.required_repos.is_empty() {
            ConvergenceDriftState::Stale
        } else {
            ConvergenceDriftState::Drifting
        };

        if new_state != old_state {
            let now_ms = current_unix_ms();

            let mut transitions = self.transitions.write().await;
            self.record_transition_locked(
                &mut transitions,
                worker_id.as_str(),
                old_state,
                new_state,
                "operator_repair",
                now_ms,
            );
            entry.current_state = new_state;
            entry.last_transition_at = Some(Instant::now());
        }

        Some(old_state)
    }

    /// Prune cached convergence state for workers that are no longer registered
    /// in the live worker pool, keeping per-daemon memory bounded.
    pub async fn prune_removed_workers(&self, active_pool_ids: &std::collections::HashSet<String>) {
        let mut state = self.state.write().await;
        let mut obs = self.observations.write().await;
        let mut bound = self.bound_closures.write().await;
        let mut trans = self.transitions.write().await;
        state.retain(|k, _| active_pool_ids.contains(k));
        obs.retain(|k, _| active_pool_ids.contains(k));
        bound.retain(|k, _| active_pool_ids.contains(k));
        trans.retain(|k, _| active_pool_ids.contains(k));
    }

    /// Check if convergence budgets allow another attempt for a worker.
    pub async fn has_budget(&self, worker_id: &WorkerId) -> bool {
        let state = self.state.read().await;
        state
            .get(worker_id.as_str())
            .map(|s| s.attempt_budget_remaining > 0 && s.time_budget_remaining_ms > 0)
            .unwrap_or(true) // No state yet = budgets not consumed
    }

    // ── Background Refresh Support (bd-vvmd.3.4) ──────────────────────

    /// Return active canonical bound closures for `worker_id` that are due for
    /// read-only background refresh at `now_unix_ms`, ordered most-recently
    /// active first. Closures inactive past `inactive_ttl_ms` are pruned and
    /// never polled; closures in probe-failure backoff are skipped until their
    /// backoff window expires.
    pub async fn active_bound_closures(
        &self,
        worker_id: &WorkerId,
        now_unix_ms: i64,
        inactive_ttl_ms: i64,
    ) -> Vec<BoundClosure> {
        let mut bound_guard = self.bound_closures.write().await;
        let Some(worker_bound) = bound_guard.get_mut(worker_id.as_str()) else {
            return Vec::new();
        };
        worker_bound
            .retain(|_, c| now_unix_ms.saturating_sub(c.last_active_unix_ms) <= inactive_ttl_ms);
        if worker_bound.is_empty() {
            bound_guard.remove(worker_id.as_str());
            return Vec::new();
        }
        let mut due: Vec<BoundClosure> = worker_bound
            .values()
            .filter(|c| c.next_probe_after_unix_ms <= now_unix_ms)
            .cloned()
            .collect();
        due.sort_by(|a, b| {
            b.last_active_unix_ms
                .cmp(&a.last_active_unix_ms)
                .then_with(|| a.closure_key.cmp(&b.closure_key))
        });
        due
    }

    /// Record the result of a strictly read-only background probe for a bound
    /// canonical closure (`bd-vvmd.3.4`).
    ///
    /// Never authorizes repair, never mutates worker sources, never overwrites
    /// an active repair (`Converging`), never clears worker-wide `Failed` state,
    /// and never consumes worker-wide `Failed` budgets (`bd-t1jah`). Detects
    /// both missing directories and unexpected Git HEAD revision drift relative
    /// to the baseline recorded for this bound closure.
    pub async fn record_background_refresh_observation(
        &self,
        worker_id: &WorkerId,
        closure: &BoundClosure,
        outcome: &ClosureProbeOutcome,
        now_unix_ms: i64,
    ) -> ConvergenceDriftState {
        self.record_probe_refresh_observation_inner(worker_id, closure, outcome, now_unix_ms, false)
            .await
    }

    /// Record the result of an independent read-only probe issued as part of an
    /// active operator repair (`bd-vvmd.3.5`). Keeps the worker in `Converging`
    /// while repair is still running; the caller finalizes the state via
    /// [`finish_repair_worker`].
    pub async fn record_repair_refresh_observation(
        &self,
        worker_id: &WorkerId,
        closure: &BoundClosure,
        outcome: &ClosureProbeOutcome,
        now_unix_ms: i64,
    ) -> ConvergenceDriftState {
        self.record_probe_refresh_observation_inner(worker_id, closure, outcome, now_unix_ms, true)
            .await
    }

    async fn record_probe_refresh_observation_inner(
        &self,
        worker_id: &WorkerId,
        closure: &BoundClosure,
        outcome: &ClosureProbeOutcome,
        now_unix_ms: i64,
        from_operator_repair: bool,
    ) -> ConvergenceDriftState {
        let reconciliation = self.reconciliation;
        let now_inst = Instant::now();
        let key = ClosureObservationKey {
            namespace: closure.namespace.clone(),
            closure_key: closure.closure_key.clone(),
        };

        let mut state_guard = self.state.write().await;
        let mut obs_guard = self.observations.write().await;
        let mut bound_guard = self.bound_closures.write().await;
        let mut trans_guard = self.transitions.write().await;

        let current_state = state_guard
            .get(worker_id.as_str())
            .map(|e| e.current_state)
            .unwrap_or(ConvergenceDriftState::Stale);

        // Background probes must never race with or overwrite an in-flight
        // operator repair (`Converging`).
        if !from_operator_repair && current_state == ConvergenceDriftState::Converging {
            return current_state;
        }

        // Ignore probes for closures that were invalidated/pruned or updated to
        // a different closure_version while the probe was in flight.
        let Some(bound) = bound_guard
            .get_mut(worker_id.as_str())
            .and_then(|map| map.get_mut(&key))
            .filter(|b| b.closure_version == closure.closure_version)
        else {
            return current_state;
        };

        // Never overwrite a fresher observation with an older probe result.
        if obs_guard
            .get(worker_id.as_str())
            .and_then(|map| map.get(&key))
            .is_some_and(|existing| existing.observed_at_unix_ms > now_unix_ms)
        {
            return current_state;
        }

        let required_set: BTreeSet<String> = closure.required_repos.iter().cloned().collect();
        let present_set: BTreeSet<String> = outcome
            .present_repos
            .iter()
            .map(|p| normalize_convergence_repo_path(p))
            .filter(|p| required_set.contains(p))
            .collect();
        let mut missing_set: BTreeSet<String> =
            required_set.difference(&present_set).cloned().collect();
        for missing in &outcome.missing_repos {
            let norm = normalize_convergence_repo_path(missing);
            if required_set.contains(&norm) {
                missing_set.insert(norm);
            }
        }

        // Check revision drift against previously recorded baseline revisions
        // on this bound closure. First healthy observation captures baselines;
        // subsequent divergence without an intervening build marks drift.
        let mut drifted_revisions = Vec::new();
        bound.last_probed_unix_ms = now_unix_ms;
        bound.consecutive_probe_failures = 0;
        bound.next_probe_after_unix_ms = 0;
        for repo in &present_set {
            if let Some(current_rev) = outcome
                .revisions
                .get(repo)
                .map(String::as_str)
                .filter(|rev| !rev.is_empty() && *rev != "-")
            {
                if let Some(baseline_rev) = bound.observed_revisions.get(repo) {
                    if baseline_rev != current_rev {
                        drifted_revisions.push(repo.clone());
                        missing_set.insert(repo.clone());
                    }
                } else if missing_set.is_empty() {
                    bound
                        .observed_revisions
                        .insert(repo.clone(), current_rev.to_string());
                }
            }
        }

        let observed_set: BTreeSet<String> =
            present_set.difference(&missing_set).cloned().collect();
        let failure_detail = if !drifted_revisions.is_empty() {
            Some(format!(
                "background probe detected revision drift in {}",
                drifted_revisions.join(", ")
            ))
        } else {
            None
        };

        let worker_obs = obs_guard.entry(worker_id.as_str().to_string()).or_default();
        let prev_failures = worker_obs
            .get(&key)
            .map(|o| o.consecutive_failures)
            .unwrap_or(0);
        let consecutive_failures = if missing_set.is_empty() && failure_detail.is_none() {
            0
        } else {
            prev_failures.saturating_add(1)
        };
        // Synthetic probe observations intentionally use `(build_id=0, report_seq=0)`
        // so they never advance a real build's `(build_id, report_seq)` watermark
        // and cause a later report from that build to be dropped as reordered.
        let record = ClosureObservation {
            namespace: closure.namespace.clone(),
            closure_key: closure.closure_key.clone(),
            closure_version: closure.closure_version.clone(),
            required_repos: required_set,
            observed_repos: observed_set,
            missing_repos: missing_set,
            failure: failure_detail.clone(),
            consecutive_failures,
            build_id: 0,
            report_seq: 0,
            observed_at_unix_ms: now_unix_ms,
            observed_at: now_inst,
        };
        worker_obs.insert(key, record);

        let (hull_required, hull_synced, hull_missing) =
            compute_worker_hull_from_observations(worker_obs);
        let any_closure_failing = worker_obs.values().any(|o| o.failure.is_some());

        let entry = state_guard
            .entry(worker_id.as_str().to_string())
            .or_insert_with(|| WorkerConvergenceState::new(worker_id.as_str(), &reconciliation));
        let drift_state_before = entry.current_state;
        entry.required_repos = hull_required;
        entry.synced_repos = hull_synced;
        entry.missing_repos = hull_missing;
        entry.last_status_check_unix_ms = now_unix_ms;

        // During an active operator repair, stay in `Converging` until
        // `finish_repair_worker` aggregates all closure probe outcomes.
        if from_operator_repair && entry.current_state == ConvergenceDriftState::Converging {
            return entry.current_state;
        }

        let (new_state, reason_code) =
            if !from_operator_repair && entry.current_state == ConvergenceDriftState::Failed {
                // Read-only background probes must never clear worker-wide `Failed`
                // budget exhaustion; operator repair or real build convergence is required.
                (
                    ConvergenceDriftState::Failed,
                    "worker_convergence_failed".to_string(),
                )
            } else if entry.required_repos.is_empty() {
                (
                    ConvergenceDriftState::Stale,
                    "no_required_repos".to_string(),
                )
            } else if !entry.missing_repos.is_empty() || any_closure_failing {
                if !drifted_revisions.is_empty() {
                    (
                        ConvergenceDriftState::Drifting,
                        format!(
                            "background_revision_drift_{}_repos",
                            drifted_revisions.len()
                        ),
                    )
                } else {
                    (
                        ConvergenceDriftState::Drifting,
                        format!("background_missing_{}_repos", entry.missing_repos.len()),
                    )
                }
            } else {
                (
                    ConvergenceDriftState::Ready,
                    "background_refresh_converged".to_string(),
                )
            };

        if new_state != entry.current_state {
            self.record_transition_locked(
                &mut trans_guard,
                worker_id.as_str(),
                entry.current_state,
                new_state,
                &reason_code,
                now_unix_ms,
            );
            entry.current_state = new_state;
            entry.last_transition_at = Some(now_inst);
            if new_state == ConvergenceDriftState::Ready {
                entry.reset_budgets(&reconciliation);
            }
            let outcome_evt = ConvergenceOutcome {
                worker_id: worker_id.as_str().to_string(),
                drift_state_before,
                drift_state_after: new_state,
                synced_count: entry.synced_repos.len() as u32,
                failed_count: entry.missing_repos.len() as u32,
                skipped_count: 0,
                duration_ms: outcome.duration_ms,
                reason_code,
                failure: failure_detail,
                emitted_at_unix_ms: now_unix_ms,
            };
            self.events.emit("repo_convergence.outcome", &outcome_evt);
            let mut outcomes = self.outcomes.write().await;
            if outcomes.len() >= reconciliation.max_outcome_history {
                outcomes.pop_front();
            }
            outcomes.push_back(outcome_evt);
        }

        entry.current_state
    }

    /// Record a read-only background probe failure (timeout, transport error,
    /// missing adapter, or allowlist violation) (`bd-vvmd.3.4`).
    ///
    /// Applies exponential backoff to the bound closure and transitions to an
    /// explicit `Stale` (or `Drifting` if another closure has drift) state on
    /// loss of evidence — never `Ready`, never authorizing repair, and never
    /// clearing or mutating worker-wide `Failed` or in-flight `Converging` state.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_background_probe_failure(
        &self,
        worker_id: &WorkerId,
        closure: &BoundClosure,
        error: &str,
        now_unix_ms: i64,
        base_backoff_ms: u64,
        max_backoff_ms: u64,
    ) -> ConvergenceDriftState {
        let reconciliation = self.reconciliation;
        let now_inst = Instant::now();
        let key = ClosureObservationKey {
            namespace: closure.namespace.clone(),
            closure_key: closure.closure_key.clone(),
        };

        let mut state_guard = self.state.write().await;
        let mut obs_guard = self.observations.write().await;
        let mut bound_guard = self.bound_closures.write().await;
        let mut trans_guard = self.transitions.write().await;

        let current_state = state_guard
            .get(worker_id.as_str())
            .map(|e| e.current_state)
            .unwrap_or(ConvergenceDriftState::Stale);

        let Some(bound) = bound_guard
            .get_mut(worker_id.as_str())
            .and_then(|map| map.get_mut(&key))
            .filter(|b| b.closure_version == closure.closure_version)
        else {
            return current_state;
        };

        // Ignore stale probe failure if a fresher observation already landed.
        if obs_guard
            .get(worker_id.as_str())
            .and_then(|map| map.get(&key))
            .is_some_and(|existing| existing.observed_at_unix_ms > now_unix_ms)
        {
            return current_state;
        }

        bound.last_probed_unix_ms = now_unix_ms;
        bound.consecutive_probe_failures = bound.consecutive_probe_failures.saturating_add(1);
        let shift = bound.consecutive_probe_failures.saturating_sub(1).min(10);
        let backoff_ms = base_backoff_ms
            .saturating_mul(1u64 << shift)
            .min(max_backoff_ms.max(base_backoff_ms));
        let backoff_i64 = i64::try_from(backoff_ms).unwrap_or(i64::MAX);
        bound.next_probe_after_unix_ms = now_unix_ms.saturating_add(backoff_i64);

        // Loss of evidence drops the stale cached observation for this closure.
        let mut empty_after = true;
        let mut remaining_hull = (Vec::new(), Vec::new(), Vec::new());
        let mut remaining_any_failing = false;
        if let Some(worker_obs) = obs_guard.get_mut(worker_id.as_str()) {
            worker_obs.remove(&key);
            empty_after = worker_obs.is_empty();
            if empty_after {
                obs_guard.remove(worker_id.as_str());
            } else {
                remaining_hull = compute_worker_hull_from_observations(worker_obs);
                remaining_any_failing = worker_obs.values().any(|o| o.failure.is_some());
            }
        }

        let entry = state_guard
            .entry(worker_id.as_str().to_string())
            .or_insert_with(|| WorkerConvergenceState::new(worker_id.as_str(), &reconciliation));
        if empty_after {
            entry.synced_repos.clear();
            entry.missing_repos = entry.required_repos.clone();
        } else {
            entry.required_repos = remaining_hull.0;
            entry.synced_repos = remaining_hull.1;
            entry.missing_repos = remaining_hull.2;
        }

        // Preserve worker-wide `Failed` (exhausted budgets) and active operator
        // repair `Converging`; otherwise never stay `Ready` after losing evidence.
        if !matches!(
            entry.current_state,
            ConvergenceDriftState::Failed | ConvergenceDriftState::Converging
        ) {
            let new_state = if empty_after {
                ConvergenceDriftState::Stale
            } else if !entry.missing_repos.is_empty() || remaining_any_failing {
                ConvergenceDriftState::Drifting
            } else {
                ConvergenceDriftState::Stale
            };
            if new_state != entry.current_state {
                let old_state = entry.current_state;
                self.record_transition_locked(
                    &mut trans_guard,
                    worker_id.as_str(),
                    old_state,
                    new_state,
                    "background_probe_failed",
                    now_unix_ms,
                );
                entry.current_state = new_state;
                entry.last_transition_at = Some(now_inst);
            }
        }
        warn!(
            worker = %worker_id,
            closure = %closure.closure_key,
            error = %error,
            state = %entry.current_state,
            "Background repo convergence probe failed; evidence marked stale with backoff"
        );
        entry.current_state
    }

    // ── Test Helpers ──────────────────────────────────────────────────

    /// Allows tests to simulate staleness by backdating the last status check.
    #[cfg(test)]
    async fn set_last_status_check_unix_ms(&self, worker_id: &str, unix_ms: i64) {
        let mut state = self.state.write().await;
        if let Some(entry) = state.get_mut(worker_id) {
            entry.last_status_check_unix_ms = unix_ms;
        }
    }

    /// Allows tests to backdate `last_transition_at` to simulate hysteresis expiry.
    #[cfg(test)]
    async fn set_last_transition_at(&self, worker_id: &str, instant: Option<Instant>) {
        let mut state = self.state.write().await;
        if let Some(entry) = state.get_mut(worker_id) {
            entry.last_transition_at = instant;
        }
    }

    /// Allows tests to backdate keyed observations to simulate deterministic expiry
    /// without wall-clock sleeps.
    #[cfg(test)]
    pub(crate) async fn backdate_observations(&self, worker_id: &str, age: Duration) {
        let mut obs = self.observations.write().await;
        if let Some(worker_obs) = obs.get_mut(worker_id) {
            let age_ms = age.as_millis() as i64;
            for record in worker_obs.values_mut() {
                record.observed_at_unix_ms = record.observed_at_unix_ms.saturating_sub(age_ms);
                if let Some(earlier) = record.observed_at.checked_sub(age) {
                    record.observed_at = earlier;
                }
            }
        }
    }

    // ── Internal Helpers ───────────────────────────────────────────────

    fn record_transition_locked(
        &self,
        transitions: &mut HashMap<String, VecDeque<DriftStateTransition>>,
        worker_id: &str,
        from: ConvergenceDriftState,
        to: ConvergenceDriftState,
        reason: &str,
        now_ms: i64,
    ) {
        let transition = DriftStateTransition {
            from_state: from,
            to_state: to,
            reason_code: reason.to_string(),
            transitioned_at_unix_ms: now_ms,
        };

        info!(
            "Repo convergence transition: {} {} -> {} ({})",
            worker_id, from, to, reason
        );

        self.events
            .emit("repo_convergence.state_changed", &transition);

        let worker_transitions = transitions.entry(worker_id.to_string()).or_default();
        if worker_transitions.len() >= self.reconciliation.max_transition_history {
            worker_transitions.pop_front();
        }
        worker_transitions.push_back(transition);
    }
}

// ── Background Convergence Refresh & Alerting (bd-vvmd.3.4) ────────────────

/// Default interval between convergence loop ticks.
const CONVERGENCE_LOOP_INTERVAL_SECS: u64 = 30;

/// Sustained drift alert threshold: alert if a worker stays Drifting for this
/// many consecutive ticks without improvement.
const SUSTAINED_DRIFT_ALERT_TICKS: u32 = 6;

/// Sustained failure alert threshold: alert if a worker stays Failed for this
/// many consecutive ticks.
const SUSTAINED_FAILURE_ALERT_TICKS: u32 = 2;

/// Alert debounce window: suppress repeat alerts for the same worker within
/// this many ticks after an alert fires.
const ALERT_DEBOUNCE_TICKS: u32 = 10;

/// Active canonical closure bound to a worker by a real admitted build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundClosure {
    pub worker_id: String,
    pub namespace: String,
    pub closure_key: String,
    pub closure_version: String,
    pub required_repos: Vec<String>,
    pub last_active_unix_ms: i64,
    pub last_probed_unix_ms: i64,
    pub consecutive_probe_failures: u32,
    pub next_probe_after_unix_ms: i64,
    pub observed_revisions: BTreeMap<String, String>,
}

/// Strictly read-only observation returned by a [`ConvergenceClosureProber`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClosureProbeOutcome {
    pub present_repos: Vec<String>,
    pub missing_repos: Vec<String>,
    /// Optional Git HEAD revision per canonical repo path (for drift detection).
    pub revisions: BTreeMap<String, String>,
    pub duration_ms: u64,
}

/// Injectable clock for deterministic testing of staleness, backoff, and
/// inactive-closure pruning (`bd-vvmd.3.4`).
pub trait ConvergenceClock: Send + Sync {
    fn now_unix_ms(&self) -> i64;
}

/// Production wall-clock implementation of [`ConvergenceClock`].
#[derive(Debug, Default)]
pub struct SystemConvergenceClock;

impl ConvergenceClock for SystemConvergenceClock {
    fn now_unix_ms(&self) -> i64 {
        current_unix_ms()
    }
}

/// Boxed future alias for read-only background closure probes.
pub type ClosureProbeFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ClosureProbeOutcome, String>> + Send + 'a>>;

/// Strictly read-only probe abstraction for checking bound canonical closures
/// on idle workers without mutating sources or authorizing repair.
pub trait ConvergenceClosureProber: Send + Sync {
    fn probe_closure<'a>(
        &'a self,
        worker: &'a rch_common::WorkerConfig,
        closure: &'a BoundClosure,
        validated_paths: &'a [String],
        timeout: Duration,
    ) -> ClosureProbeFuture<'a>;
}

/// Validate every path in `required_repos` against `allowed_roots` BEFORE any
/// remote read-only probe runs (`bd-vvmd.3.4`). Rejects relative paths, `..`
/// traversal, control characters, root `/`, and any path outside `allowed_roots`.
pub fn validate_probe_paths_against_allowlist(
    required_repos: &[String],
    allowed_roots: &[String],
) -> Result<Vec<String>, String> {
    if required_repos.is_empty() {
        return Err("closure has no required repositories".to_string());
    }
    let normalized_roots: Vec<String> = allowed_roots
        .iter()
        .filter(|root| {
            !root.chars().any(char::is_control)
                && !std::path::Path::new(root)
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
        })
        .map(|root| normalize_convergence_repo_path(root))
        .filter(|root| root.starts_with('/') && root != "/")
        .collect();
    if normalized_roots.is_empty() {
        return Err("convergence probe allowlist contains no valid roots".to_string());
    }

    let mut validated = Vec::with_capacity(required_repos.len());
    for raw in required_repos {
        if raw.chars().any(char::is_control) {
            return Err(format!(
                "repo path contains forbidden control character: {raw:?}"
            ));
        }
        if std::path::Path::new(raw)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!("repo path contains parent traversal: {raw}"));
        }
        let norm = normalize_convergence_repo_path(raw);
        if !norm.starts_with('/') || norm == "/" {
            return Err(format!(
                "repo path must be an absolute non-root path: {raw}"
            ));
        }
        let allowed = normalized_roots
            .iter()
            .any(|root| norm == *root || norm.starts_with(&format!("{root}/")));
        if !allowed {
            return Err(format!(
                "repo path '{norm}' is outside allowed roots {normalized_roots:?}"
            ));
        }
        validated.push(norm);
    }
    validated.sort();
    validated.dedup();
    Ok(validated)
}

/// Build a strictly read-only, pure POSIX sh probe command (RULE 0.75)
/// checking directory presence and optional Git HEAD revision for each allowlisted
/// path in a single SSH roundtrip.
pub fn build_readonly_closure_probe_command(validated_paths: &[String]) -> Result<String, String> {
    let mut quoted = Vec::with_capacity(validated_paths.len());
    for path in validated_paths {
        let escaped = rch_common::shell_escape_value(path).ok_or_else(|| {
            format!("repo path '{path}' cannot be safely shell-escaped for read-only probe")
        })?;
        quoted.push(escaped);
    }
    Ok(format!(
        "for p in {}; do \
            if [ -d \"$p\" ] && [ ! -L \"$p\" ]; then \
                if [ -e \"$p/.git\" ]; then \
                    rev=$(git -C \"$p\" -c safe.directory=\"$p\" rev-parse --verify HEAD 2>/dev/null || printf '-'); \
                else \
                    rev='-'; \
                fi; \
                printf 'PRESENT\\t%s\\t%s\\n' \"$rev\" \"$p\"; \
            else \
                printf 'MISSING\\t-\\t%s\\n' \"$p\"; \
            fi; \
         done",
        quoted.join(" ")
    ))
}

/// Parse stdout emitted by [`build_readonly_closure_probe_command`] into a
/// [`ClosureProbeOutcome`]. Fails closed if stdout is empty, truncated, or
/// omits any requested repository path.
pub fn parse_readonly_closure_probe_output(
    stdout: &str,
    validated_paths: &[String],
    duration_ms: u64,
) -> Result<ClosureProbeOutcome, String> {
    let requested: BTreeSet<String> = validated_paths.iter().cloned().collect();
    let mut present = BTreeSet::new();
    let mut missing = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut revisions = BTreeMap::new();

    for line in stdout.lines() {
        let mut parts = line.splitn(3, '\t');
        let Some(status) = parts.next() else {
            continue;
        };
        let Some(rev) = parts.next() else {
            continue;
        };
        let Some(path) = parts.next() else {
            continue;
        };
        let norm = normalize_convergence_repo_path(path);
        if !requested.contains(&norm) {
            continue;
        }
        match status {
            "PRESENT" => {
                seen.insert(norm.clone());
                missing.remove(&norm);
                present.insert(norm.clone());
                let rev_trimmed = rev.trim();
                if !rev_trimmed.is_empty() && rev_trimmed != "-" {
                    revisions.insert(norm, rev_trimmed.to_string());
                }
            }
            "MISSING" => {
                seen.insert(norm.clone());
                present.remove(&norm);
                revisions.remove(&norm);
                missing.insert(norm);
            }
            _ => {}
        }
    }

    if seen.len() != requested.len() {
        return Err(format!(
            "read-only closure probe returned incomplete status ({}/{} repos reported)",
            seen.len(),
            requested.len()
        ));
    }

    Ok(ClosureProbeOutcome {
        present_repos: present.into_iter().collect(),
        missing_repos: missing.into_iter().collect(),
        revisions,
        duration_ms,
    })
}

/// Production SSH implementation of [`ConvergenceClosureProber`] using pure
/// read-only POSIX sh over `SshPool` (or one-shot `SshClient`).
pub struct SshConvergenceClosureProber {
    ssh_pool: Option<Arc<rch_common::SshPool>>,
}

impl SshConvergenceClosureProber {
    pub fn new(ssh_pool: Option<Arc<rch_common::SshPool>>) -> Self {
        Self { ssh_pool }
    }
}

impl ConvergenceClosureProber for SshConvergenceClosureProber {
    fn probe_closure<'a>(
        &'a self,
        worker: &'a rch_common::WorkerConfig,
        _closure: &'a BoundClosure,
        validated_paths: &'a [String],
        timeout: Duration,
    ) -> ClosureProbeFuture<'a> {
        Box::pin(async move {
            if rch_common::mock::is_mock_enabled() {
                return Err("mock ssh mode skips live background probe".to_string());
            }
            if rch_common::declared_os(&worker.tags).as_deref() == Some("windows") {
                return Err(
                    "posix read-only convergence probe is unsupported on windows workers"
                        .to_string(),
                );
            }
            if validated_paths.is_empty() {
                return Err("no allowlisted paths to probe".to_string());
            }
            let cmd = build_readonly_closure_probe_command(validated_paths)?;
            let started = Instant::now();
            let deadline = tokio::time::Instant::now() + timeout;
            let result = if let Some(pool) = self.ssh_pool.as_ref() {
                pool.run_with_timeout_until(worker, &cmd, timeout, deadline)
                    .await
                    .map_err(|e| format!("ssh pool probe failed: {e}"))?
            } else {
                let ssh_options = rch_common::SshOptions {
                    connect_timeout: timeout,
                    command_timeout: timeout,
                    control_master: false,
                    ..Default::default()
                };
                let mut client = rch_common::SshClient::new(worker.clone(), ssh_options);
                tokio::time::timeout(timeout, client.connect())
                    .await
                    .map_err(|_| "ssh connect timed out".to_string())?
                    .map_err(|e| format!("ssh connect failed: {e}"))?;
                let exec = tokio::time::timeout(timeout, client.execute(&cmd))
                    .await
                    .map_err(|_| "ssh probe timed out".to_string())?
                    .map_err(|e| format!("ssh execute failed: {e}"));
                let _ = client.disconnect().await;
                exec?
            };
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if !result.success() {
                return Err(format!(
                    "read-only probe exited {}: {}",
                    result.exit_code,
                    result.stderr.trim()
                ));
            }
            parse_readonly_closure_probe_output(&result.stdout, validated_paths, duration_ms)
        })
    }
}

/// Per-worker tracking for the convergence loop.
#[derive(Debug, Clone)]
struct LoopWorkerState {
    /// Consecutive ticks in Drifting state.
    drift_ticks: u32,
    /// Consecutive ticks in Failed state.
    failure_ticks: u32,
    /// Ticks remaining in alert suppression window.
    alert_cooldown: u32,
    /// Whether an alert is currently raised for this worker (cleared on recovery).
    alert_active: bool,
    /// Last drift state observed.
    last_state: ConvergenceDriftState,
}

impl LoopWorkerState {
    fn new() -> Self {
        Self {
            drift_ticks: 0,
            failure_ticks: 0,
            alert_cooldown: 0,
            alert_active: false,
            last_state: ConvergenceDriftState::Stale,
        }
    }
}

/// Configuration for the background convergence loop.
#[derive(Debug, Clone)]
pub struct ConvergenceLoopConfig {
    /// Interval between convergence ticks.
    pub interval: Duration,
    /// After how many consecutive drift ticks to emit an alert.
    pub sustained_drift_ticks: u32,
    /// After how many consecutive failure ticks to emit an alert.
    pub sustained_failure_ticks: u32,
    /// Ticks to suppress repeat alerts after one fires.
    pub alert_debounce_ticks: u32,
}

impl Default for ConvergenceLoopConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(CONVERGENCE_LOOP_INTERVAL_SECS),
            sustained_drift_ticks: SUSTAINED_DRIFT_ALERT_TICKS,
            sustained_failure_ticks: SUSTAINED_FAILURE_ALERT_TICKS,
            alert_debounce_ticks: ALERT_DEBOUNCE_TICKS,
        }
    }
}

/// Bounded-traffic, jitter, backoff, and allowlist configuration for periodic
/// background refresh of bound closures (`bd-vvmd.3.4`).
#[derive(Debug, Clone)]
pub struct ConvergenceRefreshConfig {
    /// Maximum concurrent read-only closure probes per tick.
    pub max_concurrent_probes: usize,
    /// Maximum total closure probes issued in a single tick across the fleet.
    pub max_probes_per_tick: usize,
    /// Maximum closure probes issued for any single worker in one tick.
    pub max_probes_per_worker_per_tick: usize,
    /// Per-probe wall-clock timeout.
    pub probe_timeout: Duration,
    /// Closures with no build activity older than this TTL stop being polled.
    pub closure_inactive_ttl_secs: u64,
    /// Initial exponential backoff after a probe failure (ms).
    pub backoff_base_ms: u64,
    /// Maximum exponential backoff after repeated probe failures (ms).
    pub backoff_max_ms: u64,
    /// Maximum deterministic tick jitter added between ticks (ms).
    pub jitter_max_ms: u64,
    /// Explicit root path allowlist for background probes. When non-empty,
    /// every probed repository path must reside under one of these roots.
    pub allowed_roots: Vec<String>,
}

impl Default for ConvergenceRefreshConfig {
    fn default() -> Self {
        Self {
            max_concurrent_probes: 2,
            max_probes_per_tick: 8,
            max_probes_per_worker_per_tick: 2,
            probe_timeout: Duration::from_secs(5),
            closure_inactive_ttl_secs: 1_800,
            backoff_base_ms: 30_000,
            backoff_max_ms: 600_000,
            jitter_max_ms: 3_000,
            allowed_roots: Vec::new(),
        }
    }
}

/// Alert emitted by the convergence loop for sustained drift or failure.
#[derive(Debug, Clone, Serialize)]
pub struct ConvergenceAlert {
    pub worker_id: String,
    pub alert_type: String,
    pub drift_state: String,
    pub consecutive_ticks: u32,
    pub missing_repos: Vec<String>,
    pub remediation: Vec<String>,
    pub emitted_at_unix_ms: i64,
}

/// Recovery event emitted when a previously alerting worker returns to `Ready`.
#[derive(Debug, Clone, Serialize)]
pub struct ConvergenceRecoveryEvent {
    pub worker_id: String,
    pub recovered_at_unix_ms: i64,
}

/// Auditable event emitted for every operator `POST /repo-convergence/repair` attempt
/// (both accepted and refused, `bd-vvmd.3.5`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceRepairAuditEvent {
    pub audit_id: String,
    pub worker_id: String,
    pub action: String,
    pub status: String,
    pub previous_state: String,
    pub new_state: String,
    pub scoped_repos: Vec<String>,
    pub refreshed_from_observation: bool,
    pub probe_error: Option<String>,
    pub timestamp_unix_ms: i64,
}

/// Summary of a single convergence loop tick.
#[derive(Debug, Clone, Serialize)]
pub struct ConvergenceLoopTickSummary {
    pub tick_number: u64,
    pub workers_checked: usize,
    pub workers_skipped_busy: usize,
    pub staleness_checks: usize,
    pub closures_probed: usize,
    pub probe_failures: usize,
    pub allowlist_rejections: usize,
    pub alerts_emitted: usize,
    pub recoveries_emitted: usize,
    pub duration_ms: u64,
}

/// Background convergence loop that periodically refreshes active canonical
/// bound closures on idle workers, runs staleness checks, and emits debounced
/// alerts and recovery events for sustained drift or failure (`bd-vvmd.3.4`).
///
/// Follows workload-aware throttling: workers with active builds (`used_slots > 0`)
/// or non-assignable status are skipped so in-flight compilations are never
/// disturbed. Never polls inactive closures or an empty map, never accesses
/// paths outside the allowlist, and never authorizes repair.
pub struct ConvergenceLoop {
    convergence: Arc<RepoConvergenceService>,
    pool: crate::workers::WorkerPool,
    events: EventBus,
    alert_manager: Option<Arc<AlertManager>>,
    prober: Option<Arc<dyn ConvergenceClosureProber>>,
    clock: Arc<dyn ConvergenceClock>,
    config: ConvergenceLoopConfig,
    refresh_config: ConvergenceRefreshConfig,
    shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    tick_number: u64,
    tracker: HashMap<String, LoopWorkerState>,
}

impl ConvergenceLoop {
    /// Create a new convergence loop.
    pub fn new(
        convergence: Arc<RepoConvergenceService>,
        pool: crate::workers::WorkerPool,
        events: EventBus,
        config: ConvergenceLoopConfig,
    ) -> Self {
        Self {
            convergence,
            pool,
            events,
            alert_manager: None,
            prober: None,
            clock: Arc::new(SystemConvergenceClock),
            config,
            refresh_config: ConvergenceRefreshConfig::default(),
            shutdown_rx: None,
            tick_number: 0,
            tracker: HashMap::new(),
        }
    }

    /// Wire the daemon [`AlertManager`] so sustained drift/failure alerts and
    /// recoveries surface in `/status` and webhooks.
    #[must_use]
    pub fn with_alert_manager(mut self, alert_manager: Arc<AlertManager>) -> Self {
        self.alert_manager = Some(alert_manager);
        self
    }

    /// Attach a read-only [`ConvergenceClosureProber`] for refreshing active
    /// bound canonical closures on idle workers.
    #[must_use]
    pub fn with_prober(mut self, prober: Arc<dyn ConvergenceClosureProber>) -> Self {
        self.prober = Some(prober);
        self
    }

    /// Inject a deterministic [`ConvergenceClock`] (used by unit/integration tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn ConvergenceClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Configure bounded concurrency, budgets, jitter, backoff, and allowlist.
    #[must_use]
    pub fn with_refresh_config(mut self, refresh_config: ConvergenceRefreshConfig) -> Self {
        self.refresh_config = refresh_config;
        self
    }

    /// Attach a shutdown watch channel for clean cancellation on daemon exit.
    #[must_use]
    pub fn with_shutdown(mut self, shutdown_rx: tokio::sync::watch::Receiver<bool>) -> Self {
        self.shutdown_rx = Some(shutdown_rx);
        self
    }

    fn is_shutdown(&self) -> bool {
        self.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow())
    }

    fn deterministic_jitter_ms(&self) -> u64 {
        let max_ms = self.refresh_config.jitter_max_ms;
        if max_ms == 0 {
            return 0;
        }
        // Simple deterministic splitmix64 step over tick_number so ticks
        // spread out without requiring a CSPRNG dependency.
        let mut x = self
            .tick_number
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        if let Some(modulus) = max_ms.checked_add(1) {
            x % modulus
        } else {
            x
        }
    }

    /// Start the background convergence loop with bounded jitter and clean
    /// shutdown cancellation. Returns a `JoinHandle`.
    pub fn start(mut self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            info!(
                interval_secs = self.config.interval.as_secs(),
                max_concurrent_probes = self.refresh_config.max_concurrent_probes,
                max_probes_per_tick = self.refresh_config.max_probes_per_tick,
                "Background repo convergence loop started"
            );

            let mut shutdown_rx = self.shutdown_rx.clone();
            loop {
                if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                    info!("Background repo convergence loop shutting down");
                    break;
                }
                let sleep_dur =
                    self.config.interval + Duration::from_millis(self.deterministic_jitter_ms());
                if let Some(ref mut rx) = shutdown_rx {
                    tokio::select! {
                        _ = tokio::time::sleep(sleep_dur) => {}
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                info!("Background repo convergence loop cancelled for shutdown");
                                break;
                            }
                        }
                    }
                } else {
                    tokio::time::sleep(sleep_dur).await;
                }
                if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                    info!("Background repo convergence loop shutting down");
                    break;
                }
                self.tick().await;
            }
        })
    }

    fn effective_allowed_roots(&self, _closure: &BoundClosure) -> Vec<String> {
        self.refresh_config.allowed_roots.clone()
    }

    /// Execute a single convergence tick. Public for deterministic testing.
    pub async fn tick(&mut self) -> ConvergenceLoopTickSummary {
        self.tick_number += 1;

        let tick_start = Instant::now();
        let now_ms = self.clock.now_unix_ms();
        let mut workers_checked: usize = 0;
        let mut workers_skipped_busy: usize = 0;
        let mut closures_probed: usize = 0;
        let mut probe_failures: usize = 0;
        let mut allowlist_rejections: usize = 0;
        let mut alerts_emitted: usize = 0;
        let mut recoveries_emitted: usize = 0;

        // 1. Run staleness checks for all tracked workers.
        self.convergence.check_staleness().await;

        // 2. Snapshot pool workers and separate idle assignable workers from
        // busy or offline workers (workload-aware throttling).
        let pool_workers = self.pool.all_workers().await;
        let mut idle_workers: Vec<(WorkerId, rch_common::WorkerConfig)> = Vec::new();
        for worker in &pool_workers {
            let cfg = worker.config.read().await.clone();
            if worker.used_slots() > 0 {
                workers_skipped_busy += 1;
                continue;
            }
            let status = worker.status().await;
            if matches!(
                status,
                rch_common::WorkerStatus::Disabled
                    | rch_common::WorkerStatus::Drained
                    | rch_common::WorkerStatus::Draining
                    | rch_common::WorkerStatus::Unreachable
            ) {
                continue;
            }
            idle_workers.push((cfg.id.clone(), cfg));
        }

        // 3. Bounded, allowlist-checked read-only refresh of active bound
        // closures only (recently active projects first; 0 traffic when empty).
        if let Some(prober) = self.prober.as_ref().cloned()
            && !self.is_shutdown()
            && self.refresh_config.max_probes_per_tick > 0
            && self.refresh_config.max_probes_per_worker_per_tick > 0
        {
            let inactive_ttl_ms = i64::try_from(
                self.refresh_config
                    .closure_inactive_ttl_secs
                    .saturating_mul(1_000),
            )
            .unwrap_or(i64::MAX);
            let mut scheduled: Vec<(rch_common::WorkerConfig, BoundClosure)> = Vec::new();
            for (wid, cfg) in &idle_workers {
                if rch_common::declared_os(&cfg.tags).as_deref() == Some("windows") {
                    continue;
                }
                if self.convergence.get_drift_state(wid).await == ConvergenceDriftState::Converging
                {
                    continue;
                }
                let active = self
                    .convergence
                    .active_bound_closures(wid, now_ms, inactive_ttl_ms)
                    .await;
                for closure in active
                    .into_iter()
                    .take(self.refresh_config.max_probes_per_worker_per_tick)
                {
                    scheduled.push((cfg.clone(), closure));
                }
            }
            // Reconcile recently active projects first across the fleet.
            scheduled.sort_by(|a, b| {
                b.1.last_active_unix_ms
                    .cmp(&a.1.last_active_unix_ms)
                    .then_with(|| a.1.worker_id.cmp(&b.1.worker_id))
                    .then_with(|| a.1.closure_key.cmp(&b.1.closure_key))
            });
            scheduled.truncate(self.refresh_config.max_probes_per_tick);

            let semaphore = Arc::new(tokio::sync::Semaphore::new(
                self.refresh_config.max_concurrent_probes.max(1),
            ));
            let mut join_set: tokio::task::JoinSet<(
                WorkerId,
                BoundClosure,
                Result<ClosureProbeOutcome, String>,
            )> = tokio::task::JoinSet::new();

            for (cfg, closure) in scheduled {
                if self.is_shutdown() {
                    break;
                }
                let allowed_roots = self.effective_allowed_roots(&closure);
                let validated_paths = match validate_probe_paths_against_allowlist(
                    &closure.required_repos,
                    &allowed_roots,
                ) {
                    Ok(paths) => paths,
                    Err(err) => {
                        allowlist_rejections += 1;
                        probe_failures += 1;
                        let wid = cfg.id.clone();
                        self.convergence
                            .record_background_probe_failure(
                                &wid,
                                &closure,
                                &format!("allowlist_violation: {err}"),
                                now_ms,
                                self.refresh_config.backoff_base_ms,
                                self.refresh_config.backoff_max_ms,
                            )
                            .await;
                        continue;
                    }
                };

                let sem = Arc::clone(&semaphore);
                let prober_clone = Arc::clone(&prober);
                let timeout = self.refresh_config.probe_timeout;
                let mut shutdown_rx = self.shutdown_rx.clone();
                join_set.spawn(async move {
                    let wid = cfg.id.clone();
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return (wid, closure, Err("probe semaphore closed".to_string()));
                    };
                    let result = if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                        Err("cancelled for daemon shutdown".to_string())
                    } else {
                        let probe_fut = prober_clone.probe_closure(
                            &cfg,
                            &closure,
                            &validated_paths,
                            timeout,
                        );
                        if let Some(ref mut rx) = shutdown_rx {
                            tokio::select! {
                                res = tokio::time::timeout(timeout, probe_fut) => {
                                    match res {
                                        Ok(inner) => inner,
                                        Err(_) => Err(format!(
                                            "probe timed out after {}ms",
                                            timeout.as_millis()
                                        )),
                                    }
                                }
                                _ = rx.changed() => Err("cancelled for daemon shutdown".to_string()),
                            }
                        } else {
                            match tokio::time::timeout(timeout, probe_fut).await {
                                Ok(inner) => inner,
                                Err(_) => Err(format!(
                                    "probe timed out after {}ms",
                                    timeout.as_millis()
                                )),
                            }
                        }
                    };
                    (wid, closure, result)
                });
            }

            while let Some(joined) = join_set.join_next().await {
                let Ok((wid, closure, outcome)) = joined else {
                    probe_failures += 1;
                    continue;
                };
                closures_probed += 1;
                let probe_now_ms = self.clock.now_unix_ms();
                match outcome {
                    Ok(probe_outcome) => {
                        debug!(
                            worker = %wid,
                            closure = %closure.closure_key,
                            present = probe_outcome.present_repos.len(),
                            missing = probe_outcome.missing_repos.len(),
                            "Background repo convergence probe completed"
                        );
                        self.convergence
                            .record_background_refresh_observation(
                                &wid,
                                &closure,
                                &probe_outcome,
                                probe_now_ms,
                            )
                            .await;
                    }
                    Err(err) => {
                        probe_failures += 1;
                        if !self.is_shutdown() {
                            self.convergence
                                .record_background_probe_failure(
                                    &wid,
                                    &closure,
                                    &err,
                                    probe_now_ms,
                                    self.refresh_config.backoff_base_ms,
                                    self.refresh_config.backoff_max_ms,
                                )
                                .await;
                        }
                    }
                }
            }
        }

        // 4. Evaluate sustained drift/failure alerts and recoveries per idle worker.
        for (worker_id, _cfg) in &idle_workers {
            workers_checked += 1;
            let drift_state = self.convergence.get_drift_state(worker_id).await;

            let entry = self
                .tracker
                .entry(worker_id.as_str().to_string())
                .or_insert_with(LoopWorkerState::new);

            // Decrement alert cooldown.
            if entry.alert_cooldown > 0 {
                entry.alert_cooldown -= 1;
            }

            let mut recovered_from_alert = false;
            match drift_state {
                ConvergenceDriftState::Drifting => {
                    entry.drift_ticks += 1;
                    entry.failure_ticks = 0;
                }
                ConvergenceDriftState::Failed => {
                    entry.failure_ticks += 1;
                    entry.drift_ticks = 0;
                }
                ConvergenceDriftState::Ready => {
                    entry.drift_ticks = 0;
                    entry.failure_ticks = 0;
                    if entry.alert_active {
                        entry.alert_active = false;
                        entry.alert_cooldown = 0;
                        recovered_from_alert = true;
                    }
                }
                _ => {
                    // Converging or Stale: reset consecutive drift/failure ticks.
                    entry.drift_ticks = 0;
                    entry.failure_ticks = 0;
                }
            }
            entry.last_state = drift_state;

            if recovered_from_alert {
                let recovery = ConvergenceRecoveryEvent {
                    worker_id: worker_id.as_str().to_string(),
                    recovered_at_unix_ms: now_ms,
                };
                info!(
                    worker_id = %worker_id,
                    "Repo convergence recovered to Ready; clearing active drift alert"
                );
                self.events.emit("repo_convergence.recovered", &recovery);
                if let Some(ref mgr) = self.alert_manager {
                    mgr.handle_repo_convergence_recovered(worker_id.as_str());
                }
                recoveries_emitted += 1;
                continue;
            }

            // Determine if alert should fire. Capture needed data before borrowing self.
            let alert_info = if entry.alert_cooldown == 0 {
                if entry.drift_ticks >= self.config.sustained_drift_ticks {
                    Some(("sustained_drift", entry.drift_ticks, entry.last_state))
                } else if entry.failure_ticks >= self.config.sustained_failure_ticks {
                    Some(("convergence_failure", entry.failure_ticks, entry.last_state))
                } else {
                    None
                }
            } else {
                None
            };

            if let Some((alert_type, ticks, _state)) = alert_info {
                let alert = Self::build_alert_static(
                    &self.convergence,
                    worker_id,
                    alert_type,
                    ticks,
                    now_ms,
                )
                .await;
                warn!(
                    worker_id = %alert.worker_id,
                    alert_type = %alert.alert_type,
                    consecutive_ticks = alert.consecutive_ticks,
                    "Convergence alert: {}",
                    alert.alert_type
                );
                self.events.emit("repo_convergence.alert", &alert);
                if let Some(ref mgr) = self.alert_manager {
                    if alert_type == "convergence_failure" {
                        mgr.handle_repo_convergence_failed(
                            worker_id.as_str(),
                            &alert.missing_repos,
                            &alert.remediation,
                        );
                    } else {
                        mgr.handle_repo_convergence_drift(
                            worker_id.as_str(),
                            &alert.missing_repos,
                            &alert.remediation,
                        );
                    }
                }
                if let Some(entry) = self.tracker.get_mut(worker_id.as_str()) {
                    entry.alert_cooldown = self.config.alert_debounce_ticks;
                    entry.alert_active = true;
                }
                alerts_emitted += 1;
            }
        }

        // Clear active alerts for workers removed from the pool and prune
        // daemon convergence state so stale alerts/entries never linger.
        let pool_ids: std::collections::HashSet<String> = {
            let mut ids = std::collections::HashSet::new();
            for w in &pool_workers {
                let cfg = w.config.read().await;
                ids.insert(cfg.id.as_str().to_string());
            }
            ids
        };
        if let Some(ref mgr) = self.alert_manager {
            for (removed_id, state) in &self.tracker {
                if !pool_ids.contains(removed_id) && state.alert_active {
                    mgr.handle_repo_convergence_recovered(removed_id);
                }
            }
        }
        self.tracker.retain(|k, _| pool_ids.contains(k));
        self.convergence.prune_removed_workers(&pool_ids).await;

        let duration_ms = u64::try_from(tick_start.elapsed().as_millis()).unwrap_or(u64::MAX);

        let summary = ConvergenceLoopTickSummary {
            tick_number: self.tick_number,
            workers_checked,
            workers_skipped_busy,
            staleness_checks: pool_workers.len(),
            closures_probed,
            probe_failures,
            allowlist_rejections,
            alerts_emitted,
            recoveries_emitted,
            duration_ms,
        };

        self.events.emit("repo_convergence.loop_tick", &summary);

        if alerts_emitted > 0
            || recoveries_emitted > 0
            || closures_probed > 0
            || self.tick_number <= 1
        {
            info!(
                tick = self.tick_number,
                checked = workers_checked,
                skipped_busy = workers_skipped_busy,
                probed = closures_probed,
                probe_failures = probe_failures,
                alerts = alerts_emitted,
                recoveries = recoveries_emitted,
                duration_ms = duration_ms,
                "Convergence loop tick"
            );
        }

        summary
    }

    async fn build_alert_static(
        convergence: &RepoConvergenceService,
        worker_id: &WorkerId,
        alert_type: &str,
        ticks: u32,
        now_ms: i64,
    ) -> ConvergenceAlert {
        let (missing_repos, remediation) = if let Some(ws) =
            convergence.get_worker_state(worker_id).await
        {
            let missing = ws.missing_repos.clone();
            let mut hints = Vec::new();
            match ws.current_state {
                ConvergenceDriftState::Drifting => {
                    if !missing.is_empty() {
                        hints.push(format!(
                            "Missing {} repo(s): {}",
                            missing.len(),
                            missing.join(", ")
                        ));
                    }
                    hints.push(format!(
                            "Preview with `rch convergence dry-run {}` and repair with `rch convergence repair {}`.",
                            worker_id, worker_id
                        ));
                }
                ConvergenceDriftState::Failed => {
                    hints.push("Convergence budgets exhausted.".into());
                    hints.push(format!(
                        "Run `rch convergence repair {}` to reset budgets and retry convergence.",
                        worker_id
                    ));
                }
                _ => {}
            }
            (missing, hints)
        } else {
            (vec![], vec!["No convergence data available.".into()])
        };

        ConvergenceAlert {
            worker_id: worker_id.as_str().to_string(),
            alert_type: alert_type.to_string(),
            drift_state: convergence.get_drift_state(worker_id).await.to_string(),
            consecutive_ticks: ticks,
            missing_repos,
            remediation,
            emitted_at_unix_ms: now_ms,
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::WorkerConfig;
    use rch_common::test_guard;

    fn test_events() -> EventBus {
        EventBus::new(64)
    }

    fn test_worker_id(name: &str) -> WorkerId {
        WorkerId::new(name)
    }

    /// Drift guard (bd-28xs5): the reconciliation windows/bounds the daemon now
    /// reads from the central `RemediationConfig` (`remediation.reconciliation`)
    /// must match the documented values this module's tests pin (and that the
    /// runtime previously hardcoded as module constants). Fails if either side
    /// drifts.
    #[test]
    fn drift_guard_reconciliation() {
        let _guard = test_guard!();
        let rec = ReconciliationConfig::default();
        assert_eq!(rec.max_attempts, MAX_CONVERGENCE_ATTEMPTS);
        assert_eq!(rec.time_budget_secs, CONVERGENCE_TIME_BUDGET_SECS);
        assert_eq!(rec.state_hysteresis_ms, STATE_HYSTERESIS_MS);
        assert_eq!(rec.max_transition_history, MAX_TRANSITION_HISTORY);
        assert_eq!(rec.max_outcome_history, MAX_OUTCOME_HISTORY);
        assert_eq!(rec.staleness_threshold_secs, STALENESS_THRESHOLD_SECS);
    }

    #[test]
    fn test_convergence_drift_state_display() {
        let _guard = test_guard!();
        assert_eq!(ConvergenceDriftState::Ready.to_string(), "ready");
        assert_eq!(ConvergenceDriftState::Drifting.to_string(), "drifting");
        assert_eq!(ConvergenceDriftState::Converging.to_string(), "converging");
        assert_eq!(ConvergenceDriftState::Failed.to_string(), "failed");
        assert_eq!(ConvergenceDriftState::Stale.to_string(), "stale");
    }

    #[test]
    fn test_compute_required_hull_deduplicates_and_sorts() {
        let _guard = test_guard!();
        let roots = vec![
            "/data/projects/c".to_string(),
            "/data/projects/a".to_string(),
            "/data/projects/b".to_string(),
            "/data/projects/a".to_string(), // duplicate
        ];
        let ctx = RepoConvergenceService::compute_required_hull(&roots);
        assert_eq!(
            ctx.required_repos,
            vec!["/data/projects/a", "/data/projects/b", "/data/projects/c",]
        );
        assert_eq!(ctx.active_build_count, 4);
        assert!(ctx.hull_computed_at_unix_ms > 0);
    }

    #[test]
    fn test_compute_required_hull_empty() {
        let _guard = test_guard!();
        let ctx = RepoConvergenceService::compute_required_hull(&[]);
        assert!(ctx.required_repos.is_empty());
        assert_eq!(ctx.active_build_count, 0);
    }

    #[test]
    fn test_worker_convergence_state_drift_confidence() {
        let _guard = test_guard!();
        let mut ws = WorkerConvergenceState::new("w1", &ReconciliationConfig::default());
        assert_eq!(ws.drift_confidence(), 0.0); // no required repos

        ws.required_repos = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        ws.missing_repos = vec!["b".into(), "d".into()];
        assert!((ws.drift_confidence() - 0.5).abs() < f64::EPSILON);

        ws.missing_repos = vec![];
        assert_eq!(ws.drift_confidence(), 0.0);

        ws.missing_repos = ws.required_repos.clone();
        assert!((ws.drift_confidence() - 1.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn test_service_initial_state_is_stale() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("fresh-worker");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );
    }

    #[tokio::test]
    async fn test_update_required_repos_transitions_to_ready() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w1");

        // All repos synced -> Ready
        svc.update_required_repos(
            &wid,
            vec!["repo_a".into(), "repo_b".into()],
            vec!["repo_a".into(), "repo_b".into()],
        )
        .await;

        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );
    }

    #[tokio::test]
    async fn test_update_required_repos_transitions_to_drifting() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w2");

        // Missing repo_b -> Drifting
        svc.update_required_repos(
            &wid,
            vec!["repo_a".into(), "repo_b".into()],
            vec!["repo_a".into()],
        )
        .await;

        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.missing_repos, vec!["repo_b"]);
    }

    #[tokio::test]
    async fn test_record_convergence_success_transitions_to_ready() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w3");

        // Start with drifting state.
        svc.update_required_repos(
            &wid,
            vec!["repo_a".into()],
            vec![], // missing repo_a
        )
        .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        // Record successful convergence.
        let outcome = svc
            .record_convergence_attempt(&wid, 1, 0, 0, 500, None)
            .await
            .unwrap();
        assert_eq!(outcome.drift_state_before, ConvergenceDriftState::Drifting);
        assert_eq!(outcome.drift_state_after, ConvergenceDriftState::Ready);
        assert_eq!(outcome.synced_count, 1);
        assert!(outcome.failure.is_none());
    }

    #[tokio::test]
    async fn test_record_convergence_failure_stays_drifting_with_budget() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w4");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        let outcome = svc
            .record_convergence_attempt(&wid, 0, 1, 0, 100, Some("rsync timeout".to_string()))
            .await
            .unwrap();
        // Should stay Drifting (still has budget).
        assert_eq!(outcome.drift_state_after, ConvergenceDriftState::Drifting);
        assert!(svc.has_budget(&wid).await);
    }

    #[tokio::test]
    async fn test_convergence_attempt_budget_exhaustion_transitions_to_failed() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w5");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        // Exhaust attempt budget.
        for _ in 0..MAX_CONVERGENCE_ATTEMPTS {
            let _ = svc
                .record_convergence_attempt(&wid, 0, 1, 0, 100, Some("auth failure".to_string()))
                .await;
        }

        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );
        assert!(!svc.has_budget(&wid).await);
    }

    #[tokio::test]
    async fn test_mark_converging() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w6");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        svc.mark_converging(&wid).await;

        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Converging
        );
    }

    #[tokio::test]
    async fn test_convergence_outcome_stored_and_retrievable() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w7");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        svc.record_convergence_attempt(&wid, 1, 0, 0, 200, None)
            .await
            .unwrap();

        let outcomes = svc.get_recent_outcomes(10).await;
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].worker_id, "w7");
        assert_eq!(outcomes[0].synced_count, 1);
    }

    #[tokio::test]
    async fn test_transitions_logged_per_worker() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w8");

        // Stale -> Drifting
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        // Drifting -> Ready (via successful convergence)
        svc.record_convergence_attempt(&wid, 1, 0, 0, 100, None)
            .await
            .unwrap();

        let transitions = svc.get_worker_transitions(&wid).await;
        assert_eq!(transitions.len(), 2);
        assert_eq!(transitions[0].from_state, ConvergenceDriftState::Stale);
        assert_eq!(transitions[0].to_state, ConvergenceDriftState::Drifting);
        assert_eq!(transitions[1].from_state, ConvergenceDriftState::Drifting);
        assert_eq!(transitions[1].to_state, ConvergenceDriftState::Ready);
    }

    #[tokio::test]
    async fn test_partial_failure_keeps_drifting() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w9");

        svc.update_required_repos(&wid, vec!["a".into(), "b".into()], vec![])
            .await;

        // Partial: 1 synced, 1 failed, no fatal error
        let outcome = svc
            .record_convergence_attempt(&wid, 1, 1, 0, 300, None)
            .await
            .unwrap();
        assert_eq!(outcome.drift_state_after, ConvergenceDriftState::Drifting);
    }

    #[tokio::test]
    async fn test_get_all_worker_states() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());

        svc.update_required_repos(&test_worker_id("w10"), vec!["r".into()], vec!["r".into()])
            .await;
        svc.update_required_repos(&test_worker_id("w11"), vec!["r".into()], vec![])
            .await;

        let all = svc.get_all_worker_states().await;
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn test_convergence_error_display() {
        let _guard = test_guard!();
        assert_eq!(
            ConvergenceError::AdapterUnavailable.to_string(),
            "repo_updater adapter unavailable"
        );
        assert_eq!(
            ConvergenceError::TimeBudgetExceeded.to_string(),
            "convergence time budget exceeded"
        );
        assert_eq!(
            ConvergenceError::AttemptBudgetExceeded.to_string(),
            "convergence attempt budget exceeded"
        );
    }

    #[tokio::test]
    async fn test_convergence_events_emitted() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("w12");

        // Trigger a state transition: Stale -> Drifting
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        // Should have emitted a state_changed event.
        let event_json = tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await
            .expect("should receive event within timeout")
            .expect("recv should succeed");
        assert!(event_json.contains("repo_convergence.state_changed"));
    }

    #[tokio::test]
    async fn test_ready_resets_budgets() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w13");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        // Consume one attempt.
        svc.record_convergence_attempt(&wid, 0, 1, 0, 100, Some("fail".into()))
            .await
            .unwrap();

        // Now succeed.
        svc.record_convergence_attempt(&wid, 1, 0, 0, 100, None)
            .await
            .unwrap();

        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.attempt_budget_remaining, MAX_CONVERGENCE_ATTEMPTS);
    }

    // ── bd-3jjc.1: Time-budget exhaustion transitions ────────────────

    #[tokio::test]
    async fn test_time_budget_exhaustion_transitions_to_failed() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("tb1");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        // Single attempt consuming entire time budget.
        let outcome = svc
            .record_convergence_attempt(
                &wid,
                0,
                1,
                0,
                CONVERGENCE_TIME_BUDGET_SECS * 1000 + 1,
                Some("timeout".into()),
            )
            .await
            .unwrap();

        assert_eq!(outcome.drift_state_after, ConvergenceDriftState::Failed);
        assert_eq!(outcome.reason_code, "time_budget_exhausted");
    }

    #[tokio::test]
    async fn test_time_budget_cumulative_drain() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("tb2");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        // First attempt: 50s
        svc.record_convergence_attempt(&wid, 0, 1, 0, 50_000, Some("fail".into()))
            .await
            .unwrap();
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.time_budget_remaining_ms, 70_000); // 120k - 50k

        // Second attempt: 50s
        svc.record_convergence_attempt(&wid, 0, 1, 0, 50_000, Some("fail".into()))
            .await
            .unwrap();
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.time_budget_remaining_ms, 20_000); // 70k - 50k

        // Third attempt: 30s — exceeds remaining
        let outcome = svc
            .record_convergence_attempt(&wid, 0, 1, 0, 30_000, Some("fail".into()))
            .await
            .unwrap();
        assert_eq!(outcome.drift_state_after, ConvergenceDriftState::Failed);
        assert_eq!(outcome.reason_code, "attempt_budget_exhausted");
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.time_budget_remaining_ms, 0); // saturated at 0
    }

    #[tokio::test]
    async fn test_time_and_attempt_budget_simultaneous_exhaustion() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("tb3");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        // Consume 2 of 3 attempts with large durations.
        for _ in 0..2 {
            svc.record_convergence_attempt(&wid, 0, 1, 0, 55_000, Some("fail".into()))
                .await
                .unwrap();
        }

        // Third attempt exhausts both attempt budget and time budget.
        let outcome = svc
            .record_convergence_attempt(&wid, 0, 1, 0, 55_000, Some("fail".into()))
            .await
            .unwrap();
        assert_eq!(outcome.drift_state_after, ConvergenceDriftState::Failed);
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.attempt_budget_remaining, 0);
        assert_eq!(ws.time_budget_remaining_ms, 0);
    }

    #[tokio::test]
    async fn test_time_budget_exact_boundary() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("tb4");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        // Consume exactly the full time budget in one attempt.
        let outcome = svc
            .record_convergence_attempt(
                &wid,
                0,
                1,
                0,
                CONVERGENCE_TIME_BUDGET_SECS * 1000,
                Some("timeout".into()),
            )
            .await
            .unwrap();
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.time_budget_remaining_ms, 0);
        // With time budget at 0 and failure, should transition to Failed.
        assert_eq!(outcome.drift_state_after, ConvergenceDriftState::Failed);
    }

    // ── bd-3jjc.2: History overflow boundaries ───────────────────────

    #[tokio::test]
    async fn test_outcome_history_overflow_evicts_oldest() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());

        // Store MAX_OUTCOME_HISTORY + 1 outcomes across different workers.
        for i in 0..=MAX_OUTCOME_HISTORY {
            let wid = test_worker_id(&format!("oh{i}"));
            svc.update_required_repos(&wid, vec!["r".into()], vec![])
                .await;
            svc.record_convergence_attempt(&wid, 1, 0, 0, 10, None)
                .await
                .unwrap();
        }

        let outcomes = svc.get_recent_outcomes(MAX_OUTCOME_HISTORY + 10).await;
        assert_eq!(outcomes.len(), MAX_OUTCOME_HISTORY);
        // get_recent_outcomes returns reverse-chronological (newest first).
        // Oldest (oh0) should have been evicted; newest should be oh256.
        assert_eq!(outcomes[0].worker_id, format!("oh{MAX_OUTCOME_HISTORY}"));
        // The oldest surviving entry (oh1) should be last.
        assert_eq!(outcomes[MAX_OUTCOME_HISTORY - 1].worker_id, "oh1");
    }

    #[tokio::test]
    async fn test_transition_history_overflow_evicts_oldest() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("th_overflow");

        // Drive more transitions than MAX_TRANSITION_HISTORY by toggling
        // between Drifting and Ready states.
        for i in 0..MAX_TRANSITION_HISTORY + 2 {
            if i % 2 == 0 {
                svc.update_required_repos(
                    &wid,
                    vec!["r".into()],
                    vec![], // → Drifting
                )
                .await;
            } else {
                // Successful convergence → Ready (bypasses hysteresis).
                svc.record_convergence_attempt(&wid, 1, 0, 0, 10, None)
                    .await
                    .unwrap();
            }
        }

        let transitions = svc.get_worker_transitions(&wid).await;
        assert!(transitions.len() <= MAX_TRANSITION_HISTORY);
    }

    #[tokio::test]
    async fn test_outcome_history_fifo_ordering() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());

        for i in 0..5u32 {
            let wid = test_worker_id(&format!("fifo{i}"));
            svc.update_required_repos(&wid, vec!["r".into()], vec![])
                .await;
            svc.record_convergence_attempt(&wid, i + 1, 0, 0, 10, None)
                .await
                .unwrap();
        }

        let outcomes = svc.get_recent_outcomes(10).await;
        assert_eq!(outcomes.len(), 5);
        // get_recent_outcomes returns reverse-chronological (newest first).
        // synced_count should be 5,4,3,2,1.
        for (idx, o) in outcomes.iter().enumerate() {
            assert_eq!(o.synced_count, 5 - (idx as u32));
        }
    }

    #[tokio::test]
    async fn test_get_recent_outcomes_limit() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());

        for i in 0..20u32 {
            let wid = test_worker_id(&format!("lim{i}"));
            svc.update_required_repos(&wid, vec!["r".into()], vec![])
                .await;
            svc.record_convergence_attempt(&wid, 1, 0, 0, 10, None)
                .await
                .unwrap();
        }

        let outcomes = svc.get_recent_outcomes(5).await;
        assert_eq!(outcomes.len(), 5);
    }

    // ── bd-3jjc.17: Hull, drift confidence, and budget arithmetic ────

    #[test]
    fn test_hull_single_root() {
        let _guard = test_guard!();
        let ctx =
            RepoConvergenceService::compute_required_hull(&["/data/projects/solo".to_string()]);
        assert_eq!(ctx.required_repos, vec!["/data/projects/solo"]);
        assert_eq!(ctx.active_build_count, 1);
        // Context ID is timestamp-based, so just verify the format.
        assert!(
            ctx.context_id.starts_with("hull-"),
            "context_id should start with 'hull-'"
        );
        let ts_part = &ctx.context_id["hull-".len()..];
        assert!(
            ts_part.parse::<i64>().is_ok(),
            "context_id suffix should be a numeric timestamp"
        );
    }

    #[test]
    fn test_hull_unicode_repo_names() {
        let _guard = test_guard!();
        let roots = vec![
            "/data/projects/日本語".to_string(),
            "/data/projects/über-project".to_string(),
            "/data/projects/проект".to_string(),
        ];
        let ctx = RepoConvergenceService::compute_required_hull(&roots);
        assert_eq!(ctx.required_repos.len(), 3);
    }

    #[test]
    fn test_hull_very_large_set() {
        let _guard = test_guard!();
        let roots: Vec<String> = (0..500)
            .map(|i| format!("/data/projects/repo_{i:04}"))
            .collect();
        let start = Instant::now();
        let ctx = RepoConvergenceService::compute_required_hull(&roots);
        let elapsed = start.elapsed();
        assert_eq!(ctx.required_repos.len(), 500);
        assert!(
            elapsed.as_millis() < 10,
            "hull computation took {elapsed:?}"
        );
    }

    #[test]
    fn test_drift_confidence_all_missing() {
        let _guard = test_guard!();
        let mut ws = WorkerConvergenceState::new("dc1", &ReconciliationConfig::default());
        ws.required_repos = vec!["a".into(), "b".into(), "c".into()];
        ws.missing_repos = vec!["a".into(), "b".into(), "c".into()];
        assert!((ws.drift_confidence() - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_drift_confidence_none_missing() {
        let _guard = test_guard!();
        let mut ws = WorkerConvergenceState::new("dc2", &ReconciliationConfig::default());
        ws.required_repos = vec!["a".into(), "b".into()];
        ws.missing_repos = vec![];
        assert_eq!(ws.drift_confidence(), 0.0);
    }

    #[test]
    fn test_drift_confidence_empty_required() {
        let _guard = test_guard!();
        let ws = WorkerConvergenceState::new("dc3", &ReconciliationConfig::default());
        // empty required → 0.0, not NaN from division by zero.
        assert_eq!(ws.drift_confidence(), 0.0);
    }

    #[tokio::test]
    async fn test_budget_saturating_sub_no_underflow() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("bsat1");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        // Consume 200000ms from 120000ms budget — should saturate at 0.
        svc.record_convergence_attempt(&wid, 0, 1, 0, 200_000, Some("fail".into()))
            .await
            .unwrap();
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.time_budget_remaining_ms, 0);
    }

    #[tokio::test]
    async fn test_budget_zero_duration_attempt() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("bsat2");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        let initial_budget = CONVERGENCE_TIME_BUDGET_SECS * 1000;
        svc.record_convergence_attempt(&wid, 0, 1, 0, 0, Some("fail".into()))
            .await
            .unwrap();
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.time_budget_remaining_ms, initial_budget);
        assert_eq!(ws.attempt_budget_remaining, MAX_CONVERGENCE_ATTEMPTS - 1);
    }

    // ── bd-3jjc.18: EventBus emission content and JSON schema ────────

    #[tokio::test]
    async fn test_event_json_schema_valid() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("ev1");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        let event_json = tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await
            .expect("should receive event")
            .expect("recv should succeed");

        let parsed: serde_json::Value =
            serde_json::from_str(&event_json).expect("event should be valid JSON");
        assert!(parsed.get("event").is_some(), "missing 'event' field");
        assert!(parsed.get("data").is_some(), "missing 'data' field");
        assert!(
            parsed.get("timestamp").is_some(),
            "missing 'timestamp' field"
        );
    }

    #[tokio::test]
    async fn test_event_field_values_match_transition() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("ev2");

        // Stale -> Drifting
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        let event_json = tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await
            .expect("should receive event")
            .expect("recv should succeed");

        let parsed: serde_json::Value = serde_json::from_str(&event_json).expect("valid JSON");
        let data = parsed.get("data").expect("data field");
        assert_eq!(
            data.get("from_state").and_then(|v| v.as_str()),
            Some("Stale")
        );
        assert_eq!(
            data.get("to_state").and_then(|v| v.as_str()),
            Some("Drifting")
        );
        assert!(data.get("reason_code").is_some());
    }

    #[tokio::test]
    async fn test_no_event_on_noop() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("ev3");

        // First: Stale -> Ready (all synced) — emits event.
        svc.update_required_repos(&wid, vec!["r".into()], vec!["r".into()])
            .await;
        let _ = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await;

        // Second: Ready -> Ready (same repos, no change) — should NOT emit.
        svc.update_required_repos(&wid, vec!["r".into()], vec!["r".into()])
            .await;

        let result = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await;
        assert!(result.is_err(), "should NOT receive event on no-op");
    }

    #[tokio::test]
    async fn test_event_name_convention() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("ev4");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        let event_json = tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await
            .expect("should receive event")
            .expect("recv should succeed");

        let parsed: serde_json::Value = serde_json::from_str(&event_json).expect("valid JSON");
        assert_eq!(
            parsed.get("event").and_then(|v| v.as_str()),
            Some("repo_convergence.state_changed")
        );
    }

    // ── bd-3jjc.3: Hysteresis edge cases ────────────────────────────────

    #[tokio::test]
    async fn test_hysteresis_blocks_rapid_ready_drifting_oscillation() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("hyst1");

        // Stale → Drifting (first update, no hysteresis since last_transition_at=None).
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        // Immediately try Drifting → Ready (all synced). Should be BLOCKED
        // by hysteresis since <5s has elapsed since last transition.
        svc.update_required_repos(&wid, vec!["r".into()], vec!["r".into()])
            .await;
        // State should still be Drifting because hysteresis blocked it.
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting,
            "hysteresis should block rapid Drifting→Ready via update_required_repos"
        );
    }

    #[tokio::test]
    async fn test_hysteresis_does_not_block_convergence_actions() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("hyst2");

        // Stale → Drifting.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        // Immediately record successful convergence — should bypass hysteresis.
        let outcome = svc
            .record_convergence_attempt(&wid, 1, 0, 0, 100, None)
            .await
            .unwrap();
        assert_eq!(
            outcome.drift_state_after,
            ConvergenceDriftState::Ready,
            "record_convergence_attempt should bypass hysteresis"
        );

        // Also verify mark_converging bypasses hysteresis immediately.
        // Ready → Converging should work even though we just transitioned.
        svc.mark_converging(&wid).await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Converging,
            "mark_converging should bypass hysteresis"
        );
    }

    #[tokio::test]
    async fn test_hysteresis_timer_resets_on_transition() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("hyst3");

        // Stale → Drifting.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        // Verify last_transition_at is now set (recently).
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert!(ws.last_transition_at.is_some());
        let first_transition = ws.last_transition_at.unwrap();

        // Bypass hysteresis via deliberate action: Drifting → Ready.
        svc.record_convergence_attempt(&wid, 1, 0, 0, 10, None)
            .await
            .unwrap();

        // Verify last_transition_at was updated.
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert!(ws.last_transition_at.unwrap() >= first_transition);
    }

    #[tokio::test]
    async fn test_hysteresis_allows_after_expiry() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("hyst4");

        // Stale → Drifting.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        // Backdate last_transition_at to simulate hysteresis expiry.
        let expired = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        // Now update_required_repos should allow Drifting → Ready.
        svc.update_required_repos(&wid, vec!["r".into()], vec!["r".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready,
            "should transition after hysteresis expiry"
        );
    }

    // ── bd-3jjc.4: Complete state-machine transition matrix ─────────────

    #[tokio::test]
    async fn test_state_transition_stale_to_drifting() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm1");

        // Initial state is Stale; update with missing repos → Drifting.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        let transitions = svc.get_worker_transitions(&wid).await;
        assert_eq!(transitions.len(), 1);
        assert_eq!(transitions[0].from_state, ConvergenceDriftState::Stale);
        assert_eq!(transitions[0].to_state, ConvergenceDriftState::Drifting);
    }

    #[tokio::test]
    async fn test_state_transition_stale_to_ready() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm2");

        // Initial state is Stale; all repos synced → Ready.
        svc.update_required_repos(&wid, vec!["r".into()], vec!["r".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        let transitions = svc.get_worker_transitions(&wid).await;
        assert_eq!(transitions.len(), 1);
        assert_eq!(transitions[0].from_state, ConvergenceDriftState::Stale);
        assert_eq!(transitions[0].to_state, ConvergenceDriftState::Ready);
    }

    #[tokio::test]
    async fn test_state_transition_drifting_to_converging() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm3");

        // Stale → Drifting.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        // Drifting → Converging via mark_converging.
        svc.mark_converging(&wid).await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Converging
        );

        let transitions = svc.get_worker_transitions(&wid).await;
        assert_eq!(transitions.len(), 2);
        assert_eq!(transitions[1].from_state, ConvergenceDriftState::Drifting);
        assert_eq!(transitions[1].to_state, ConvergenceDriftState::Converging);
    }

    #[tokio::test]
    async fn test_state_transition_drifting_to_ready() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm4");

        // Stale → Drifting.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        // Drifting → Ready via successful convergence.
        svc.record_convergence_attempt(&wid, 1, 0, 0, 10, None)
            .await
            .unwrap();
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );
    }

    #[tokio::test]
    async fn test_state_transition_drifting_to_failed() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm5");

        // Stale → Drifting.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        // Exhaust attempt budget → Failed.
        for _ in 0..MAX_CONVERGENCE_ATTEMPTS {
            svc.record_convergence_attempt(&wid, 0, 1, 0, 10, Some("fail".into()))
                .await
                .unwrap();
        }
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );
    }

    #[tokio::test]
    async fn test_state_transition_converging_to_ready() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm6");

        // Stale → Drifting → Converging.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        svc.mark_converging(&wid).await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Converging
        );

        // Converging → Ready via success.
        svc.record_convergence_attempt(&wid, 1, 0, 0, 10, None)
            .await
            .unwrap();
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );
    }

    #[tokio::test]
    async fn test_state_transition_converging_to_drifting() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm7");

        // Stale → Drifting → Converging.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        svc.mark_converging(&wid).await;

        // Converging → Drifting via failure with budget remaining.
        let outcome = svc
            .record_convergence_attempt(&wid, 0, 1, 0, 10, Some("fail".into()))
            .await
            .unwrap();
        assert_eq!(
            outcome.drift_state_before,
            ConvergenceDriftState::Converging
        );
        assert_eq!(outcome.drift_state_after, ConvergenceDriftState::Drifting);
    }

    #[tokio::test]
    async fn test_state_transition_converging_to_failed() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm8");

        // Stale → Drifting → Converging.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        svc.mark_converging(&wid).await;

        // Exhaust attempt budget from Converging → Failed.
        for _ in 0..MAX_CONVERGENCE_ATTEMPTS {
            svc.record_convergence_attempt(&wid, 0, 1, 0, 10, Some("fail".into()))
                .await
                .unwrap();
        }
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );
    }

    #[tokio::test]
    async fn test_state_transition_ready_to_drifting() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm9");

        // Stale → Ready.
        svc.update_required_repos(&wid, vec!["r".into()], vec!["r".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // Expire hysteresis so update_required_repos can transition.
        let expired = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        // Ready → Drifting (new required repo missing).
        svc.update_required_repos(&wid, vec!["r".into(), "new_repo".into()], vec!["r".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );
    }

    #[tokio::test]
    async fn test_state_no_op_ready_stays_ready() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("sm10");

        // Stale → Ready.
        svc.update_required_repos(&wid, vec!["r".into()], vec!["r".into()])
            .await;
        // Drain the transition event.
        let _ = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await;

        // Expire hysteresis.
        let expired = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        // Same repos, same state → no-op.
        svc.update_required_repos(&wid, vec!["r".into()], vec!["r".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // Verify no event emitted for no-op.
        let result = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await;
        assert!(
            result.is_err(),
            "no event should be emitted for Ready→Ready no-op"
        );
    }

    #[tokio::test]
    async fn test_state_transition_failed_recovery() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm11");

        // Drive to Failed state.
        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;
        for _ in 0..MAX_CONVERGENCE_ATTEMPTS {
            svc.record_convergence_attempt(&wid, 0, 1, 0, 10, Some("fail".into()))
                .await
                .unwrap();
        }
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );

        // Expire hysteresis.
        let expired = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        // New repo set updates can recover from Failed.
        // Failed → Drifting (has missing repos) or Failed → Ready (all synced).
        svc.update_required_repos(
            &wid,
            vec!["new_r".into()],
            vec![], // missing
        )
        .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting,
            "should recover from Failed to Drifting when repos change"
        );
    }

    #[tokio::test]
    async fn test_staleness_transitions_any_to_stale() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("sm12");

        // Start Ready.
        svc.update_required_repos(&wid, vec!["r".into()], vec!["r".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // Backdate status check to simulate staleness.
        let stale_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
            - (STALENESS_THRESHOLD_SECS as i64 * 1000 + 1000);
        svc.set_last_status_check_unix_ms(wid.as_str(), stale_time)
            .await;

        // Expire hysteresis so check_staleness can transition.
        let expired = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        svc.check_staleness().await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale,
            "should transition to Stale after threshold exceeded"
        );
    }

    // ── bd-3jjc.5: Concurrent access safety ─────────────────────────────

    #[tokio::test(flavor = "multi_thread")]
    async fn test_concurrent_updates_different_workers() {
        let _guard = test_guard!();
        let svc = std::sync::Arc::new(RepoConvergenceService::new(test_events()));

        let mut handles = Vec::new();
        for i in 0..10u32 {
            let svc = svc.clone();
            handles.push(tokio::spawn(async move {
                let wid = WorkerId::new(format!("conc_w{i}"));
                svc.update_required_repos(
                    &wid,
                    vec!["r".into()],
                    vec![], // all drifting
                )
                .await;
                svc.record_convergence_attempt(&wid, 1, 0, 0, 10, None)
                    .await
                    .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let all = svc.get_all_worker_states().await;
        assert_eq!(all.len(), 10, "all 10 workers should be tracked");
        for ws in &all {
            assert_eq!(
                ws.current_state,
                ConvergenceDriftState::Ready,
                "worker {} should be Ready",
                ws.worker_id
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_concurrent_read_write_same_worker() {
        let _guard = test_guard!();
        let svc = std::sync::Arc::new(RepoConvergenceService::new(test_events()));
        let wid = test_worker_id("conc_rw");

        svc.update_required_repos(&wid, vec!["r".into()], vec![])
            .await;

        let mut handles = Vec::new();
        // Spawn concurrent readers and writers.
        for i in 0..20u32 {
            let svc = svc.clone();
            let wid = wid.clone();
            if i % 2 == 0 {
                // Writer.
                handles.push(tokio::spawn(async move {
                    svc.record_convergence_attempt(&wid, 1, 0, 0, 1, None)
                        .await
                        .ok();
                }));
            } else {
                // Reader.
                handles.push(tokio::spawn(async move {
                    let _ = svc.get_drift_state(&wid).await;
                    let _ = svc.get_worker_state(&wid).await;
                }));
            }
        }
        for h in handles {
            h.await.unwrap();
        }
        // No panics = success. Verify state is valid.
        let state = svc.get_drift_state(&wid).await;
        assert!(
            matches!(
                state,
                ConvergenceDriftState::Ready
                    | ConvergenceDriftState::Drifting
                    | ConvergenceDriftState::Stale
            ),
            "state should be valid after concurrent access"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_concurrent_state_snapshots() {
        let _guard = test_guard!();
        let svc = std::sync::Arc::new(RepoConvergenceService::new(test_events()));

        // Pre-populate 5 workers.
        for i in 0..5u32 {
            let wid = test_worker_id(&format!("snap{i}"));
            svc.update_required_repos(&wid, vec!["r".into()], vec![])
                .await;
        }

        let mut handles = Vec::new();
        // Concurrent mutations + snapshot reads.
        for i in 0..10u32 {
            let svc = svc.clone();
            handles.push(tokio::spawn(async move {
                if i < 5 {
                    // Mutate.
                    let wid = WorkerId::new(format!("snap{i}"));
                    svc.record_convergence_attempt(&wid, 1, 0, 0, 1, None)
                        .await
                        .ok();
                } else {
                    // Snapshot read.
                    let all = svc.get_all_worker_states().await;
                    // Snapshot should contain between 0 and 5 workers.
                    assert!(all.len() <= 5, "snapshot has too many workers");
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_high_contention_outcome_storage() {
        let _guard = test_guard!();
        let svc = std::sync::Arc::new(RepoConvergenceService::new(test_events()));

        // Pre-create workers.
        for i in 0..50u32 {
            let wid = test_worker_id(&format!("hc{i}"));
            svc.update_required_repos(&wid, vec!["r".into()], vec![])
                .await;
        }

        let mut handles = Vec::new();
        for i in 0..50u32 {
            let svc = svc.clone();
            handles.push(tokio::spawn(async move {
                let wid = WorkerId::new(format!("hc{i}"));
                svc.record_convergence_attempt(&wid, 1, 0, 0, 1, None)
                    .await
                    .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let outcomes = svc.get_recent_outcomes(100).await;
        assert_eq!(outcomes.len(), 50, "all 50 outcomes should be stored");
    }

    // ── bd-3jjc.11: E2E full lifecycle integration test ─────────────────

    #[tokio::test(flavor = "multi_thread")]
    async fn test_e2e_full_lifecycle() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);

        // Step 1-3: Register workers w1 (Ready), w2 (Drifting), w3 (Drifting).
        svc.update_required_repos(
            &test_worker_id("w1"),
            vec!["repo_a".into()],
            vec!["repo_a".into()], // all synced → Ready
        )
        .await;
        svc.update_required_repos(
            &test_worker_id("w2"),
            vec!["repo_a".into(), "repo_b".into()],
            vec!["repo_a".into()], // missing repo_b → Drifting
        )
        .await;
        svc.update_required_repos(
            &test_worker_id("w3"),
            vec!["repo_c".into()],
            vec![], // missing repo_c → Drifting
        )
        .await;

        // Step 4: Verify initial states.
        assert_eq!(
            svc.get_drift_state(&test_worker_id("w1")).await,
            ConvergenceDriftState::Ready
        );
        assert_eq!(
            svc.get_drift_state(&test_worker_id("w2")).await,
            ConvergenceDriftState::Drifting
        );
        assert_eq!(
            svc.get_drift_state(&test_worker_id("w3")).await,
            ConvergenceDriftState::Drifting
        );

        // Step 5: Mark drifting workers converging.
        svc.mark_converging(&test_worker_id("w2")).await;
        svc.mark_converging(&test_worker_id("w3")).await;
        assert_eq!(
            svc.get_drift_state(&test_worker_id("w2")).await,
            ConvergenceDriftState::Converging
        );
        assert_eq!(
            svc.get_drift_state(&test_worker_id("w3")).await,
            ConvergenceDriftState::Converging
        );

        // Step 6: w2 succeeds, w3 fails with budget remaining.
        let w2_outcome = svc
            .record_convergence_attempt(&test_worker_id("w2"), 2, 0, 0, 100, None)
            .await
            .unwrap();
        assert_eq!(w2_outcome.drift_state_after, ConvergenceDriftState::Ready);

        let w3_outcome = svc
            .record_convergence_attempt(
                &test_worker_id("w3"),
                0,
                1,
                0,
                50,
                Some("ssh timeout".into()),
            )
            .await
            .unwrap();
        assert_eq!(
            w3_outcome.drift_state_after,
            ConvergenceDriftState::Drifting
        );

        // Step 7: w3 second attempt succeeds.
        let w3_outcome_2 = svc
            .record_convergence_attempt(&test_worker_id("w3"), 1, 0, 0, 80, None)
            .await
            .unwrap();
        assert_eq!(w3_outcome_2.drift_state_after, ConvergenceDriftState::Ready);

        // Step 8: All Ready.
        let all_states = svc.get_all_worker_states().await;
        assert_eq!(all_states.len(), 3);
        for ws in &all_states {
            assert_eq!(
                ws.current_state,
                ConvergenceDriftState::Ready,
                "worker {} should be Ready",
                ws.worker_id
            );
        }

        // Step 9: Verify events were emitted (drain channel).
        let mut event_count = 0;
        while tokio::time::timeout(Duration::from_millis(50), rx.recv())
            .await
            .is_ok()
        {
            event_count += 1;
        }
        // Expected transitions: w1(Stale→Ready) + w2(Stale→Drifting, Drifting→Converging,
        // Converging→Ready) + w3(Stale→Drifting, Drifting→Converging, Converging→Drifting,
        // Drifting→Ready) = 8 state_changed events + 3 outcome events = 11 total minimum.
        assert!(
            event_count >= 8,
            "expected at least 8 events, got {event_count}"
        );

        // Step 10: Outcomes.
        let outcomes = svc.get_recent_outcomes(10).await;
        assert_eq!(outcomes.len(), 3, "3 convergence attempts recorded");

        // Step 11: Transition history for w3 (most complex path).
        let w3_transitions = svc.get_worker_transitions(&test_worker_id("w3")).await;
        assert!(
            w3_transitions.len() >= 4,
            "w3 should have at least 4 transitions: Stale→Drifting, Drifting→Converging, Converging→Drifting, Drifting→Ready"
        );
    }

    // ── bd-3jjc.16: E2E staleness detection and recovery ────────────────

    #[tokio::test]
    async fn test_e2e_staleness_detection_and_recovery() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("stale_w1");

        // Step 1-2: Register Ready worker.
        svc.update_required_repos(&wid, vec!["repo_a".into()], vec!["repo_a".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // Step 3: Backdate last_status_check_unix_ms to >300s ago.
        let stale_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
            - (STALENESS_THRESHOLD_SECS as i64 * 1000 + 1000);
        svc.set_last_status_check_unix_ms(wid.as_str(), stale_ms)
            .await;

        // Also expire hysteresis so check_staleness can transition.
        let expired = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        // Step 4-5: check_staleness → Stale.
        svc.check_staleness().await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale,
            "worker should be Stale after staleness check"
        );

        // Step 6-7: Expire hysteresis again (check_staleness just set it).
        let expired2 = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired2))
            .await;

        // Refresh via update_required_repos → Ready (all synced).
        svc.update_required_repos(&wid, vec!["repo_a".into()], vec!["repo_a".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready,
            "worker should recover to Ready after refresh"
        );

        // Step 8: Verify transition history: Ready → Stale → Ready.
        let transitions = svc.get_worker_transitions(&wid).await;
        assert!(transitions.len() >= 3);
        // Find the Ready→Stale→Ready sequence.
        let stale_idx = transitions
            .iter()
            .position(|t| t.to_state == ConvergenceDriftState::Stale)
            .expect("should have Stale transition");
        assert_eq!(
            transitions[stale_idx].from_state,
            ConvergenceDriftState::Ready
        );
        assert!(stale_idx + 1 < transitions.len());
        assert_eq!(
            transitions[stale_idx + 1].from_state,
            ConvergenceDriftState::Stale
        );
        assert_eq!(
            transitions[stale_idx + 1].to_state,
            ConvergenceDriftState::Ready
        );
    }

    // ── bd-3jjc.14: E2E concurrent convergence stress test ──────────────

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_e2e_concurrent_convergence_stress() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = std::sync::Arc::new(RepoConvergenceService::new(events));

        // Step 1-2: Spawn 20 tasks.
        let mut handles = Vec::new();
        for i in 0..20u32 {
            let svc = svc.clone();
            handles.push(tokio::spawn(async move {
                let wid = WorkerId::new(format!("stress_{i:02}"));
                // Register with missing repos.
                svc.update_required_repos(
                    &wid,
                    vec!["repo_a".into(), "repo_b".into()],
                    vec!["repo_a".into()], // missing repo_b
                )
                .await;

                // Mark converging.
                svc.mark_converging(&wid).await;

                // Even workers succeed, odd workers fail (with budget remaining).
                if i % 2 == 0 {
                    svc.record_convergence_attempt(&wid, 2, 0, 0, 10, None)
                        .await
                        .unwrap();
                } else {
                    svc.record_convergence_attempt(&wid, 0, 1, 0, 10, Some("fail".into()))
                        .await
                        .unwrap();
                }
            }));
        }

        // Step 3: Await all.
        for h in handles {
            h.await.expect("task should not panic");
        }

        // Step 4a-b: Verify 20 workers tracked.
        let all = svc.get_all_worker_states().await;
        assert_eq!(all.len(), 20, "all 20 workers should be tracked");

        // Step 4c: Even → Ready, Odd → Drifting.
        for ws in &all {
            let idx: u32 = ws
                .worker_id
                .strip_prefix("stress_")
                .unwrap()
                .parse()
                .unwrap();
            let expected = if idx.is_multiple_of(2) {
                ConvergenceDriftState::Ready
            } else {
                ConvergenceDriftState::Drifting
            };
            assert_eq!(
                ws.current_state, expected,
                "worker {} (idx={}) expected {:?}, got {:?}",
                ws.worker_id, idx, expected, ws.current_state
            );
        }

        // Step 4d: 20 outcomes.
        let outcomes = svc.get_recent_outcomes(50).await;
        assert_eq!(outcomes.len(), 20, "should have 20 outcomes");

        // Step 5: Verify events were emitted.
        let mut event_count = 0;
        while tokio::time::timeout(Duration::from_millis(50), rx.recv())
            .await
            .is_ok()
        {
            event_count += 1;
        }
        // Each worker has at least 3 transitions: Stale→Drifting, Drifting→Converging, then result.
        assert!(
            event_count >= 40,
            "expected at least 40 events (20 workers * 2+ transitions + 20 outcomes), got {event_count}"
        );
    }

    // ── bd-3jjc.12: E2E budget exhaustion and recovery ──────────────────

    #[tokio::test]
    async fn test_e2e_budget_exhaustion_and_recovery() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("budget_e2e");

        // Step 1: Register with missing repos → Drifting.
        svc.update_required_repos(
            &wid,
            vec!["repo_a".into()],
            vec![], // missing
        )
        .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        // Steps 2-7: Exhaust attempt budget via mark_converging + fail cycle.
        for attempt in 1..=MAX_CONVERGENCE_ATTEMPTS {
            svc.mark_converging(&wid).await;
            let outcome = svc
                .record_convergence_attempt(
                    &wid,
                    0,
                    1,
                    0,
                    40_000,
                    Some(format!("attempt {attempt} failed")),
                )
                .await
                .unwrap();

            if attempt < MAX_CONVERGENCE_ATTEMPTS {
                assert_eq!(
                    outcome.drift_state_after,
                    ConvergenceDriftState::Drifting,
                    "attempt {attempt}: should stay Drifting"
                );
            } else {
                assert_eq!(
                    outcome.drift_state_after,
                    ConvergenceDriftState::Failed,
                    "attempt {attempt}: should transition to Failed"
                );
            }
        }

        // Verify Failed + budgets exhausted.
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.attempt_budget_remaining, 0);

        // Step 8: Update with CHANGED repo set to recover.
        // Expire hysteresis first.
        let expired = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        svc.update_required_repos(
            &wid,
            vec!["new_repo".into()],
            vec![], // missing
        )
        .await;

        // Step 9: Should recover to Drifting (not stay Failed).
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting,
            "should recover from Failed to Drifting with new repo set"
        );

        // Step 10: Converge successfully.
        svc.mark_converging(&wid).await;
        svc.record_convergence_attempt(&wid, 1, 0, 0, 10, None)
            .await
            .unwrap();

        // Step 11: Verify Ready + budgets reset.
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.attempt_budget_remaining, MAX_CONVERGENCE_ATTEMPTS);
    }

    // ── bd-vvmd.3.8 AC1: Adapter Failure Taxonomy Tests ───────────────

    /// AC1: Timeout scenario — adapter exceeds time budget across multiple
    /// attempts, driving the worker to Failed state.
    #[tokio::test]
    async fn test_adapter_timeout_exhausts_time_budget() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-timeout");

        // Put worker into Drifting state.
        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        // Each attempt consumes a huge chunk of time budget (simulating slow timeouts).
        // Default budget = 120_000ms, we consume 50_000ms each attempt.
        for i in 0..3 {
            let result = svc
                .record_convergence_attempt(
                    &wid,
                    0,
                    1,
                    0,
                    50_000, // 50s per timeout
                    Some(format!("rsync_timeout_attempt_{}", i)),
                )
                .await;
            assert!(result.is_ok(), "Attempt should return Ok even on failure");
            let outcome = result.unwrap();
            assert_eq!(outcome.failed_count, 1);
            assert!(outcome.failure.is_some());
        }

        // After 3 attempts × 50s = 150s consumed (budget was 120s), should be Failed.
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed,
            "Worker should be Failed after time budget exhausted"
        );
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.time_budget_remaining_ms, 0);
    }

    /// AC1: Partial sync results — some repos succeed, some fail.
    /// Worker stays Drifting when budget remains.
    #[tokio::test]
    async fn test_adapter_partial_result_mixed_success_failure() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-partial");

        svc.update_required_repos(
            &wid,
            vec!["repo-a".into(), "repo-b".into(), "repo-c".into()],
            vec![],
        )
        .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        // Adapter returns: 2 synced, 1 auth denied.
        let outcome = svc
            .record_convergence_attempt(
                &wid, 2,     // synced
                1,     // failed
                0,     // skipped
                5_000, // 5s
                None,  // No error string → partial path based on failed_count > 0
            )
            .await
            .unwrap();

        assert_eq!(outcome.synced_count, 2);
        assert_eq!(outcome.failed_count, 1);
        assert_eq!(outcome.reason_code, "partial_failure_1_repos");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting,
            "Partial failure with budget remaining should stay Drifting"
        );

        // Budget should still be available.
        assert!(svc.has_budget(&wid).await);
    }

    /// AC1: Auth failure classification — failure string is preserved in outcome
    /// and worker transitions correctly.
    #[tokio::test]
    async fn test_adapter_auth_failure_classification() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-auth");

        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        let outcome = svc
            .record_convergence_attempt(
                &wid,
                0,
                1,
                0,
                2_000,
                Some("auth_credential_expired: token TTL exceeded".into()),
            )
            .await
            .unwrap();

        assert_eq!(
            outcome.failure.as_deref(),
            Some("auth_credential_expired: token TTL exceeded")
        );
        assert_eq!(outcome.reason_code, "sync_failed_retryable");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting,
            "Auth failure with remaining budget should stay Drifting"
        );
    }

    /// AC1: Network failure (SSH unreachable) — retryable failure, stays Drifting.
    #[tokio::test]
    async fn test_adapter_network_failure_ssh_unreachable() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-net");

        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        let outcome = svc
            .record_convergence_attempt(
                &wid,
                0,
                1,
                0,
                1_000,
                Some("connection_refused: ssh port 22 unreachable".into()),
            )
            .await
            .unwrap();

        assert!(outcome.failure.is_some());
        assert_eq!(outcome.reason_code, "sync_failed_retryable");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );
        assert!(
            svc.has_budget(&wid).await,
            "Network failure is retryable, budget should remain"
        );
    }

    /// AC1: Adapter unavailable (binary not found) — repeated failures exhaust
    /// attempt budget, driving to Failed.
    #[tokio::test]
    async fn test_adapter_unavailable_exhausts_attempt_budget() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-nobin");

        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        // Exhaust all 3 attempts with "command not found" failures.
        for _ in 0..MAX_CONVERGENCE_ATTEMPTS {
            let _ = svc
                .record_convergence_attempt(
                    &wid,
                    0,
                    1,
                    0,
                    100,
                    Some("ru: command not found (exit 127)".into()),
                )
                .await;
        }

        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed,
            "Should be Failed after exhausting attempt budget"
        );
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.attempt_budget_remaining, 0);
        assert!(!svc.has_budget(&wid).await, "Budget should be exhausted");
    }

    /// AC1: Exit code mapping — verify outcomes track failure reasons correctly
    /// when different failure strings indicate different root causes.
    #[tokio::test]
    async fn test_adapter_failure_reason_codes_differentiated() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-codes");

        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        // Attempt 1: auth failure.
        let o1 = svc
            .record_convergence_attempt(&wid, 0, 1, 0, 1_000, Some("auth_failure".into()))
            .await
            .unwrap();
        assert_eq!(o1.reason_code, "sync_failed_retryable");

        // Attempt 2: timeout.
        let o2 = svc
            .record_convergence_attempt(&wid, 0, 1, 0, 30_000, Some("timeout".into()))
            .await
            .unwrap();
        assert_eq!(o2.reason_code, "sync_failed_retryable");

        // Attempt 3: final failure (budget exhausted).
        let o3 = svc
            .record_convergence_attempt(&wid, 0, 1, 0, 1_000, Some("connection_refused".into()))
            .await
            .unwrap();
        assert_eq!(o3.reason_code, "attempt_budget_exhausted");

        // All outcomes are stored.
        let outcomes = svc.get_recent_outcomes(10).await;
        assert_eq!(outcomes.len(), 3);
        // Most recent first.
        assert_eq!(outcomes[0].failure.as_deref(), Some("connection_refused"));
        assert_eq!(outcomes[1].failure.as_deref(), Some("timeout"));
        assert_eq!(outcomes[2].failure.as_deref(), Some("auth_failure"));
    }

    /// AC1: Zero-duration timeout attempt shouldn't consume time budget but
    /// still consumes attempt budget.
    #[tokio::test]
    async fn test_adapter_zero_duration_failure_consumes_only_attempt_budget() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-zero");

        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        let ws_before = svc.get_worker_state(&wid).await.unwrap();
        let time_before = ws_before.time_budget_remaining_ms;

        let _ = svc
            .record_convergence_attempt(
                &wid,
                0,
                1,
                0,
                0, // zero duration
                Some("instant_reject".into()),
            )
            .await;

        let ws_after = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(
            ws_after.time_budget_remaining_ms, time_before,
            "Zero-duration attempt should not consume time budget"
        );
        assert_eq!(
            ws_after.attempt_budget_remaining,
            MAX_CONVERGENCE_ATTEMPTS - 1,
            "Should consume one attempt"
        );
    }

    /// AC1: Skipped repos are tracked correctly in outcome.
    #[tokio::test]
    async fn test_adapter_skipped_repos_tracked_in_outcome() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-skip");

        svc.update_required_repos(&wid, vec!["repo-a".into(), "repo-b".into()], vec![])
            .await;

        let outcome = svc
            .record_convergence_attempt(&wid, 1, 0, 1, 3_000, None)
            .await
            .unwrap();

        assert_eq!(outcome.synced_count, 1);
        assert_eq!(outcome.skipped_count, 1);
        assert_eq!(outcome.failed_count, 0);
        assert_eq!(outcome.reason_code, "sync_complete");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready,
            "No failures means Ready"
        );
    }

    // ── bd-vvmd.3.8 AC4: Fail-Open Semantics Tests ────────────────────

    /// AC4: Failed convergence does NOT prevent querying state — fail-open
    /// means callers can still check and decide.
    #[tokio::test]
    async fn test_fail_open_failed_state_still_queryable() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-failq");

        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        // Exhaust budgets.
        for _ in 0..MAX_CONVERGENCE_ATTEMPTS {
            let _ = svc
                .record_convergence_attempt(&wid, 0, 1, 0, 10_000, Some("fail".into()))
                .await;
        }

        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );

        // State is still fully queryable.
        let ws = svc.get_worker_state(&wid).await;
        assert!(ws.is_some(), "Failed worker state must still be queryable");
        let ws = ws.unwrap();
        assert_eq!(ws.current_state, ConvergenceDriftState::Failed);
        assert_eq!(ws.attempt_budget_remaining, 0);
        assert!(!ws.missing_repos.is_empty());
    }

    /// AC4: Stale worker (no convergence data) returns Stale, which callers
    /// interpret as fail-open.
    #[tokio::test]
    async fn test_fail_open_unknown_worker_returns_stale() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-unknown");

        // Never registered — should return Stale.
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale,
            "Unknown worker should return Stale (fail-open)"
        );

        // get_worker_state returns None for unknown workers.
        assert!(svc.get_worker_state(&wid).await.is_none());

        // has_budget returns true for unknown workers (budgets not consumed).
        assert!(
            svc.has_budget(&wid).await,
            "Unknown worker should have budget (never consumed)"
        );
    }

    /// AC4: Failed worker can recover when repo set changes — budgets reset
    /// on transition to Ready.
    #[tokio::test]
    async fn test_fail_open_failed_worker_recovers_on_repo_change() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-recover");

        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        // Drive to Failed.
        for _ in 0..MAX_CONVERGENCE_ATTEMPTS {
            let _ = svc
                .record_convergence_attempt(&wid, 0, 1, 0, 1_000, Some("fail".into()))
                .await;
        }
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );

        // Expire hysteresis.
        let expired = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        // Update with all repos synced → Ready.
        svc.update_required_repos(&wid, vec!["repo-b".into()], vec!["repo-b".into()])
            .await;

        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready,
            "Failed worker should recover to Ready when repos change"
        );

        // Budgets should be reset.
        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(ws.attempt_budget_remaining, MAX_CONVERGENCE_ATTEMPTS);
        assert_eq!(
            ws.time_budget_remaining_ms,
            CONVERGENCE_TIME_BUDGET_SECS * 1000
        );
    }

    /// AC4: Stale detection + recovery — Ready worker goes Stale after
    /// staleness threshold, then recovers on status update.
    #[tokio::test]
    async fn test_fail_open_stale_detection_and_recovery() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-stale-rec");

        // Set up Ready worker.
        svc.update_required_repos(&wid, vec!["repo-a".into()], vec!["repo-a".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // Backdate last status check to trigger staleness.
        let old_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
            - ((STALENESS_THRESHOLD_SECS as i64 + 60) * 1000);
        svc.set_last_status_check_unix_ms(wid.as_str(), old_ms)
            .await;

        // Expire hysteresis so check_staleness can transition.
        let expired = Instant::now() - Duration::from_millis(STATE_HYSTERESIS_MS + 100);
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        svc.check_staleness().await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale,
            "Worker should be Stale after staleness threshold"
        );

        // Expire hysteresis again for recovery.
        svc.set_last_transition_at(wid.as_str(), Some(expired))
            .await;

        // Refresh status → Ready.
        svc.update_required_repos(&wid, vec!["repo-a".into()], vec!["repo-a".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready,
            "Stale worker should recover to Ready on fresh status update"
        );
    }

    // ── bd-vvmd.3.8 AC5: Structured Log / Event Verification Tests ────

    /// AC5: Verify transition events contain scenario-identifying fields.
    #[tokio::test]
    async fn test_structured_event_contains_scenario_fields() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("w-log");

        // Trigger a state transition.
        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;

        // Read emitted event.
        let msg = rx.try_recv().expect("Should receive state_changed event");
        let parsed: serde_json::Value =
            serde_json::from_str(&msg).expect("Event should be valid JSON");

        // Verify required structured fields.
        assert_eq!(parsed["event"], "repo_convergence.state_changed");
        let data = &parsed["data"];
        assert_eq!(data["from_state"], "Stale", "Must include from_state");
        assert_eq!(data["to_state"], "Drifting", "Must include to_state");
        assert!(data["reason_code"].is_string(), "Must include reason_code");
        assert!(
            data["transitioned_at_unix_ms"].is_number(),
            "Must include timestamp"
        );
    }

    /// AC5: Convergence outcome events include decision-relevant fields.
    #[tokio::test]
    async fn test_structured_outcome_event_contains_decision_fields() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("w-outcome-log");

        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;
        // Drain the state_changed event.
        let _ = rx.try_recv();

        // Record a convergence attempt.
        svc.record_convergence_attempt(&wid, 0, 1, 0, 5_000, Some("ssh_timeout".into()))
            .await
            .unwrap();

        // There should be a state_changed event (Drifting→Drifting is no-op, so
        // no transition event), but there IS an outcome event.
        let msg = rx.try_recv().expect("Should receive outcome event");
        let parsed: serde_json::Value =
            serde_json::from_str(&msg).expect("Event should be valid JSON");

        assert_eq!(parsed["event"], "repo_convergence.outcome");
        let data = &parsed["data"];
        assert_eq!(data["worker_id"], "w-outcome-log");
        assert_eq!(data["synced_count"], 0);
        assert_eq!(data["failed_count"], 1);
        assert_eq!(data["duration_ms"], 5_000);
        assert_eq!(data["reason_code"], "sync_failed_retryable");
        assert_eq!(data["failure"], "ssh_timeout");
        assert!(data["emitted_at_unix_ms"].is_number());
    }

    /// AC5: Verify transition history captures scenario-level audit trail.
    #[tokio::test]
    async fn test_structured_transition_history_audit_trail() {
        let _guard = test_guard!();
        let svc = RepoConvergenceService::new(test_events());
        let wid = test_worker_id("w-audit");

        // Drive through: Stale→Drifting→Converging→Ready.
        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;
        svc.mark_converging(&wid).await;
        svc.record_convergence_attempt(&wid, 1, 0, 0, 1_000, None)
            .await
            .unwrap();

        let transitions = svc.get_worker_transitions(&wid).await;
        assert_eq!(transitions.len(), 3, "Should have 3 transitions");

        // Transition 1: Stale→Drifting.
        assert_eq!(transitions[0].from_state, ConvergenceDriftState::Stale);
        assert_eq!(transitions[0].to_state, ConvergenceDriftState::Drifting);
        assert_eq!(transitions[0].reason_code, "missing_1_repos");

        // Transition 2: Drifting→Converging.
        assert_eq!(transitions[1].from_state, ConvergenceDriftState::Drifting);
        assert_eq!(transitions[1].to_state, ConvergenceDriftState::Converging);
        assert_eq!(transitions[1].reason_code, "sync_started");

        // Transition 3: Converging→Ready.
        assert_eq!(transitions[2].from_state, ConvergenceDriftState::Converging);
        assert_eq!(transitions[2].to_state, ConvergenceDriftState::Ready);
        assert_eq!(transitions[2].reason_code, "sync_complete");

        // All transitions have valid timestamps.
        for t in &transitions {
            assert!(t.transitioned_at_unix_ms > 0, "Timestamp must be set");
        }
    }

    /// AC5: Failed convergence outcome includes remediation-relevant
    /// information (budget exhaustion reason).
    #[tokio::test]
    async fn test_structured_failed_outcome_includes_remediation_info() {
        let _guard = test_guard!();
        let events = test_events();
        let mut rx = events.subscribe();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("w-remed");

        svc.update_required_repos(&wid, vec!["repo-a".into()], vec![])
            .await;
        // Drain state_changed event.
        let _ = rx.try_recv();

        // Exhaust attempt budget.
        for _ in 0..MAX_CONVERGENCE_ATTEMPTS {
            let _ = svc
                .record_convergence_attempt(&wid, 0, 1, 0, 1_000, Some("sync_error".into()))
                .await;
        }

        // The last outcome should indicate budget exhaustion.
        let outcomes = svc.get_recent_outcomes(1).await;
        assert_eq!(outcomes.len(), 1);
        let last = &outcomes[0];
        assert_eq!(last.reason_code, "attempt_budget_exhausted");
        assert_eq!(last.drift_state_after, ConvergenceDriftState::Failed);
        assert!(last.failure.is_some());

        // Verify the final outcome event is emitted with correct fields.
        // Drain all events to find the last outcome event.
        let mut last_outcome_event = None;
        while let Ok(msg) = rx.try_recv() {
            let parsed: serde_json::Value = serde_json::from_str(&msg).unwrap();
            if parsed["event"] == "repo_convergence.outcome" {
                last_outcome_event = Some(parsed);
            }
        }
        let evt = last_outcome_event.expect("Should have outcome event");
        assert_eq!(evt["data"]["reason_code"], "attempt_budget_exhausted");
        assert_eq!(evt["data"]["drift_state_after"], "Failed");
    }

    // ============================================================================
    // Convergence Loop Tests (bd-vvmd.3.4)
    // ============================================================================

    fn make_test_pool_and_loop(
        config: ConvergenceLoopConfig,
    ) -> (
        Arc<RepoConvergenceService>,
        crate::workers::WorkerPool,
        EventBus,
        ConvergenceLoop,
    ) {
        let events = EventBus::new(256);
        let svc = Arc::new(RepoConvergenceService::new(events.clone()));
        let pool = crate::workers::WorkerPool::new();

        let convergence_loop =
            ConvergenceLoop::new(svc.clone(), pool.clone(), events.clone(), config);

        (svc, pool, events, convergence_loop)
    }

    async fn add_test_worker(pool: &crate::workers::WorkerPool, id: &str) {
        pool.add_worker(WorkerConfig {
            id: WorkerId::new(id),
            ..Default::default()
        })
        .await;
    }

    #[tokio::test]
    async fn test_loop_steady_state_no_alerts() {
        // All workers Ready => no alerts emitted across many ticks.
        let config = ConvergenceLoopConfig {
            interval: Duration::from_millis(10),
            sustained_drift_ticks: 3,
            sustained_failure_ticks: 2,
            alert_debounce_ticks: 5,
        };
        let (svc, pool, events, mut cloop) = make_test_pool_and_loop(config);
        let mut rx = events.subscribe();

        add_test_worker(&pool, "w1").await;
        add_test_worker(&pool, "w2").await;

        // Mark both workers Ready.
        svc.update_required_repos(
            &WorkerId::new("w1"),
            vec!["repo-a".into()],
            vec!["repo-a".into()],
        )
        .await;
        svc.update_required_repos(
            &WorkerId::new("w2"),
            vec!["repo-b".into()],
            vec!["repo-b".into()],
        )
        .await;

        // Run 10 ticks.
        for _ in 0..10 {
            let summary = cloop.tick().await;
            assert_eq!(summary.alerts_emitted, 0);
            assert_eq!(summary.workers_checked, 2);
        }

        // Verify only loop_tick events, no alert events.
        let mut alert_count = 0;
        while let Ok(msg) = tokio::time::timeout(Duration::from_millis(5), rx.recv()).await {
            if let Ok(msg) = msg {
                let parsed: serde_json::Value = serde_json::from_str(&msg).unwrap();
                if parsed["event"] == "repo_convergence.alert" {
                    alert_count += 1;
                }
            }
        }
        assert_eq!(alert_count, 0);
    }

    #[tokio::test]
    async fn test_loop_sustained_drift_emits_alert() {
        let config = ConvergenceLoopConfig {
            interval: Duration::from_millis(10),
            sustained_drift_ticks: 3,
            sustained_failure_ticks: 2,
            alert_debounce_ticks: 5,
        };
        let (svc, pool, events, mut cloop) = make_test_pool_and_loop(config);
        let mut rx = events.subscribe();

        add_test_worker(&pool, "drift-w").await;

        // Set worker to Drifting (missing repos).
        svc.update_required_repos(
            &WorkerId::new("drift-w"),
            vec!["repo-x".into(), "repo-y".into()],
            vec![], // none synced
        )
        .await;

        // Tick 1-2: no alert (below threshold).
        for _ in 0..2 {
            let s = cloop.tick().await;
            assert_eq!(s.alerts_emitted, 0);
        }

        // Tick 3: alert should fire (sustained_drift_ticks = 3).
        let s = cloop.tick().await;
        assert_eq!(s.alerts_emitted, 1);

        // Find the alert event.
        let mut found_alert = false;
        while let Ok(msg) = tokio::time::timeout(Duration::from_millis(5), rx.recv()).await {
            if let Ok(msg) = msg {
                let parsed: serde_json::Value = serde_json::from_str(&msg).unwrap();
                if parsed["event"] == "repo_convergence.alert" {
                    assert_eq!(parsed["data"]["alert_type"], "sustained_drift");
                    assert_eq!(parsed["data"]["worker_id"], "drift-w");
                    assert_eq!(parsed["data"]["consecutive_ticks"], 3);
                    assert!(
                        !parsed["data"]["missing_repos"]
                            .as_array()
                            .unwrap()
                            .is_empty()
                    );
                    assert!(!parsed["data"]["remediation"].as_array().unwrap().is_empty());
                    found_alert = true;
                }
            }
        }
        assert!(found_alert, "Expected sustained_drift alert event");
    }

    #[tokio::test]
    async fn test_loop_failure_alert() {
        let config = ConvergenceLoopConfig {
            interval: Duration::from_millis(10),
            sustained_drift_ticks: 6,
            sustained_failure_ticks: 2,
            alert_debounce_ticks: 5,
        };
        let (svc, pool, _events, mut cloop) = make_test_pool_and_loop(config);

        add_test_worker(&pool, "fail-w").await;

        // Put worker into Failed state by exhausting budgets.
        let wid = WorkerId::new("fail-w");
        svc.update_required_repos(&wid, vec!["r1".into()], vec![])
            .await;
        svc.mark_converging(&wid).await;
        // Exhaust attempt budget (3 failures).
        for _ in 0..3 {
            let _ = svc
                .record_convergence_attempt(&wid, 0, 1, 0, 1000, Some("test".into()))
                .await;
            // Re-mark converging for next attempt (except when Failed).
            if svc.get_drift_state(&wid).await != ConvergenceDriftState::Failed {
                svc.mark_converging(&wid).await;
            }
        }
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );

        // Tick 1: no alert.
        let s = cloop.tick().await;
        assert_eq!(s.alerts_emitted, 0);

        // Tick 2: alert fires (sustained_failure_ticks = 2).
        let s = cloop.tick().await;
        assert_eq!(s.alerts_emitted, 1);
    }

    #[tokio::test]
    async fn test_loop_alert_debounce_suppresses_repeats() {
        // debounce_ticks=4 means after alert fires, cooldown is set to 4.
        // Next ticks decrement: 4→3→2→1→0. Ticks with cooldown>0 are suppressed.
        // So 3 ticks suppressed (cooldown 3,2,1), 4th tick cooldown reaches 0 and fires.
        let config = ConvergenceLoopConfig {
            interval: Duration::from_millis(10),
            sustained_drift_ticks: 2,
            sustained_failure_ticks: 2,
            alert_debounce_ticks: 4,
        };
        let (svc, pool, _events, mut cloop) = make_test_pool_and_loop(config);

        add_test_worker(&pool, "bounce-w").await;
        svc.update_required_repos(&WorkerId::new("bounce-w"), vec!["r".into()], vec![])
            .await;

        // Tick 1: no alert (drift_ticks=1, below threshold=2).
        let s = cloop.tick().await;
        assert_eq!(s.alerts_emitted, 0);

        // Tick 2: alert fires (drift_ticks=2, meets threshold).
        let s = cloop.tick().await;
        assert_eq!(s.alerts_emitted, 1);

        // Ticks 3-5: debounce suppresses (cooldown 3,2,1).
        for i in 0..3 {
            let s = cloop.tick().await;
            assert_eq!(s.alerts_emitted, 0, "Tick {} should be debounced", i + 3);
        }

        // Tick 6: cooldown expired (0), alert fires again.
        let s = cloop.tick().await;
        assert_eq!(
            s.alerts_emitted, 1,
            "Alert should fire after debounce window"
        );
    }

    #[tokio::test]
    async fn test_loop_recovery_to_healthy_clears_counters() {
        let config = ConvergenceLoopConfig {
            interval: Duration::from_millis(10),
            sustained_drift_ticks: 3,
            sustained_failure_ticks: 2,
            alert_debounce_ticks: 5,
        };
        let (svc, pool, _events, mut cloop) = make_test_pool_and_loop(config);

        add_test_worker(&pool, "recover-w").await;
        let wid = WorkerId::new("recover-w");

        // Start Drifting.
        svc.update_required_repos(&wid, vec!["r1".into()], vec![])
            .await;

        // 2 drift ticks (below threshold).
        for _ in 0..2 {
            cloop.tick().await;
        }

        // Recover: sync the repos.
        // Need to wait for hysteresis before transitioning back.
        tokio::time::sleep(Duration::from_millis(5100)).await;
        svc.update_required_repos(&wid, vec!["r1".into()], vec!["r1".into()])
            .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // Tick after recovery: no alert, counters reset.
        let s = cloop.tick().await;
        assert_eq!(s.alerts_emitted, 0);

        // Continue ticking many times: never alert (counters were reset).
        for _ in 0..10 {
            let s = cloop.tick().await;
            assert_eq!(s.alerts_emitted, 0);
        }
    }

    #[tokio::test]
    async fn test_loop_workload_aware_throttling_skips_busy_workers() {
        let config = ConvergenceLoopConfig {
            interval: Duration::from_millis(10),
            sustained_drift_ticks: 2,
            sustained_failure_ticks: 2,
            alert_debounce_ticks: 5,
        };
        let (svc, pool, _events, mut cloop) = make_test_pool_and_loop(config);

        add_test_worker(&pool, "busy-w").await;
        add_test_worker(&pool, "idle-w").await;

        // Put both into Drifting state.
        svc.update_required_repos(&WorkerId::new("busy-w"), vec!["r".into()], vec![])
            .await;
        svc.update_required_repos(&WorkerId::new("idle-w"), vec!["r".into()], vec![])
            .await;

        // Make busy-w have active builds.
        let workers = pool.all_workers().await;
        for w in &workers {
            let cfg = w.config.read().await;
            if cfg.id.as_str() == "busy-w" {
                w.reserve_slots(1).await;
            }
        }

        // First tick: busy-w skipped, idle-w checked.
        let s = cloop.tick().await;
        assert_eq!(s.workers_checked, 1);
        assert_eq!(s.workers_skipped_busy, 1);

        // Second tick: idle-w hits threshold, alert fires for idle-w only.
        let s = cloop.tick().await;
        assert_eq!(s.alerts_emitted, 1);
        assert_eq!(s.workers_skipped_busy, 1);
    }

    #[tokio::test]
    async fn test_loop_tick_summary_event_emitted() {
        let config = ConvergenceLoopConfig {
            interval: Duration::from_millis(10),
            sustained_drift_ticks: 100,
            sustained_failure_ticks: 100,
            alert_debounce_ticks: 100,
        };
        let (_svc, pool, events, mut cloop) = make_test_pool_and_loop(config);
        let mut rx = events.subscribe();

        add_test_worker(&pool, "w1").await;

        let summary = cloop.tick().await;
        assert_eq!(summary.tick_number, 1);
        assert_eq!(summary.workers_checked, 1);
        assert_eq!(summary.workers_skipped_busy, 0);
        assert_eq!(summary.staleness_checks, 1);

        // Find loop_tick event.
        let mut found_tick_event = false;
        while let Ok(msg) = tokio::time::timeout(Duration::from_millis(5), rx.recv()).await {
            if let Ok(msg) = msg {
                let parsed: serde_json::Value = serde_json::from_str(&msg).unwrap();
                if parsed["event"] == "repo_convergence.loop_tick" {
                    assert_eq!(parsed["data"]["tick_number"], 1);
                    assert_eq!(parsed["data"]["workers_checked"], 1);
                    found_tick_event = true;
                }
            }
        }
        assert!(found_tick_event, "Expected loop_tick event");
    }

    #[tokio::test]
    async fn test_loop_empty_pool_no_panic() {
        let config = ConvergenceLoopConfig {
            interval: Duration::from_millis(10),
            sustained_drift_ticks: 3,
            sustained_failure_ticks: 2,
            alert_debounce_ticks: 5,
        };
        let (_svc, _pool, _events, mut cloop) = make_test_pool_and_loop(config);

        // Empty pool should not panic and report 0 workers.
        let s = cloop.tick().await;
        assert_eq!(s.workers_checked, 0);
        assert_eq!(s.workers_skipped_busy, 0);
        assert_eq!(s.staleness_checks, 0);
        assert_eq!(s.alerts_emitted, 0);
    }

    #[tokio::test]
    async fn test_loop_config_default_values() {
        let config = ConvergenceLoopConfig::default();
        assert_eq!(config.interval, Duration::from_secs(30));
        assert_eq!(config.sustained_drift_ticks, SUSTAINED_DRIFT_ALERT_TICKS);
        assert_eq!(
            config.sustained_failure_ticks,
            SUSTAINED_FAILURE_ALERT_TICKS
        );
        assert_eq!(config.alert_debounce_ticks, ALERT_DEBOUNCE_TICKS);
    }

    #[tokio::test]
    async fn test_loop_drift_then_failure_switches_counter() {
        // Verify that transitioning from Drifting to Failed resets drift counter
        // and starts counting failure ticks.
        let config = ConvergenceLoopConfig {
            interval: Duration::from_millis(10),
            sustained_drift_ticks: 10,
            sustained_failure_ticks: 2,
            alert_debounce_ticks: 100,
        };
        let (svc, pool, _events, mut cloop) = make_test_pool_and_loop(config);

        add_test_worker(&pool, "df-w").await;
        let wid = WorkerId::new("df-w");

        // Start Drifting.
        svc.update_required_repos(&wid, vec!["r1".into()], vec![])
            .await;

        // 3 drift ticks.
        for _ in 0..3 {
            let s = cloop.tick().await;
            assert_eq!(s.alerts_emitted, 0);
        }

        // Transition to Failed by exhausting budgets.
        svc.mark_converging(&wid).await;
        for _ in 0..3 {
            let _ = svc
                .record_convergence_attempt(&wid, 0, 1, 0, 1000, Some("err".into()))
                .await;
            if svc.get_drift_state(&wid).await != ConvergenceDriftState::Failed {
                svc.mark_converging(&wid).await;
            }
        }
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );

        // Tick 1 in Failed: no alert (need 2 failure ticks).
        let s = cloop.tick().await;
        assert_eq!(s.alerts_emitted, 0);

        // Tick 2 in Failed: alert fires.
        let s = cloop.tick().await;
        assert_eq!(s.alerts_emitted, 1);
    }

    // ── bd-vvmd.3.2: Authenticated keyed closure observations ────────────

    #[allow(clippy::too_many_arguments)]
    fn make_observation(
        worker_id: &str,
        build_id: u64,
        namespace: &str,
        closure_key: &str,
        required: &[&str],
        observed: &[&str],
        missing: &[&str],
        observed_at_unix_ms: i64,
        report_seq: u64,
        daemon_incarnation: Option<&str>,
    ) -> RepoConvergenceObservationRequest {
        let required_repos: Vec<String> = required.iter().map(|s| (*s).to_string()).collect();
        let observed_repos: Vec<String> = observed.iter().map(|s| (*s).to_string()).collect();
        let missing_repos: Vec<String> = missing.iter().map(|s| (*s).to_string()).collect();
        let closure_version =
            rch_common::compute_convergence_closure_version(&required_repos, None);
        RepoConvergenceObservationRequest {
            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
            worker_id: worker_id.to_string(),
            build_id,
            local_wrapper_id: format!("rchw-test-{build_id}"),
            daemon_incarnation: daemon_incarnation.map(ToOwned::to_owned),
            namespace: namespace.to_string(),
            closure_key: closure_key.to_string(),
            closure_version,
            synced_count: observed_repos.len() as u32,
            failed_count: missing_repos.len() as u32,
            skipped_count: 0,
            duration_ms: 42,
            failure: None,
            required_repos,
            observed_repos,
            missing_repos,
            observed_at_unix_ms,
            report_seq,
        }
    }

    #[tokio::test]
    async fn test_no_observations_and_empty_required_never_become_ready_by_timeout() {
        let events = test_events();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("cold-worker");

        // No observations => Stale (unknown), never Ready.
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );
        assert!(svc.get_worker_state(&wid).await.is_none());

        // Passing empty required_repos to update_required_repos must remain Stale, not Ready.
        svc.update_required_repos(&wid, vec![], vec![]).await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );

        // Passing staleness timeout checks on unknown/empty workers must never promote to Ready.
        svc.check_staleness().await;
        svc.expire_stale_observations().await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );

        // Repair on a worker with empty required repos stays Stale, never Ready.
        let prev = svc.repair_worker(&wid).await;
        assert_eq!(prev, Some(ConvergenceDriftState::Stale));
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );
    }

    #[tokio::test]
    async fn test_keyed_observations_disjoint_closures_and_same_package_name_in_two_projects() {
        let events = test_events();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("w-hull");
        let now = current_unix_ms();

        // Project A and Project B both have a sibling directory named `common`,
        // under distinct parent directories. Neither may collide or overwrite the other.
        let obs_a = make_observation(
            "w-hull",
            101,
            "canonical:/data/projects",
            "/data/projects/alpha/app/",
            &["/data/projects/alpha/app", "/data/projects/alpha/common"],
            &["/data/projects/alpha/app", "/data/projects/alpha/common"],
            &[],
            now,
            1,
            Some(svc.daemon_incarnation()),
        );
        let res_a = svc.record_build_observation(&obs_a).await.unwrap();
        assert!(res_a.accepted);
        assert_eq!(res_a.drift_state, ConvergenceDriftState::Ready);

        // Disjoint Project B has `/data/projects/beta/common` missing.
        let obs_b = make_observation(
            "w-hull",
            102,
            "canonical:/data/projects",
            "/data/projects/beta/app",
            &["/data/projects/beta/app", "/data/projects/beta/common"],
            &["/data/projects/beta/app"],
            &["/data/projects/beta/common"],
            now + 10,
            1,
            Some(svc.daemon_incarnation()),
        );
        let res_b = svc.record_build_observation(&obs_b).await.unwrap();
        assert!(res_b.accepted);
        assert_eq!(res_b.drift_state, ConvergenceDriftState::Drifting);

        let ws = svc.get_worker_state(&wid).await.unwrap();
        assert_eq!(
            ws.required_repos,
            vec![
                "/data/projects/alpha/app",
                "/data/projects/alpha/common",
                "/data/projects/beta/app",
                "/data/projects/beta/common",
            ]
        );
        assert_eq!(
            ws.synced_repos,
            vec![
                "/data/projects/alpha/app",
                "/data/projects/alpha/common",
                "/data/projects/beta/app",
            ]
        );
        assert_eq!(ws.missing_repos, vec!["/data/projects/beta/common"]);
        assert_eq!(svc.get_worker_closure_observations(&wid).await.len(), 2);
    }

    #[tokio::test]
    async fn test_reordered_observations_cannot_regress_fresher_state() {
        let events = test_events();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("w-reorder");
        let now = current_unix_ms();

        // Newer converged observation arrives first (reversed repo order produces identical version).
        let v1 = rch_common::compute_convergence_closure_version(
            &[
                "/data/projects/repo-b".to_string(),
                "/data/projects/repo-a".to_string(),
            ],
            None,
        );
        let v2 = rch_common::compute_convergence_closure_version(
            &[
                "/data/projects/repo-a".to_string(),
                "/data/projects/repo-b".to_string(),
            ],
            None,
        );
        assert_eq!(v1, v2, "closure version must be order-independent");

        let newer = make_observation(
            "w-reorder",
            202,
            "canonical:/data/projects",
            "/data/projects/repo-a",
            &["/data/projects/repo-b", "/data/projects/repo-a"],
            &["/data/projects/repo-b", "/data/projects/repo-a"],
            &[],
            now + 50,
            2,
            Some(svc.daemon_incarnation()),
        );
        assert!(svc.record_build_observation(&newer).await.unwrap().accepted);
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // Older build's failing/drifting observation arrives out of order -> ignored.
        let older_build = make_observation(
            "w-reorder",
            201,
            "canonical:/data/projects",
            "/data/projects/repo-a",
            &["/data/projects/repo-a", "/data/projects/repo-b"],
            &["/data/projects/repo-a"],
            &["/data/projects/repo-b"],
            now,
            1,
            Some(svc.daemon_incarnation()),
        );
        let ignored = svc.record_build_observation(&older_build).await.unwrap();
        assert!(!ignored.accepted);
        assert_eq!(ignored.reason, "stale_reordered_observation");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // Same build with lower report_seq also rejected.
        let older_seq = make_observation(
            "w-reorder",
            202,
            "canonical:/data/projects",
            "/data/projects/repo-a",
            &["/data/projects/repo-a", "/data/projects/repo-b"],
            &["/data/projects/repo-a"],
            &["/data/projects/repo-b"],
            now + 50,
            1,
            Some(svc.daemon_incarnation()),
        );
        let ignored_seq = svc.record_build_observation(&older_seq).await.unwrap();
        assert!(!ignored_seq.accepted);
        assert_eq!(ignored_seq.reason, "stale_reordered_observation");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );
    }

    #[tokio::test]
    async fn test_expiry_restart_and_ownership_invalidation_transition_to_stale_never_ready() {
        let events = test_events();
        let svc = RepoConvergenceService::with_reconciliation_and_incarnation(
            events.clone(),
            ReconciliationConfig::default(),
            "incarnation-1",
        );
        let wid = test_worker_id("w-expire");
        let now = current_unix_ms();

        // Cross-incarnation (pre-restart) observation is rejected cleanly.
        let wrong_incarnation = make_observation(
            "w-expire",
            301,
            "canonical:/data/projects",
            "/data/projects/app",
            &["/data/projects/app"],
            &["/data/projects/app"],
            &[],
            now,
            1,
            Some("incarnation-0-old"),
        );
        let rejected = svc
            .record_build_observation(&wrong_incarnation)
            .await
            .unwrap();
        assert!(!rejected.accepted);
        assert_eq!(rejected.reason, "daemon_incarnation_mismatch");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );

        // Valid observation transitions to Ready.
        let valid = make_observation(
            "w-expire",
            302,
            "canonical:/data/projects",
            "/data/projects/app",
            &["/data/projects/app", "/data/projects/dep"],
            &["/data/projects/app", "/data/projects/dep"],
            &[],
            now,
            1,
            Some("incarnation-1"),
        );
        assert!(svc.record_build_observation(&valid).await.unwrap().accepted);
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // Backdate observation past staleness threshold -> lazily expires to Stale (never Ready).
        svc.backdate_observations(
            "w-expire",
            Duration::from_secs(STALENESS_THRESHOLD_SECS + 15),
        )
        .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );
        assert!(svc.get_worker_closure_observations(&wid).await.is_empty());

        // Already-expired incoming report is rejected upfront without creating a Ready blip.
        let ancient = make_observation(
            "w-expire",
            303,
            "canonical:/data/projects",
            "/data/projects/app",
            &["/data/projects/app"],
            &["/data/projects/app"],
            &[],
            now - ((STALENESS_THRESHOLD_SECS as i64 + 60) * 1000),
            1,
            Some("incarnation-1"),
        );
        let rejected_old = svc.record_build_observation(&ancient).await.unwrap();
        assert!(!rejected_old.accepted);
        assert_eq!(rejected_old.reason, "observation_already_expired");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );

        // Fresh observation + ownership invalidation returns to Stale.
        let fresh = make_observation(
            "w-expire",
            304,
            "canonical:/data/projects",
            "/data/projects/app",
            &["/data/projects/app"],
            &["/data/projects/app"],
            &[],
            current_unix_ms(),
            1,
            Some("incarnation-1"),
        );
        assert!(svc.record_build_observation(&fresh).await.unwrap().accepted);
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        svc.invalidate_namespace(
            &wid,
            "canonical:/data/projects",
            "ownership_or_topology_changed",
        )
        .await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );

        // Simulated daemon restart: new service with a new incarnation starts empty/Stale.
        let restarted = RepoConvergenceService::with_reconciliation_and_incarnation(
            events,
            ReconciliationConfig::default(),
            "incarnation-2",
        );
        assert_eq!(
            restarted.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );
        assert!(restarted.get_all_worker_states().await.is_empty());
    }

    #[tokio::test]
    async fn test_partial_failure_and_auth_failure_stay_closure_scoped_and_recover() {
        let events = test_events();
        let svc = RepoConvergenceService::new(events);
        let wid = test_worker_id("w-auth");
        let now = current_unix_ms();

        // Repeated per-build sync/auth failures for one closure MUST stay
        // Drifting and MUST NOT exhaust worker-wide budgets into Failed
        // (`bd-t1jah`), so unrelated projects are never hard-excluded.
        for attempt in 1..=5_u64 {
            let mut obs = make_observation(
                "w-auth",
                400 + attempt,
                "canonical:/data/projects",
                "/data/projects/app",
                &["/data/projects/app", "/data/projects/dep"],
                &[],
                &["/data/projects/app", "/data/projects/dep"],
                now + (attempt as i64 * 10),
                1,
                Some(svc.daemon_incarnation()),
            );
            obs.failure = Some("auth_credential_expired (AuthFailure)".to_string());
            let res = svc.record_build_observation(&obs).await.unwrap();
            assert!(res.accepted);
            assert_eq!(res.drift_state, ConvergenceDriftState::Drifting);
        }
        assert!(
            svc.has_budget(&wid).await,
            "per-build observations must not exhaust worker-wide convergence budget"
        );
        let closures = svc.get_worker_closure_observations(&wid).await;
        assert_eq!(closures.len(), 1);
        assert_eq!(closures[0].consecutive_failures, 5);

        // Unrelated project closure on the same worker remains fail-open (Stale).
        let other_scope = SelectionConvergenceScope {
            namespace: "canonical:/data/projects".to_string(),
            closure_key: "/data/projects/unrelated".to_string(),
            closure_version: None,
        };
        let unrelated_evidence = svc.evaluate_for_selection(&wid, Some(&other_scope)).await;
        assert_eq!(unrelated_evidence.state, ConvergenceDriftState::Stale);

        // Subsequent converged observation restores Ready and resets closure failures.
        let recovered = make_observation(
            "w-auth",
            410,
            "canonical:/data/projects",
            "/data/projects/app",
            &["/data/projects/app", "/data/projects/dep"],
            &["/data/projects/app", "/data/projects/dep"],
            &[],
            now + 100,
            1,
            Some(svc.daemon_incarnation()),
        );
        let res = svc.record_build_observation(&recovered).await.unwrap();
        assert!(res.accepted);
        assert_eq!(res.drift_state, ConvergenceDriftState::Ready);
        assert!(svc.has_budget(&wid).await);
        let closures = svc.get_worker_closure_observations(&wid).await;
        assert_eq!(closures[0].consecutive_failures, 0);
    }

    #[tokio::test]
    async fn test_invalidate_and_staleness_reset_exhausted_worker_budgets() {
        let events = test_events();
        let reconciliation = ReconciliationConfig {
            staleness_threshold_secs: 1,
            state_hysteresis_ms: 0,
            ..ReconciliationConfig::default()
        };
        let svc = RepoConvergenceService::with_reconciliation(events, reconciliation);
        let wid = test_worker_id("w-budget");

        // Exhaust worker-level budgets via record_convergence_attempt -> Failed.
        for _ in 0..3 {
            svc.record_convergence_attempt(&wid, 0, 1, 0, 100, Some("sync error".to_string()))
                .await
                .unwrap();
        }
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Failed
        );
        assert!(!svc.has_budget(&wid).await);

        // invalidate_worker must transition to Stale AND reset budgets (`bd-t1jah`).
        svc.invalidate_worker(&wid, "ownership_reset").await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );
        assert!(svc.has_budget(&wid).await);

        // Exhaust again, backdate status check, and confirm check_staleness resets budgets too.
        for _ in 0..3 {
            svc.record_convergence_attempt(&wid, 0, 1, 0, 100, Some("sync error".to_string()))
                .await
                .unwrap();
        }
        assert!(!svc.has_budget(&wid).await);
        {
            let mut state = svc.state.write().await;
            if let Some(ws) = state.get_mut("w-budget") {
                ws.last_status_check_unix_ms = current_unix_ms() - 10_000;
            }
        }
        svc.check_staleness().await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );
        assert!(svc.has_budget(&wid).await);
    }

    // =========================================================================
    // Production Background Refresh, Clock/Failure Injection & Real Fixture
    // Drift Tests (bd-vvmd.3.4)
    // =========================================================================

    struct ManualClock(std::sync::atomic::AtomicI64);

    impl ManualClock {
        fn new(now_ms: i64) -> Self {
            Self(std::sync::atomic::AtomicI64::new(now_ms))
        }

        fn advance_ms(&self, delta_ms: i64) {
            self.0
                .fetch_add(delta_ms, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl ConvergenceClock for ManualClock {
        fn now_unix_ms(&self) -> i64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    struct LocalFixtureProber {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl LocalFixtureProber {
        fn new() -> Self {
            Self {
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl ConvergenceClosureProber for LocalFixtureProber {
        fn probe_closure<'a>(
            &'a self,
            _worker: &'a rch_common::WorkerConfig,
            _closure: &'a BoundClosure,
            validated_paths: &'a [String],
            _timeout: Duration,
        ) -> ClosureProbeFuture<'a> {
            Box::pin(async move {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut present = Vec::new();
                let mut missing = Vec::new();
                let mut revisions = BTreeMap::new();
                for path in validated_paths {
                    let p = std::path::Path::new(path);
                    if p.is_dir() {
                        present.push(path.clone());
                        if let Ok(rev) = std::fs::read_to_string(p.join(".rev")) {
                            revisions.insert(path.clone(), rev.trim().to_string());
                        }
                    } else {
                        missing.push(path.clone());
                    }
                }
                Ok(ClosureProbeOutcome {
                    present_repos: present,
                    missing_repos: missing,
                    revisions,
                    duration_ms: 1,
                })
            })
        }
    }

    struct RecordingScriptedProber {
        fail: std::sync::atomic::AtomicBool,
        probed_closures: std::sync::Mutex<Vec<String>>,
    }

    impl RecordingScriptedProber {
        fn new(fail: bool) -> Self {
            Self {
                fail: std::sync::atomic::AtomicBool::new(fail),
                probed_closures: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn probed(&self) -> Vec<String> {
            self.probed_closures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl ConvergenceClosureProber for RecordingScriptedProber {
        fn probe_closure<'a>(
            &'a self,
            _worker: &'a rch_common::WorkerConfig,
            closure: &'a BoundClosure,
            validated_paths: &'a [String],
            _timeout: Duration,
        ) -> ClosureProbeFuture<'a> {
            Box::pin(async move {
                self.probed_closures
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(closure.closure_key.clone());
                if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err("simulated adapter failure".to_string());
                }
                Ok(ClosureProbeOutcome {
                    present_repos: validated_paths.to_vec(),
                    missing_repos: Vec::new(),
                    revisions: BTreeMap::new(),
                    duration_ms: 1,
                })
            })
        }
    }

    #[tokio::test]
    async fn test_bd_vvmd_3_4_real_private_fixture_drift_alert_recovery_and_shutdown() {
        let _guard = test_guard!();
        let fixture_dir = tempfile::tempdir().expect("private fixture tempdir");
        let root_str = normalize_convergence_repo_path(&fixture_dir.path().to_string_lossy());
        let app_dir = fixture_dir.path().join("app");
        let dep_dir = fixture_dir.path().join("sibling-dep");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&dep_dir).unwrap();
        std::fs::write(app_dir.join(".rev"), "rev-a1").unwrap();
        std::fs::write(dep_dir.join(".rev"), "rev-d1").unwrap();
        let app_path = format!("{root_str}/app");
        let dep_path = format!("{root_str}/sibling-dep");

        let events = EventBus::new(128);
        let mut rx = events.subscribe();
        let svc = Arc::new(RepoConvergenceService::new(events.clone()));
        let pool = crate::workers::WorkerPool::new();
        add_test_worker(&pool, "w-fix").await;
        let wid = WorkerId::new("w-fix");

        let start_ms = current_unix_ms();
        let clock = Arc::new(ManualClock::new(start_ms));
        let prober = Arc::new(LocalFixtureProber::new());
        let alerts = Arc::new(AlertManager::new(crate::alerts::AlertConfig::default()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let mut cloop = ConvergenceLoop::new(
            svc.clone(),
            pool.clone(),
            events.clone(),
            ConvergenceLoopConfig {
                interval: Duration::from_millis(20),
                sustained_drift_ticks: 2,
                sustained_failure_ticks: 2,
                alert_debounce_ticks: 10,
            },
        )
        .with_alert_manager(alerts.clone())
        .with_prober(prober.clone())
        .with_clock(clock.clone())
        .with_refresh_config(ConvergenceRefreshConfig {
            allowed_roots: vec![root_str.clone()],
            jitter_max_ms: 0,
            ..ConvergenceRefreshConfig::default()
        })
        .with_shutdown(shutdown_rx.clone());

        // 0. Before any build binds a closure, background loop performs ZERO probes.
        let s0 = cloop.tick().await;
        assert_eq!(s0.closures_probed, 0);
        assert_eq!(prober.calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 1. Bind a canonical closure from one authenticated build (no further builds!).
        let obs = make_observation(
            "w-fix",
            1,
            &format!("canonical:{root_str}"),
            &app_path,
            &[app_path.as_str(), dep_path.as_str()],
            &[app_path.as_str(), dep_path.as_str()],
            &[],
            start_ms,
            1,
            Some(svc.daemon_incarnation()),
        );
        assert!(svc.record_build_observation(&obs).await.unwrap().accepted);

        // First tick captures baseline revisions -> Ready, 0 alerts.
        clock.advance_ms(1_000);
        let s1 = cloop.tick().await;
        assert_eq!(s1.closures_probed, 1);
        assert_eq!(s1.alerts_emitted, 0);
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );

        // 2. Mutate private fixture on disk (remove sibling-dep) with NO further builds.
        std::fs::remove_dir_all(&dep_dir).unwrap();
        clock.advance_ms(1_000);
        let s2 = cloop.tick().await;
        assert_eq!(s2.closures_probed, 1);
        assert_eq!(s2.alerts_emitted, 0, "hysteresis waits for sustained drift");
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting
        );

        // Second sustained drift tick -> emits EXACTLY ONE alert to EventBus + AlertManager.
        clock.advance_ms(1_000);
        let s3 = cloop.tick().await;
        assert_eq!(s3.alerts_emitted, 1);
        let active_alerts = alerts.active_alerts();
        assert_eq!(active_alerts.len(), 1);
        assert_eq!(active_alerts[0].kind, "repo_convergence_drift");
        assert_eq!(active_alerts[0].state, "active");

        // Additional ticks within debounce window emit ZERO extra alerts.
        clock.advance_ms(1_000);
        let s4 = cloop.tick().await;
        assert_eq!(s4.alerts_emitted, 0);

        // 3. Restore sibling-dep at original revision -> detects recovery and clears alert.
        std::fs::create_dir_all(&dep_dir).unwrap();
        std::fs::write(dep_dir.join(".rev"), "rev-d1").unwrap();
        clock.advance_ms(1_000);
        let s5 = cloop.tick().await;
        assert_eq!(s5.recoveries_emitted, 1);
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Ready
        );
        let cleared_alerts = alerts.active_alerts();
        assert_eq!(cleared_alerts.len(), 1);
        assert_eq!(cleared_alerts[0].state, "cleared_pending_clean");

        // Also detect revision-only drift without directory deletion!
        std::fs::write(dep_dir.join(".rev"), "rev-d2-drifted").unwrap();
        clock.advance_ms(1_000);
        let _ = cloop.tick().await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Drifting,
            "revision drift in bound repo must be detected without a new build"
        );

        // Verify EventBus saw exactly 1 alert and 1 recovery for the first drift episode.
        let mut bus_alerts = 0usize;
        let mut bus_recoveries = 0usize;
        while let Ok(Ok(msg)) = tokio::time::timeout(Duration::from_millis(5), rx.recv()).await {
            let parsed: serde_json::Value = serde_json::from_str(&msg).unwrap();
            match parsed["event"].as_str() {
                Some("repo_convergence.alert") => bus_alerts += 1,
                Some("repo_convergence.recovered") => bus_recoveries += 1,
                _ => {}
            }
        }
        assert_eq!(bus_alerts, 1);
        assert_eq!(bus_recoveries, 1);

        // 4. Verify clean shutdown via watch channel finishes promptly.
        let handle = cloop.start();
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("convergence loop must exit cleanly on shutdown signal")
            .expect("convergence loop task join ok");
    }

    #[tokio::test]
    async fn test_bd_vvmd_3_4_clock_and_adapter_failures_backoff_explicit_stale_and_no_inactive_polling()
     {
        let _guard = test_guard!();
        let events = EventBus::new(64);
        let svc = Arc::new(RepoConvergenceService::new(events.clone()));
        let pool = crate::workers::WorkerPool::new();
        add_test_worker(&pool, "w-fail").await;
        let wid = WorkerId::new("w-fail");

        let t0 = current_unix_ms();
        let clock = Arc::new(ManualClock::new(t0));
        let prober = Arc::new(RecordingScriptedProber::new(true));

        // Seed two bound closures: older-app (earlier) and recent-app (more recent).
        let old_obs = make_observation(
            "w-fail",
            1,
            "canonical:/data/projects",
            "/data/projects/older-app",
            &["/data/projects/older-app"],
            &["/data/projects/older-app"],
            &[],
            t0 - 10_000,
            1,
            Some(svc.daemon_incarnation()),
        );
        let recent_obs = make_observation(
            "w-fail",
            2,
            "canonical:/data/projects",
            "/data/projects/recent-app",
            &["/data/projects/recent-app"],
            &["/data/projects/recent-app"],
            &[],
            t0,
            1,
            Some(svc.daemon_incarnation()),
        );
        assert!(
            svc.record_build_observation(&old_obs)
                .await
                .unwrap()
                .accepted
        );
        assert!(
            svc.record_build_observation(&recent_obs)
                .await
                .unwrap()
                .accepted
        );

        // Patch last_active_unix_ms deterministically so older-app is strictly older than recent-app.
        {
            let mut bound = svc.bound_closures.write().await;
            let map = bound.get_mut("w-fail").unwrap();
            map.get_mut(&ClosureObservationKey {
                namespace: "canonical:/data/projects".to_string(),
                closure_key: "/data/projects/older-app".to_string(),
            })
            .unwrap()
            .last_active_unix_ms = t0 - 10_000;
            map.get_mut(&ClosureObservationKey {
                namespace: "canonical:/data/projects".to_string(),
                closure_key: "/data/projects/recent-app".to_string(),
            })
            .unwrap()
            .last_active_unix_ms = t0;
        }

        let mut cloop = ConvergenceLoop::new(
            svc.clone(),
            pool.clone(),
            events,
            ConvergenceLoopConfig::default(),
        )
        .with_prober(prober.clone())
        .with_clock(clock.clone())
        .with_refresh_config(ConvergenceRefreshConfig {
            max_probes_per_worker_per_tick: 1,
            max_probes_per_tick: 1,
            closure_inactive_ttl_secs: 60,
            backoff_base_ms: 10_000,
            backoff_max_ms: 40_000,
            allowed_roots: vec!["/data/projects".to_string()],
            ..ConvergenceRefreshConfig::default()
        });

        // Tick 1: per-worker budget=1 MUST reconcile recent-app FIRST; failure applies backoff.
        let s1 = cloop.tick().await;
        assert_eq!(s1.closures_probed, 1);
        assert_eq!(s1.probe_failures, 1);
        assert_eq!(
            prober.probed(),
            vec!["/data/projects/recent-app".to_string()]
        );

        // Tick 2 (1s later): recent-app is in 10s backoff, so older-app gets probed and fails too;
        // once all observations lose evidence, worker transitions explicitly to Stale (never Failed).
        clock.advance_ms(1_000);
        let s2 = cloop.tick().await;
        assert_eq!(s2.closures_probed, 1);
        assert_eq!(s2.probe_failures, 1);
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale,
            "probe failure must mark Stale explicitly and never Failed or Ready"
        );
        assert!(svc.has_budget(&wid).await);

        // Tick 3 (1s later): both closures are in backoff -> 0 traffic!
        clock.advance_ms(1_000);
        let s3 = cloop.tick().await;
        assert_eq!(s3.closures_probed, 0, "backoff must bound probe traffic");

        // Advance clock past closure_inactive_ttl_secs (60s) -> inactive closures are pruned and NEVER polled!
        clock.advance_ms(120_000);
        prober
            .fail
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let s4 = cloop.tick().await;
        assert_eq!(
            s4.closures_probed, 0,
            "inactive closures past TTL must never be polled"
        );
    }

    #[tokio::test]
    async fn test_bd_vvmd_3_4_allowlist_blocks_paths_outside_allowed_roots_before_probing() {
        let _guard = test_guard!();
        let events = EventBus::new(64);
        let svc = Arc::new(RepoConvergenceService::new(events.clone()));
        let pool = crate::workers::WorkerPool::new();
        add_test_worker(&pool, "w-allow").await;
        let wid = WorkerId::new("w-allow");

        let t0 = current_unix_ms();
        let clock = Arc::new(ManualClock::new(t0));
        let prober = Arc::new(RecordingScriptedProber::new(false));

        // Seed an observation whose required repo includes a path outside /data/projects.
        let obs = make_observation(
            "w-allow",
            1,
            "canonical:/data/projects",
            "/data/projects/app",
            &["/data/projects/app", "/etc/secret"],
            &["/data/projects/app", "/etc/secret"],
            &[],
            t0,
            1,
            Some(svc.daemon_incarnation()),
        );
        assert!(svc.record_build_observation(&obs).await.unwrap().accepted);

        let mut cloop = ConvergenceLoop::new(
            svc.clone(),
            pool.clone(),
            events,
            ConvergenceLoopConfig::default(),
        )
        .with_prober(prober.clone())
        .with_clock(clock)
        .with_refresh_config(ConvergenceRefreshConfig {
            allowed_roots: vec!["/data/projects".to_string()],
            ..ConvergenceRefreshConfig::default()
        });

        let summary = cloop.tick().await;
        assert_eq!(summary.allowlist_rejections, 1);
        assert_eq!(summary.closures_probed, 0);
        assert!(
            prober.probed().is_empty(),
            "prober must NEVER be called for paths outside allowlist"
        );
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Stale
        );

        // Parent traversal is also rejected locally.
        assert!(
            validate_probe_paths_against_allowlist(
                &["/data/projects/../etc/passwd".to_string()],
                &["/data/projects".to_string()],
            )
            .is_err()
        );
    }

    #[test]
    fn test_bd_vvmd_3_4_posix_probe_command_is_readonly_and_parses_revisions() {
        let paths = vec![
            "/data/projects/app".to_string(),
            "/data/projects/dep one".to_string(),
        ];
        let cmd = build_readonly_closure_probe_command(&paths).unwrap();
        assert!(cmd.starts_with("for p in "), "must be pure POSIX sh loop");
        assert!(
            cmd.contains("[ ! -L \"$p\" ]"),
            "must reject symlink escapes"
        );
        assert!(
            cmd.contains("[ -e \"$p/.git\" ]"),
            "must not walk to parent .git"
        );
        assert!(
            cmd.contains("-c safe.directory=\"$p\""),
            "must guard against dubious ownership on remote checkouts"
        );
        assert!(cmd.contains("git -C"), "must probe revision read-only");
        assert!(!cmd.contains("git pull") && !cmd.contains("rm -"));

        let stdout = "PRESENT\tdeadbeef\t/data/projects/app\nMISSING\t-\t/data/projects/dep one\n";
        let outcome = parse_readonly_closure_probe_output(stdout, &paths, 12).unwrap();
        assert_eq!(outcome.present_repos, vec!["/data/projects/app"]);
        assert_eq!(outcome.missing_repos, vec!["/data/projects/dep one"]);
        assert_eq!(
            outcome
                .revisions
                .get("/data/projects/app")
                .map(String::as_str),
            Some("deadbeef")
        );

        // Empty, truncated, or malformed output MUST fail closed.
        assert!(parse_readonly_closure_probe_output("", &paths, 5).is_err());
        assert!(
            parse_readonly_closure_probe_output(
                "PRESENT\tdeadbeef\t/data/projects/app\n",
                &paths,
                5
            )
            .is_err(),
            "truncated output missing one requested path must fail closed"
        );
        assert!(
            parse_readonly_closure_probe_output(
                "GARBAGE\t-\t/data/projects/app\nGARBAGE\t-\t/data/projects/dep one\n",
                &paths,
                5
            )
            .is_err(),
            "unrecognized status markers must fail closed"
        );
        assert!(
            validate_probe_paths_against_allowlist(
                &["/data/projects/bad\x1b[31m".to_string()],
                &["/data/projects".to_string()],
            )
            .is_err(),
            "control characters in repo paths must be rejected"
        );
    }

    #[tokio::test]
    async fn test_audit_regressions_probe_freshness_fail_closed_allowlist_and_windows_skip() {
        let _guard = test_guard!();
        let events = EventBus::new(128);
        let svc = Arc::new(RepoConvergenceService::new(events.clone()));
        let wid = WorkerId::new("w-reg");
        let now = current_unix_ms();

        // 1. Fail-closed allowlist: empty allowed_roots MUST NOT trust client namespace.
        let obs = make_observation(
            "w-reg",
            10,
            "canonical:/etc",
            "/etc/app",
            &["/etc/app"],
            &["/etc/app"],
            &[],
            now,
            1,
            Some(svc.daemon_incarnation()),
        );
        assert!(svc.record_build_observation(&obs).await.unwrap().accepted);
        let bound = svc.bound_closures_for_worker(&wid).await;
        assert_eq!(bound.len(), 1);
        assert!(
            svc.effective_allowed_roots_for_closure(&bound[0])
                .await
                .is_empty(),
            "empty daemon allowed_roots must never fall back to client namespace"
        );

        // 2. Future timestamps beyond skew tolerance are rejected.
        let future_obs = make_observation(
            "w-reg",
            11,
            "canonical:/etc",
            "/etc/app",
            &["/etc/app"],
            &["/etc/app"],
            &[],
            now + 600_000,
            1,
            Some(svc.daemon_incarnation()),
        );
        let fut_res = svc.record_build_observation(&future_obs).await.unwrap();
        assert!(!fut_res.accepted);
        assert_eq!(fut_res.reason, "observation_timestamp_in_future");

        // 3. Background probe writes build_id=0, report_seq=0 so a subsequent report
        //    from the same build_id (seq=2) is NOT dropped as stale_reordered_observation,
        //    and an older probe timestamp cannot overwrite a fresher observation.
        let probe_ok = ClosureProbeOutcome {
            present_repos: vec!["/etc/app".to_string()],
            missing_repos: vec![],
            revisions: BTreeMap::new(),
            duration_ms: 2,
        };
        svc.record_background_refresh_observation(&wid, &bound[0], &probe_ok, now)
            .await;
        let same_build_seq2 = make_observation(
            "w-reg",
            10,
            "canonical:/etc",
            "/etc/app",
            &["/etc/app"],
            &["/etc/app"],
            &[],
            now,
            2,
            Some(svc.daemon_incarnation()),
        );
        let seq2_res = svc
            .record_build_observation(&same_build_seq2)
            .await
            .unwrap();
        assert!(
            seq2_res.accepted,
            "subsequent report from same build after background probe must be accepted"
        );

        // Stale background probe (timestamp < existing) must NOT overwrite Ready with Drifting.
        let stale_probe_drifting = ClosureProbeOutcome {
            present_repos: vec![],
            missing_repos: vec!["/etc/app".to_string()],
            revisions: BTreeMap::new(),
            duration_ms: 2,
        };
        let state_after_stale = svc
            .record_background_refresh_observation(
                &wid,
                &bound[0],
                &stale_probe_drifting,
                now - 5_000,
            )
            .await;
        assert_eq!(state_after_stale, ConvergenceDriftState::Ready);

        // 4. Concurrent repair while Converging is refused, check_staleness preserves
        //    Converging, and finish_repair_worker with any_probe_failed=true never promotes Ready.
        let prev = svc
            .begin_repair_worker(&wid, true)
            .await
            .expect("initial repair enters Converging");
        assert_eq!(prev, Some(ConvergenceDriftState::Ready));
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Converging
        );
        assert_eq!(
            svc.begin_repair_worker(&wid, true).await,
            Err("refused_repair_in_progress")
        );
        // Backdate last_status_check and verify check_staleness preserves Converging.
        svc.set_last_status_check_unix_ms(wid.as_str(), now - 900_000)
            .await;
        svc.check_staleness().await;
        assert_eq!(
            svc.get_drift_state(&wid).await,
            ConvergenceDriftState::Converging
        );
        // Even if one closure refreshed clean, partial failure MUST NOT promote Ready.
        svc.record_repair_refresh_observation(&wid, &bound[0], &probe_ok, now + 10)
            .await;
        let final_state = svc.finish_repair_worker(&wid, true).await;
        assert_eq!(final_state, ConvergenceDriftState::Stale);

        // 5. Windows-tagged workers are skipped by ConvergenceLoop POSIX probes, and
        //    removed alerting workers clear AlertManager alerts on tick.
        let pool = crate::workers::WorkerPool::new();
        pool.add_worker(WorkerConfig {
            id: WorkerId::new("w-win"),
            tags: vec!["os:windows".to_string()],
            ..Default::default()
        })
        .await;
        pool.add_worker(WorkerConfig {
            id: WorkerId::new("w-gone"),
            ..Default::default()
        })
        .await;
        let win_obs = make_observation(
            "w-win",
            20,
            "canonical:/data/projects",
            "/data/projects/app",
            &["/data/projects/app"],
            &["/data/projects/app"],
            &[],
            now,
            1,
            Some(svc.daemon_incarnation()),
        );
        assert!(
            svc.record_build_observation(&win_obs)
                .await
                .unwrap()
                .accepted
        );
        svc.update_required_repos(
            &WorkerId::new("w-gone"),
            vec!["/data/projects/app".into()],
            vec![],
        )
        .await;

        let prober = Arc::new(RecordingScriptedProber::new(false));
        let alerts = Arc::new(AlertManager::new(crate::alerts::AlertConfig::default()));
        let mut cloop = ConvergenceLoop::new(
            svc.clone(),
            pool.clone(),
            events,
            ConvergenceLoopConfig {
                sustained_drift_ticks: 1,
                ..ConvergenceLoopConfig::default()
            },
        )
        .with_prober(prober.clone())
        .with_alert_manager(alerts.clone())
        .with_refresh_config(ConvergenceRefreshConfig {
            allowed_roots: vec!["/data/projects".to_string()],
            ..ConvergenceRefreshConfig::default()
        });

        let tick1 = cloop.tick().await;
        assert_eq!(
            tick1.closures_probed, 0,
            "Windows worker must be skipped from POSIX background probes"
        );
        assert!(prober.probed().is_empty());
        assert_eq!(alerts.active_alerts().len(), 1);
        assert_eq!(alerts.active_alerts()[0].state, "active");

        // Remove w-gone from pool -> next tick must clear its AlertManager alert and prune state.
        pool.remove_worker(&WorkerId::new("w-gone")).await;
        let _ = cloop.tick().await;
        assert_eq!(alerts.active_alerts()[0].state, "cleared_pending_clean");
        assert!(
            svc.get_worker_state(&WorkerId::new("w-gone"))
                .await
                .is_none(),
            "removed worker state must be pruned from RepoConvergenceService"
        );
    }
}
