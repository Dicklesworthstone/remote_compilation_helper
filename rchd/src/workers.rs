//! Worker pool management.

#![allow(dead_code)] // Scaffold code - methods will be used in future beads

use crate::DaemonContext;
use crate::admission::{ExecutionRequirements, TOOLCHAIN_PREFLIGHT_TTL};
use crate::disk_pressure::{
    BuildDisk, DiskCapacityObservation, DiskPressurePolicyConfig, DiskSlotPolicy,
    PressureAssessment, PressureState, refresh_pressure_policy,
};
use crate::health::probe_worker_capabilities_until;
use rch_common::bypass_record::AdminDisableStore;
use rch_common::timing::scale_duration;
use rch_common::types::CircuitSelectionPermit;
use rch_common::{
    CircuitBreakerConfig, CircuitState, CircuitStats, RequiredRuntime, WorkerCapabilities,
    WorkerConfig, WorkerId, WorkerStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OwnedMutexGuard, RwLock, RwLockReadGuard, watch};
use tracing::debug;

// Sized for a *loaded* worker, not an idle one.
//
// `rch-wkr capabilities` shells out to rustc/node/npm/go/zig/cargo-zigbuild and
// stats the disk, behind a fresh SSH handshake. On an idle box that is ~1s; on a
// busy build host it is far more. Measured across the fleet with builds running
// (10-core workers at load 45-60): 2.9s, 6.3s, 7.2s, 8.6s, **15.8s**. Against the
// former 4s/8s pair every one of those hosts failed its probe.
//
// That failure is self-defeating: a probe that only fails under load means
// `disk_free_gb` goes stale exactly on the workers that are actively filling
// their disks, and `is_low_disk()` returns `None` for missing data — so the
// low-disk admission gate FAILS OPEN and the dispatcher keeps feeding a worker
// that is about to hit ENOSPC.
//
// This is a low-frequency operator query (`rch workers capabilities --refresh`),
// not one of the ~30s poll loops, and refreshes run concurrently across workers,
// so a generous ceiling costs nothing in the common case and only ever shortens
// the tail.
const CAPABILITIES_REFRESH_PROBE_TIMEOUT: Duration = Duration::from_secs(25);
const CAPABILITIES_REFRESH_WORKER_BUDGET: Duration = Duration::from_secs(35);

fn duration_millis_i64(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn duration_secs_i64(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

// =============================================================================
// Worker lifecycle type model (bd-session-history-remediation-ocv9i.1.1)
// =============================================================================
//
// A worker's lifecycle is modelled as **two independent axes** so that
// permanent operator intent can never be confused with transient scheduler
// eligibility:
//
//   1. [`AdminIntent`]  — the *desired inventory* axis. Changes ONLY through
//      explicit operator actions (`rch workers disable/enable/drain`). This is
//      what `workers.toml` encodes; it is the source of truth for what the
//      operator wants in the fleet.
//   2. [`EligibilityState`] — the *live scheduler eligibility* axis. Advances
//      automatically from health probes and concrete failure classes. It NEVER
//      writes back to `AdminIntent` / `workers.toml`.
//
// The cardinal safety invariant (session-history remediation): a transient
// failure quarantines a worker on the eligibility axis (`TemporaryBypass`) but
// must never mutate desired inventory, and a recovering worker must never
// auto-rejoin if the operator has disabled it. Keeping the two axes as distinct
// types makes "auto-rejoin an operator-disabled worker" unrepresentable rather
// than merely discouraged.
//
// ## Serialization compatibility policy
//
// These types derive `serde` with `snake_case` so they are stable across the
// daemon/status JSON boundary. They are *additive*: the legacy single-axis
// [`WorkerStatus`] enum is untouched, and [`WorkerLifecycle::legacy_status`]
// collapses the two axes back to a `WorkerStatus` for older status consumers
// (both quarantine states — `TemporaryBypass` and `RecoveredPendingCanary` —
// collapse to `Unreachable` so they stay out of legacy scheduling).
// New variants must be appended, never reordered or renamed, so historical
// JSONL replays continue to deserialize.

/// Operator-controlled *desired* lifecycle intent for a worker.
///
/// This is the desired-inventory axis. It changes only through explicit
/// operator actions and is never advanced by health probes or transient
/// failures. A worker is only ever schedulable when its intent is
/// [`AdminIntent::Active`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminIntent {
    /// Operator wants this worker in service (default).
    #[default]
    Active,
    /// Operator asked the worker to stop taking *new* jobs but finish current
    /// ones (`rch workers drain`).
    Draining,
    /// Drain has completed (no active jobs); the operator's intent is still
    /// "out of service" until they re-enable.
    Drained,
    /// Operator explicitly disabled the worker. Never eligible — and never
    /// auto-rejoined by the recovery path — until re-enabled.
    Disabled,
}

/// Transient *scheduler eligibility* derived from health probes and failure
/// classes.
///
/// This is the live axis. It advances automatically and never writes back to
/// [`AdminIntent`]. The quarantine lifecycle is:
///
/// ```text
/// Healthy/Degraded/Unreachable --enter_bypass(class)--> TemporaryBypass
/// TemporaryBypass              --recover_to_canary----> RecoveredPendingCanary
/// RecoveredPendingCanary       --promote_from_canary--> Healthy
/// RecoveredPendingCanary       --enter_bypass(class)--> TemporaryBypass   (relapse)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EligibilityState {
    /// Healthy and accepting work.
    #[default]
    Healthy,
    /// Responding but slow/partially degraded — still eligible for work.
    Degraded,
    /// Failed to respond to heartbeat — temporarily ineligible, but not yet
    /// quarantined into a failure-class bypass.
    Unreachable,
    /// Quarantined out of scheduling because a probe hit a concrete failure
    /// class. Distinct from [`AdminIntent::Disabled`]: this is transient and
    /// recovers automatically via probe + canary.
    TemporaryBypass,
    /// A previously bypassed worker passed its recovery probe and is awaiting a
    /// single canary build before full rejoin.
    RecoveredPendingCanary,
}

/// Concrete failure class that quarantined a worker into
/// [`EligibilityState::TemporaryBypass`]. Defined in `rch_common` so the shared
/// bypass-record schema, incident ledger, and status surfaces speak one
/// vocabulary; re-exported here as it is part of the worker lifecycle model.
pub use rch_common::BypassFailureClass;

/// An attempted lifecycle transition that the state machine rejects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IllegalLifecycleTransition {
    /// Eligibility state the worker was in.
    pub from: EligibilityState,
    /// Eligibility state that was requested.
    pub to: EligibilityState,
    /// Why the transition is not permitted.
    pub reason: &'static str,
}

impl std::fmt::Display for IllegalLifecycleTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "illegal worker lifecycle transition {:?} -> {:?}: {}",
            self.from, self.to, self.reason
        )
    }
}

impl std::error::Error for IllegalLifecycleTransition {}

/// The full lifecycle state of a worker: the two independent axes plus the
/// failure class that explains a current bypass (if any).
///
/// Scheduling decisions combine both axes via [`WorkerLifecycle::is_schedulable`]
/// — admin intent dominates, but neither axis ever overwrites the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WorkerLifecycle {
    /// Operator-controlled desired intent.
    pub admin: AdminIntent,
    /// Health-/probe-driven live eligibility.
    pub eligibility: EligibilityState,
    /// Set iff `eligibility == TemporaryBypass`; explains the quarantine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_cause: Option<BypassFailureClass>,
}

impl WorkerLifecycle {
    /// A fresh, fully in-service worker: `Active` + `Healthy`.
    pub fn new() -> Self {
        Self {
            admin: AdminIntent::Active,
            eligibility: EligibilityState::Healthy,
            bypass_cause: None,
        }
    }

    /// Bridge from the legacy single-axis [`WorkerStatus`] so existing call
    /// sites can be migrated incrementally. Admin-intent statuses populate the
    /// admin axis with a `Healthy` eligibility; health statuses populate the
    /// eligibility axis with an `Active` intent.
    pub fn from_worker_status(status: WorkerStatus) -> Self {
        match status {
            WorkerStatus::Healthy => Self::new(),
            WorkerStatus::Degraded => Self {
                admin: AdminIntent::Active,
                eligibility: EligibilityState::Degraded,
                bypass_cause: None,
            },
            WorkerStatus::Unreachable => Self {
                admin: AdminIntent::Active,
                eligibility: EligibilityState::Unreachable,
                bypass_cause: None,
            },
            WorkerStatus::Draining => Self {
                admin: AdminIntent::Draining,
                eligibility: EligibilityState::Healthy,
                bypass_cause: None,
            },
            WorkerStatus::Drained => Self {
                admin: AdminIntent::Drained,
                eligibility: EligibilityState::Healthy,
                bypass_cause: None,
            },
            WorkerStatus::Disabled => Self {
                admin: AdminIntent::Disabled,
                eligibility: EligibilityState::Healthy,
                bypass_cause: None,
            },
        }
    }

    /// Collapse the two axes back to a legacy [`WorkerStatus`] for older
    /// status/JSON consumers. Admin intent takes precedence.
    ///
    /// Both transient quarantine states collapse to `Unreachable` so they stay
    /// EXCLUDED from the legacy scheduler (which treats `Degraded` as
    /// schedulable). In particular `RecoveredPendingCanary` must NOT become
    /// `Degraded`: the legacy scheduler would then route a normal build to a
    /// worker that is only cleared for a single canary build, violating the
    /// one-canary-first invariant that [`Self::is_schedulable`] enforces
    /// (bd-review-canary-legacy-status).
    pub fn legacy_status(&self) -> WorkerStatus {
        match self.admin {
            AdminIntent::Disabled => WorkerStatus::Disabled,
            AdminIntent::Draining => WorkerStatus::Draining,
            AdminIntent::Drained => WorkerStatus::Drained,
            AdminIntent::Active => match self.eligibility {
                EligibilityState::Healthy => WorkerStatus::Healthy,
                EligibilityState::Degraded => WorkerStatus::Degraded,
                // Unreachable, failure-class bypass, and canary-pending all stay
                // out of normal scheduling.
                EligibilityState::Unreachable
                | EligibilityState::TemporaryBypass
                | EligibilityState::RecoveredPendingCanary => WorkerStatus::Unreachable,
            },
        }
    }

    /// Whether the scheduler may route a *normal* build to this worker.
    ///
    /// True only when the operator intends it to be in service (`Active`) and
    /// its live eligibility is `Healthy` or `Degraded`. Unreachable, bypassed,
    /// and canary-pending workers are excluded from normal scheduling.
    pub fn is_schedulable(&self) -> bool {
        self.admin == AdminIntent::Active
            && matches!(
                self.eligibility,
                EligibilityState::Healthy | EligibilityState::Degraded
            )
    }

    /// Whether this worker may receive exactly one canary build (it recovered
    /// from a bypass and the operator still wants it in service). The canary
    /// build itself is driven by a later bead; this predicate gates it.
    pub fn is_canary_pending(&self) -> bool {
        self.admin == AdminIntent::Active
            && self.eligibility == EligibilityState::RecoveredPendingCanary
    }

    /// Apply an operator intent change. This is the *only* way the desired
    /// inventory axis moves; it never touches the eligibility axis.
    pub fn set_admin(&mut self, intent: AdminIntent) {
        self.admin = intent;
    }

    /// Record a plain health observation (`Healthy`/`Degraded`/`Unreachable`).
    ///
    /// Health observations move freely among the three plain health states but
    /// must NOT silently clear a quarantine: if the worker is currently
    /// `TemporaryBypass` or `RecoveredPendingCanary`, the observation is
    /// ignored and `false` is returned. Recovery happens only through the
    /// explicit probe/canary transitions.
    ///
    /// Returns `true` when the observation was applied. Passing a non-health
    /// state (`TemporaryBypass` / `RecoveredPendingCanary`) returns `false`
    /// without mutating; use [`Self::enter_bypass`] / [`Self::recover_to_canary`]
    /// for those.
    pub fn observe_health(&mut self, health: EligibilityState) -> bool {
        let is_plain_health = matches!(
            health,
            EligibilityState::Healthy | EligibilityState::Degraded | EligibilityState::Unreachable
        );
        let currently_quarantined = matches!(
            self.eligibility,
            EligibilityState::TemporaryBypass | EligibilityState::RecoveredPendingCanary
        );
        if !is_plain_health || currently_quarantined {
            return false;
        }
        self.eligibility = health;
        true
    }

    /// Quarantine the worker on the eligibility axis because a probe hit a
    /// concrete failure class. Legal from *any* eligibility state — a failure
    /// is a fact, including a failed canary (`RecoveredPendingCanary` relapses
    /// here) or an already-bypassed worker whose cause is being updated. Never
    /// mutates the admin axis — this is the core "transient failure ≠ desired
    /// inventory" invariant.
    pub fn enter_bypass(&mut self, cause: BypassFailureClass) {
        self.eligibility = EligibilityState::TemporaryBypass;
        self.bypass_cause = Some(cause);
    }

    /// Advance a bypassed worker to `RecoveredPendingCanary` after a successful
    /// recovery probe. Legal only from `TemporaryBypass`.
    pub fn recover_to_canary(&mut self) -> Result<(), IllegalLifecycleTransition> {
        if self.eligibility != EligibilityState::TemporaryBypass {
            return Err(IllegalLifecycleTransition {
                from: self.eligibility,
                to: EligibilityState::RecoveredPendingCanary,
                reason: "recovery to canary is only legal from temporary_bypass",
            });
        }
        self.eligibility = EligibilityState::RecoveredPendingCanary;
        self.bypass_cause = None;
        Ok(())
    }

    /// Fully rejoin a worker after a successful canary build. Legal only from
    /// `RecoveredPendingCanary`. Does not, and must not, change admin intent —
    /// an operator-disabled worker stays disabled even after a clean canary.
    pub fn promote_from_canary(&mut self) -> Result<(), IllegalLifecycleTransition> {
        if self.eligibility != EligibilityState::RecoveredPendingCanary {
            return Err(IllegalLifecycleTransition {
                from: self.eligibility,
                to: EligibilityState::Healthy,
                reason: "promotion is only legal from recovered_pending_canary",
            });
        }
        self.eligibility = EligibilityState::Healthy;
        self.bypass_cause = None;
        Ok(())
    }
}

/// Map a legacy health [`WorkerStatus`] to the eligibility axis for
/// [`WorkerLifecycle::observe_health`]. Administrative statuses
/// (`Draining`/`Drained`/`Disabled`) are not health observations and return
/// `None`, so the caller leaves the lifecycle untouched.
fn health_status_to_eligibility(status: WorkerStatus) -> Option<EligibilityState> {
    match status {
        WorkerStatus::Healthy => Some(EligibilityState::Healthy),
        WorkerStatus::Degraded => Some(EligibilityState::Degraded),
        WorkerStatus::Unreachable => Some(EligibilityState::Unreachable),
        WorkerStatus::Draining | WorkerStatus::Drained | WorkerStatus::Disabled => None,
    }
}

/// Whether a worker may accept a *new* slot reservation given its lifecycle.
///
/// Mirrors the pre-lifecycle `reserve_slots` admin guard (refuse
/// `Draining`/`Drained`/`Disabled`) and additionally refuses the transient
/// quarantine states so a bypassed or canary-pending worker can never have a
/// normal build land on it between selection and reservation. An `Unreachable`
/// but `Active` worker is intentionally still allowed here (unchanged from the
/// legacy guard); the selector already filters it out up front.
fn lifecycle_accepts_new_builds(lifecycle: WorkerLifecycle) -> bool {
    !matches!(
        lifecycle.admin,
        AdminIntent::Draining | AdminIntent::Drained | AdminIntent::Disabled
    ) && !matches!(
        lifecycle.eligibility,
        EligibilityState::TemporaryBypass | EligibilityState::RecoveredPendingCanary
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum DrainCompletionAction {
    #[default]
    StayDrained,
    /// The inventory removal itself requested this drain. Reintroducing the
    /// config may resume it only while no later operator action supersedes it.
    ResumeOnConfigReturn,
    Disable {
        reason: Option<String>,
    },
}

/// Transport recovery is independent of both operator intent and capability
/// quarantine. Current health checks and historical ownership recovery share
/// this state even after an endpoint leaves the configured inventory.
#[derive(Debug, Default)]
struct WorkerTransportState {
    failures: u32,
    down: bool,
    connected: bool,
    positive_evidence: Option<TransportProbeDeadline>,
    next_probe: Option<TransportProbeDeadline>,
    /// First failure of the current run of failed connections.
    failing_since: Option<tokio::time::Instant>,
    /// `failing_since` of the outage that the last connection ended, until
    /// [`EndpointTransports::grant_early_probes`] has used it.
    recovered_from: Option<tokio::time::Instant>,
    /// This outage has already had its one early probe.
    early_probe_granted: bool,
}

/// Endpoints whose failures began this close together count as one outage.
/// Health checks reach every worker once per interval (30 s by default) and a
/// probe can take 10 s to fail, so a lost network shows up within 40 s.
const SHARED_OUTAGE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
struct RecoveryTransportPolicy {
    circuit: CircuitBreakerConfig,
    normal_interval: Duration,
    probe_timeout: Duration,
}

impl Default for RecoveryTransportPolicy {
    fn default() -> Self {
        let health = crate::health::HealthConfig::default();
        Self {
            circuit: health.circuit,
            normal_interval: health.check_interval,
            probe_timeout: health.check_timeout,
        }
    }
}

/// A transport belongs to immutable connection coordinates, not a mutable
/// worker ID. Retargeting A -> B -> A must not reset A's outage clock or allow
/// cancellation and lease recovery to become independent outage probes.
#[derive(Debug)]
struct EndpointTransport {
    state: Mutex<WorkerTransportState>,
    probe: Arc<Mutex<()>>,
    recovery: Arc<Mutex<()>>,
    changes: watch::Sender<u64>,
    /// Shared by current inventory and historical owners of this endpoint.
    /// A transport loss invalidates every pre-outage disk observation.
    disk_capacity_generation: Arc<AtomicU64>,
}

impl EndpointTransport {
    fn new() -> Self {
        Self {
            state: Mutex::new(WorkerTransportState::default()),
            probe: Arc::new(Mutex::new(())),
            recovery: Arc::new(Mutex::new(())),
            changes: watch::channel(0).0,
            disk_capacity_generation: Arc::new(AtomicU64::new(0)),
        }
    }

    fn revision(&self) -> u64 {
        *self.changes.borrow()
    }

    fn revision_guard(&self) -> BackgroundProbe {
        let changes = self.changes.subscribe();
        let revision = *changes.borrow();
        BackgroundProbe {
            changes,
            revision,
            transport: None,
        }
    }

    fn revoke(&self) {
        self.disk_capacity_generation.fetch_add(1, Ordering::AcqRel);
        self.changes
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    async fn reset(&self) {
        let mut state = self.state.lock().await;
        *state = WorkerTransportState::default();
        self.revoke();
    }

    async fn record_result(
        &self,
        connected: bool,
        normal_interval: Duration,
        circuit: &CircuitBreakerConfig,
    ) -> (bool, bool) {
        let mut state = self.state.lock().await;
        self.record_result_locked(&mut state, connected, normal_interval, circuit)
    }

    async fn record_probe_result(
        &self,
        network: &BackgroundProbe,
        connected: bool,
        normal_interval: Duration,
        circuit: &CircuitBreakerConfig,
    ) -> Option<(bool, bool)> {
        let mut state = self.state.lock().await;
        network
            .is_current()
            .then(|| self.record_result_locked(&mut state, connected, normal_interval, circuit))
    }

    async fn record_probe_result_until(
        &self,
        network: &BackgroundProbe,
        connected: bool,
        normal_interval: Duration,
        circuit: &CircuitBreakerConfig,
        deadline: tokio::time::Instant,
    ) -> Option<(bool, bool)> {
        let observed_at = tokio::time::Instant::now();
        if observed_at >= deadline {
            return None;
        }
        let positive_evidence = connected.then_some(TransportProbeDeadline {
            started_at: observed_at,
            interval: normal_interval,
        });
        let mut state = tokio::time::timeout_at(deadline, self.state.lock())
            .await
            .ok()?;
        if tokio::time::Instant::now() >= deadline
            || !network.is_current()
            || positive_evidence.is_some_and(|evidence| evidence.remaining().is_zero())
        {
            return None;
        }
        let outcome = self.record_result_locked(&mut state, connected, normal_interval, circuit);
        // Publication contention consumes the proof's lifetime. Keep the
        // existing intervals without renewing freshness or delaying a recovered
        // endpoint's next probe beyond the observation's original due time.
        state.positive_evidence = positive_evidence;
        if connected && outcome.0 {
            state.next_probe = positive_evidence;
        }
        Some(outcome)
    }

    fn record_result_locked(
        &self,
        state: &mut WorkerTransportState,
        connected: bool,
        normal_interval: Duration,
        circuit: &CircuitBreakerConfig,
    ) -> (bool, bool) {
        let was_down = state.down;
        state.connected = connected;
        state.positive_evidence = connected.then(|| TransportProbeDeadline::new(normal_interval));
        if connected {
            state.failures = 0;
            state.down = false;
            state.recovered_from = state.failing_since.take();
            state.early_probe_granted = false;
        } else {
            state
                .failing_since
                .get_or_insert_with(tokio::time::Instant::now);
            state.recovered_from = None;
            state.failures = state.failures.saturating_add(1);
            state.down |= state.failures >= circuit.failure_threshold.max(1);
        }
        let down = state.down;
        if down || was_down {
            state.next_probe = Some(TransportProbeDeadline::new(if down {
                circuit.recovery_probe_interval()
            } else {
                normal_interval
            }));
        }
        if !connected {
            // All producers, including a current worker reintroduced during a
            // historical probe, lose their old network permission together.
            self.revoke();
        }
        (was_down, down)
    }

    async fn historical_recovery_eligible(&self) -> bool {
        if self.recovery.try_lock().is_err() {
            return false;
        }
        let state = self.state.lock().await;
        let due = state
            .next_probe
            .is_none_or(|deadline| deadline.remaining().is_zero());
        (state.connected
            && !state.down
            && state
                .positive_evidence
                .is_some_and(|evidence| !evidence.remaining().is_zero()))
            || (due && self.probe.try_lock().is_ok())
    }
}

#[derive(Debug, Default)]
struct EndpointTransports {
    endpoints: std::sync::Mutex<HashMap<WorkerEndpointIdentity, Arc<EndpointTransport>>>,
}

impl EndpointTransports {
    fn get(&self, config: &WorkerConfig) -> Arc<EndpointTransport> {
        let identity = WorkerEndpointIdentity::from_config(config);
        let mut endpoints = self
            .endpoints
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(transport) = endpoints.get(&identity) {
            return transport.clone();
        }
        // A failed or unproven endpoint must retain its threshold and slow
        // cadence even once the next probe becomes due. Only expired positive
        // evidence with no worker/operation owner is safe to forget.
        endpoints.retain(|_, transport| {
            if Arc::strong_count(transport) != 1 {
                return true;
            }
            let Ok(state) = transport.state.try_lock() else {
                return true;
            };
            !(state.connected
                && !state.down
                && state.failures == 0
                && state
                    .positive_evidence
                    .is_some_and(|evidence| evidence.remaining().is_zero()))
        });
        endpoints
            .entry(identity)
            .or_insert_with(|| Arc::new(EndpointTransport::new()))
            .clone()
    }

    /// Endpoints that failed together most likely lost this dispatcher's own
    /// network and not their hosts. When one of them connects again, each of
    /// the others gets one probe now instead of at the end of its recovery
    /// interval (bd-n3tdr). A host that is really offline costs one extra
    /// attempt per outage. Returns the number of endpoints that are now due.
    async fn grant_early_probes(&self, recovered: &EndpointTransport) -> usize {
        let Some(lost_at) = recovered.state.lock().await.recovered_from.take() else {
            return 0;
        };
        let endpoints: Vec<_> = self
            .endpoints
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .cloned()
            .collect();
        let mut granted = 0;
        for endpoint in endpoints {
            // A running probe owns its next deadline. Its endpoint can still
            // get the early probe from the next one that connects.
            let Ok(_idle) = endpoint.probe.try_lock() else {
                continue;
            };
            let mut state = endpoint.state.lock().await;
            let lost_together = state.failing_since.is_some_and(|since| {
                since.max(lost_at).duration_since(since.min(lost_at)) <= SHARED_OUTAGE_WINDOW
            });
            if state.down && lost_together && !state.early_probe_granted {
                state.early_probe_granted = true;
                state.next_probe = None;
                granted += 1;
            }
        }
        granted
    }
}

/// Store elapsed-time arithmetic instead of adding an operator-supplied u64
/// duration to Instant. Overflow must never turn a long interval into a probe
/// that appears immediately due.
#[derive(Debug, Clone, Copy)]
struct TransportProbeDeadline {
    started_at: tokio::time::Instant,
    interval: Duration,
}

impl TransportProbeDeadline {
    fn new(interval: Duration) -> Self {
        Self {
            started_at: tokio::time::Instant::now(),
            interval,
        }
    }

    fn remaining(self) -> Duration {
        self.interval.saturating_sub(self.started_at.elapsed())
    }
}

/// Revocable permission for background network I/O. A disable, outage or
/// endpoint replacement cancels the future (and its owned SSH child) rather
/// than letting a queued operation dial after the operator's acknowledgement.
#[derive(Debug, Clone)]
pub(crate) struct BackgroundProbe {
    changes: watch::Receiver<u64>,
    revision: u64,
    transport: Option<(watch::Receiver<u64>, u64)>,
}

impl BackgroundProbe {
    pub(crate) fn is_current(&self) -> bool {
        *self.changes.borrow() == self.revision
            && self
                .transport
                .as_ref()
                .is_none_or(|(changes, revision)| *changes.borrow() == *revision)
    }

    /// Fence one synchronous commit against both worker and shared-transport
    /// revocation. The operation must not await or reborrow either watch: a
    /// queued writer could otherwise block that nested read indefinitely.
    fn with_current<T>(&self, operation: impl FnOnce() -> T) -> Option<T> {
        let current = self.changes.borrow();
        if *current != self.revision {
            return None;
        }
        let transport = self
            .transport
            .as_ref()
            .map(|(changes, revision)| (changes.borrow(), *revision));
        if transport
            .as_ref()
            .is_some_and(|(current, revision)| **current != *revision)
        {
            return None;
        }
        Some(operation())
    }

    /// Boxes `operation` before any state machine captures it: as an
    /// `async fn` parameter it was stored twice (argument and select arm),
    /// and every probe caller inlined both copies up the selection, health
    /// and cleanup chains until debug test stacks overflowed (bd-4ncr5).
    pub(crate) fn run<F: std::future::Future>(
        &mut self,
        operation: F,
    ) -> impl std::future::Future<Output = Option<F::Output>> {
        let operation = Box::pin(operation);
        async move {
            if !self.is_current() {
                return None;
            }
            let result = tokio::select! {
                biased;
                _ = self.changes.changed() => None,
                () = async {
                    match &mut self.transport {
                        Some((changes, _)) => { let _ = changes.changed().await; }
                        None => std::future::pending().await,
                    }
                } => None,
                result = operation => Some(result),
            };
            self.is_current().then_some(result).flatten()
        }
    }
}

pub(crate) struct HealthProbePermit {
    pub(crate) network: BackgroundProbe,
    pub(crate) endpoint: WorkerEndpointSnapshot,
    /// Recovery uses a fresh, bounded connection rather than reviving either
    /// warm pool before the worker has proved it can run a command.
    pub(crate) isolated: bool,
    transport: Arc<EndpointTransport>,
    _singleflight: OwnedMutexGuard<()>,
}

/// A completed registry probe established storage pressure or an intact
/// pending recovery claim, rather than an unavailable transport, unsafe
/// namespace, or unknown recovery state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistryStoragePressure {
    InsufficientHeadroom,
    NoSpace,
    QuotaExhausted,
    RecoveryPending,
}

/// The daemon's collection scripts use POSIX process and descriptor snapshots.
/// Git for Windows can provide those commands without exposing native Cargo
/// processes, so successful snapshots there cannot authorize deletion. Keep
/// this check on the config actually used to dispatch every mutating sweep,
/// including an explicitly requested cleanup that skips scheduling policy.
pub(crate) fn ensure_posix_gc_worker(config: &WorkerConfig) -> anyhow::Result<()> {
    anyhow::ensure!(
        rch_common::types::declared_os(&config.tags).as_deref() != Some("windows"),
        "Windows collection is unavailable without native process/handle and durable ownership checks; use rch gc --dry-run for inventory"
    );
    Ok(())
}

/// Resolve the staging root used by this worker's isolated jobs.
/// The worker override replaces the fallback; selecting it does not authorize
/// broader scans or waive the source ownership and activity checks.
pub(crate) fn staging_gc_base(config: &WorkerConfig, fallback: &str) -> anyhow::Result<String> {
    ensure_posix_gc_worker(config)?;
    let base = config.remote_base.as_deref().unwrap_or(fallback);
    rch_common::types::validate_worker_remote_base(base, None).map_err(|error| {
        anyhow::anyhow!(
            "invalid staging cleanup root for worker {}: {error}",
            config.id
        )
    })
}

#[derive(Debug, Clone)]
struct RegistryStoragePressureEvidence {
    reason: RegistryStoragePressure,
    endpoint_generation: u64,
    network: BackgroundProbe,
}

/// Speculative admission is side-effect free. The operation lane and any due
/// historical probe are claimed only when `run` is polled under the caller's
/// stable worker-ID administrative permit.
pub(crate) struct OwnedRecoveryPermit {
    endpoint: WorkerConfig,
    transport: Arc<EndpointTransport>,
    policy: RecoveryTransportPolicy,
    current: Option<BackgroundProbe>,
    health_changes: watch::Sender<u64>,
}

/// The health monitor may have skipped a reintroduced endpoint while its
/// historical probe held this lane. Wake it after releasing the mutex even
/// when the probe future is cancelled, without resetting the shared deadline.
struct HistoricalProbeFlight {
    singleflight: Option<OwnedMutexGuard<()>>,
    health_changes: watch::Sender<u64>,
}

impl Drop for HistoricalProbeFlight {
    fn drop(&mut self) {
        // Notify only once the monitor can acquire the lane; notifying first
        // could make it observe a busy lane and sleep through the next probe.
        drop(self.singleflight.take());
        self.health_changes
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
}

impl OwnedRecoveryPermit {
    pub(crate) async fn run<F: std::future::Future>(&mut self, operation: F) -> Option<F::Output> {
        let endpoint = self.endpoint.clone();
        let timeout = self.policy.probe_timeout;
        self.run_with_probe(
            operation,
            crate::health::probe_owned_recovery_transport(&endpoint, timeout),
        )
        .await
    }

    /// Preserve one cancellation deadline through admission, historical
    /// transport proof, publication, and the authorized recovery operation.
    pub(crate) async fn run_until<F: std::future::Future>(
        &mut self,
        operation: F,
        deadline: tokio::time::Instant,
    ) -> Option<F::Output> {
        let endpoint = self.endpoint.clone();
        let timeout = self.policy.probe_timeout;
        self.run_with_probe_before(
            operation,
            crate::health::probe_owned_recovery_transport_until(&endpoint, timeout, deadline),
            Some(deadline),
        )
        .await
    }

    async fn run_with_probe<F: std::future::Future, P: std::future::Future<Output = bool>>(
        &mut self,
        operation: F,
        probe: P,
    ) -> Option<F::Output> {
        self.run_with_probe_before(operation, probe, None).await
    }

    async fn run_with_probe_before<
        F: std::future::Future,
        P: std::future::Future<Output = bool>,
    >(
        &mut self,
        operation: F,
        probe: P,
        deadline: Option<tokio::time::Instant>,
    ) -> Option<F::Output> {
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return None;
        }
        let operation = self.run_with_probe_admitted(operation, probe, deadline);
        match deadline {
            Some(deadline) => tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => None,
                result = operation => result.filter(|_| tokio::time::Instant::now() < deadline),
            },
            None => operation.await,
        }
    }

    async fn run_with_probe_admitted<
        F: std::future::Future,
        P: std::future::Future<Output = bool>,
    >(
        &mut self,
        operation: F,
        probe: P,
        deadline: Option<tokio::time::Instant>,
    ) -> Option<F::Output> {
        let in_budget = || deadline.is_none_or(|deadline| tokio::time::Instant::now() < deadline);
        if !in_budget() {
            return None;
        }
        let _operation = self.transport.recovery.clone().try_lock_owned().ok()?;
        if let Some(current) = &mut self.current {
            if !current.is_current() || self.transport.state.lock().await.down || !in_budget() {
                return None;
            }
            return current.run(operation).await;
        }

        let mut network = self.transport.revision_guard();
        let needs_probe = {
            let state = self.transport.state.lock().await;
            if !in_budget() {
                return None;
            }
            !(state.connected
                && !state.down
                && state
                    .positive_evidence
                    .is_some_and(|evidence| !evidence.remaining().is_zero()))
        };
        if needs_probe {
            let flight = HistoricalProbeFlight {
                singleflight: Some(self.transport.probe.clone().try_lock_owned().ok()?),
                health_changes: self.health_changes.clone(),
            };
            {
                let mut state = self.transport.state.lock().await;
                if !in_budget()
                    || state
                        .next_probe
                        .is_some_and(|deadline| !deadline.remaining().is_zero())
                {
                    return None;
                }
                // Reserve the next probe before any SSH work, including the
                // local capability check. Aborting this future cannot grant
                // unchecked recovery or move the next attempt earlier.
                state.connected = false;
                state.positive_evidence = None;
                state.next_probe = Some(TransportProbeDeadline::new(if state.down {
                    self.policy.circuit.recovery_probe_interval()
                } else {
                    self.policy.normal_interval
                }));
            }
            if !in_budget() {
                return None;
            }
            let connected = network.run(probe).await?;
            if !in_budget() {
                return None;
            }
            match deadline {
                Some(deadline) => {
                    self.transport
                        .record_probe_result_until(
                            &network,
                            connected,
                            self.policy.normal_interval,
                            &self.policy.circuit,
                            deadline,
                        )
                        .await?;
                }
                None => {
                    self.transport
                        .record_probe_result(
                            &network,
                            connected,
                            self.policy.normal_interval,
                            &self.policy.circuit,
                        )
                        .await?;
                }
            }
            if !connected {
                return None;
            }
            drop(flight);
        }
        if !in_budget() {
            return None;
        }
        network.run(operation).await
    }
}

/// The RAM of a worker in GiB.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct WorkerMemory {
    pub(crate) total_gib: f64,
    /// What new processes could still use. `None` once the telemetry is old,
    /// while the size of the machine still holds.
    pub(crate) available_gib: Option<f64>,
}

/// State of a single worker.
#[derive(Debug)]
pub struct WorkerState {
    id: WorkerId,
    /// Worker configuration.
    pub config: RwLock<WorkerConfig>,
    /// Runtime-only identity: restored ownership must not reuse a generation
    /// from another daemon lifetime or a removed and reintroduced worker.
    endpoint_incarnation: Arc<WorkerEndpointIncarnation>,
    /// Authoritative worker lifecycle — the two-axis (admin intent + live
    /// eligibility) model from [`WorkerLifecycle`].
    ///
    /// **Single source of truth.** The legacy single-axis [`WorkerStatus`] is
    /// *derived* from this via [`WorkerLifecycle::legacy_status`] (see
    /// [`Self::status`]); there is no separate status field that could disagree.
    /// Both transient quarantine states (`TemporaryBypass` /
    /// `RecoveredPendingCanary`) collapse to `Unreachable` for every legacy
    /// consumer, so a bypassed or canary-pending worker stays out of the
    /// scheduler automatically with no extra bookkeeping.
    lifecycle: RwLock<WorkerLifecycle>,
    transport: std::sync::RwLock<Arc<EndpointTransport>>,
    endpoint_transports: Arc<EndpointTransports>,
    connection_ready: AtomicBool,
    ready_transport_revision: AtomicU64,
    network_changes: watch::Sender<u64>,
    network_transition: Mutex<()>,
    /// Both daemon SSH pools obey the same worker lifecycle. Keeping their
    /// registrations on the worker also covers disables outside the HTTP API.
    ssh_pools: RwLock<Vec<Arc<rch_common::SshPool>>>,
    /// Number of slots currently in use.
    used_slots: Arc<AtomicU32>,
    /// Says which of those builds are running (see `WorkerPool`).
    build_history: SharedBuildHistory,
    /// Speed score from benchmarking (0-100).
    ///
    /// **Why atomic:** Read on every worker selection decision (hot path). RwLock's
    /// ~25ns overhead per acquire multiplied by N workers is measurable; AtomicU64
    /// load compiles to a single MOV instruction (~1ns).
    ///
    /// **Bit-casting:** `f64` is stored as `u64` via `f64::to_bits`/`f64::from_bits`.
    /// This is a zero-cost transmute that preserves all IEEE 754 values including
    /// NaN, infinity, and negative zero.
    ///
    /// **Ordering:** `Relaxed` — speed_score is a statistical performance hint, not
    /// a correctness-critical flag. Stale reads produce slightly suboptimal worker
    /// selection, never incorrect behavior. No happens-before dependency with other
    /// fields (status transitions use RwLock which provides its own ordering).
    pub speed_score: AtomicU64,
    /// Last observed worker latency in milliseconds (from health checks).
    ///
    /// **Why atomic:** Same hot-path rationale as `speed_score`.
    ///
    /// **Sentinel:** `0` encodes `None` (latency of exactly 0ms is not meaningful
    /// in practice). Use `last_latency_ms()` accessor which returns `Option<u64>`.
    ///
    /// **Ordering:** `Relaxed` — advisory diagnostic value with no ordering
    /// dependency. See `speed_score` rationale.
    last_latency_ms: AtomicU64,
    /// From the last telemetry. `None` until the worker has sent any.
    memory: std::sync::Mutex<Option<WorkerMemory>>,
    /// Read together so a poll cannot pair a new success with an older probe.
    probe_times: std::sync::Mutex<rch_common::readiness::WorkerProbeTimes>,
    /// Projects cached on this worker.
    pub cached_projects: RwLock<Vec<String>>,
    /// Circuit breaker statistics.
    circuit: RwLock<CircuitStats>,
    /// Last error message.
    last_error_msg: RwLock<Option<String>>,
    /// Exact storage-pressure evidence from this endpoint's latest health
    /// result. Diagnostic text alone never authorizes background recovery.
    registry_storage_pressure: RwLock<Option<RegistryStoragePressureEvidence>>,
    /// Runtime capabilities (Bun, Node, Rust versions).
    capabilities: RwLock<WorkerCapabilities>,
    disk_capacity_generation: Arc<AtomicU64>,
    disk_capacity_observation: RwLock<Option<DiskCapacityObservation>>,
    /// Space other dispatchers hold in this worker's disk ledger, inferred
    /// from its latest prelaunch refusal; admission charges it until expiry.
    foreign_disk_hold: std::sync::Mutex<Option<ForeignDiskHold>>,
    /// Serialize daemon-side capability requests from health, operators and selection.
    capability_probe: tokio::sync::Mutex<()>,
    /// Coalesced flag indicating a build completion/invalidation requires a
    /// fresh post-event disk-capacity observation (bd-yeb9u).
    disk_refresh_pending: AtomicBool,
    /// Single-flight flag ensuring at most one background disk-capacity refresh
    /// runner task is active per worker (bd-yeb9u).
    disk_refresh_runner_active: AtomicBool,
    /// Cached verdicts and the probes allowed to replace them. Capability
    /// publication and reload revoke both completed and in-flight evidence.
    toolchain_preflight: RwLock<ToolchainPreflightCache>,
    /// Latest daemon-side pressure policy assessment for this worker.
    pressure_assessment: RwLock<PressureAssessment>,
    /// When the critical pressure of that assessment began.
    critical_pressure_since: std::sync::Mutex<Option<Instant>>,
    /// Toolchain components that the latest report no longer lists, and since
    /// when. See [`Self::components_lost_within`].
    lost_components: std::sync::Mutex<HashMap<String, Instant>>,
    /// Toolchains whose check this worker leaves unanswered: since when, and
    /// when last. See [`Self::toolchain_unanswered_for`].
    unanswered_toolchain_checks: std::sync::Mutex<HashMap<String, (Instant, Instant)>>,
    /// Disk budget shared by all workers created by the same daemon pool.
    disk_slot_policy: DiskSlotPolicy,
    /// Until this instant, a worker with no disk capacity sample gets no
    /// slots. `None` (tests, embedded pools) keeps the configured ceiling.
    unmeasured_capacity_hold_until: std::sync::Mutex<Option<std::time::Instant>>,
    /// Reason for disabling this worker (if disabled).
    disabled_reason: RwLock<Option<String>>,
    /// Administrative intent to apply when a draining worker reaches zero slots.
    drain_completion: RwLock<DrainCompletionAction>,
    /// Inventory removal is independent of operator intent. A disabled worker
    /// must remain dormant while its owned slots drain, yet still be removable
    /// once they are released. Mutations serialize under `network_transition`.
    removal_pending: AtomicBool,
    /// Restrict routing without suspending probes or overriding health.
    /// Changes serialize with final slot accounting under lifecycle.
    pinned_only: AtomicBool,
    /// Unix timestamp (seconds since epoch) when worker was disabled.
    ///
    /// **Why atomic:** Queried during worker selection to skip disabled workers.
    ///
    /// **Sentinel:** `0` encodes `None` (no disable event). Use `disabled_at()`
    /// accessor which returns `Option<i64>`.
    ///
    /// **Ordering:** `Relaxed` — diagnostic timestamp set alongside `status`
    /// (RwLock) and `disabled_reason` (RwLock). The RwLock transitions provide
    /// happens-before ordering for the authoritative disabled state; this timestamp
    /// is supplementary. Briefly stale reads are acceptable for display purposes.
    disabled_at: AtomicI64,
}

/// What a successful capability publication does to the worker's cached
/// concrete-toolchain verdicts (bd-vw8ld).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolchainVerdictRevocation {
    /// Operator, reload and admission refreshes are explicit recheck points:
    /// even an unchanged inventory revokes every verdict and probe (#137).
    Always,
    /// The periodic health refresh (every `check_interval`) revokes only when
    /// the rustc/rustup inventory it observed differs from the cached one.
    /// Revoking on every heartbeat capped the 10-minute verdict TTL at the
    /// heartbeat interval, so nearly every selection re-ran a serial SSH
    /// preflight per candidate inside its <10ms budget (seconds on a WAN).
    /// An install, removal or added target still revokes on the next refresh.
    OnInventoryChange,
}

pub(crate) struct CapabilityProbeContext {
    pub config: WorkerConfig,
    started_at: Instant,
    /// Slots of this daemon's builds that ran there when the probe started.
    running_slots: u32,
    /// Target pools of this daemon's builds there when the probe started.
    own_pools: HashSet<String>,
    generation: u64,
    network_revision: u64,
    transport_generation: u64,
    current_transport_generation: Arc<AtomicU64>,
    preflight_epoch: Arc<()>,
    deadline: Option<tokio::time::Instant>,
    toolchain_verdicts: ToolchainVerdictRevocation,
}

impl CapabilityProbeContext {
    #[cfg(test)]
    pub(crate) fn with_age(mut self, age: Duration) -> Self {
        self.started_at = Instant::now() - age;
        self
    }

    pub(crate) fn with_deadline(mut self, deadline: tokio::time::Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    pub(crate) fn with_toolchain_verdicts(
        mut self,
        revocation: ToolchainVerdictRevocation,
    ) -> Self {
        self.toolchain_verdicts = revocation;
        self
    }
}

/// The inventory a concrete-toolchain preflight depends on: the default
/// compiler, the installed toolchains and their components (which include
/// installed targets' standard libraries).
fn same_toolchain_inventory(cached: &WorkerCapabilities, observed: &WorkerCapabilities) -> bool {
    cached.rustc_version == observed.rustc_version
        && cached.rustup_toolchains == observed.rustup_toolchains
        && cached.rustup_components == observed.rustup_components
}

/// Configuration and identity of the endpoint a network operation actually used.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WorkerEndpointSnapshot {
    pub config: WorkerConfig,
    #[serde(skip)]
    pub generation: u64,
    #[serde(skip)]
    incarnation: Option<Arc<WorkerEndpointIncarnation>>,
}

#[derive(Debug, Clone)]
pub(crate) struct WorkerSlotAdmission {
    pub disk_capacity: Option<DiskCapacityObservation>,
}

/// How long admission charges space inferred to belong to other dispatchers,
/// unless the worker reports its reservations sooner. Each placement that ends
/// in a worker's prelaunch disk refusal costs a full source sync first
/// (53-342 s observed on css, 2026-12-16); after this window placements may test
/// the worker again.
pub(crate) const FOREIGN_DISK_HOLD_TTL: Duration = Duration::from_secs(10 * 60);

/// A worker refused a build at prelaunch although this daemon's capacity
/// sample and reservations said it fit. The probe may predate a competing
/// launch or lack a ledger snapshot. Retain the inferred shortfall as an
/// independent admission constraint until a newer report shows what the
/// worker's ledger really holds, or until it expires.
#[derive(Debug, Clone, Copy)]
struct ForeignDiskHold {
    withheld_gib: u64,
    recorded_at: Instant,
    endpoint_generation: u64,
    /// The refused build, to check the next report against.
    refused: RefusedDiskPlacement,
    /// Start of a report that showed room for a build refused just before.
    /// Another build may have left since, or reports miss the cause: a launch
    /// also checks filesystems that they do not cover.
    unexplained_at: Option<Instant>,
    /// A build placed on such a report was refused too.
    refused_again: bool,
    report: HoldReport,
}

/// What the first ledger report after a refusal made of the hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldReport {
    Awaited,
    /// The ledger rows are charged instead of the guess.
    Replaced,
    /// It showed room although a build placed on such a report had just been
    /// refused. Later reports do not end the hold, or every build would upload
    /// its source to the same refusal.
    Disbelieved,
}

/// A build that the worker's ledger refused, as this daemon admitted it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RefusedDiskPlacement {
    pub growth_gib: u32,
    pub floor_gib: u64,
    /// The one disk it was admitted on, if the worker reports two.
    pub disk: Option<BuildDisk>,
    pub placed_at: Instant,
}

impl ForeignDiskHold {
    /// Whether admission still charges the guess.
    fn charged(&self, now: Instant, endpoint_generation: u64) -> bool {
        self.report != HoldReport::Replaced
            && self.endpoint_generation == endpoint_generation
            && now.saturating_duration_since(self.recorded_at) < FOREIGN_DISK_HOLD_TTL
    }

    /// Whether a build was placed on a report that had not explained an earlier
    /// refusal. When it was placed counts, not when it was refused: the upload
    /// in between can outlast the hold.
    fn misled(&self, placed_at: Instant) -> bool {
        self.unexplained_at.is_some_and(|reported_at| {
            placed_at
                .checked_duration_since(reported_at)
                .is_some_and(|since| since < FOREIGN_DISK_HOLD_TTL)
        })
    }

    /// Weigh the first report that read the worker's ledger after the refusal
    /// (bd-zuqsa).
    fn weigh(&mut self, report: &DiskCapacityObservation) {
        if self.report != HoldReport::Awaited {
            return;
        }
        let Some(has_room) = report.ledger_has_room_since(
            self.recorded_at,
            self.refused.growth_gib,
            self.refused.floor_gib,
            self.refused.disk,
        ) else {
            return;
        };
        self.report = if !has_room {
            self.unexplained_at = None;
            HoldReport::Replaced
        } else if self.refused_again {
            HoldReport::Disbelieved
        } else {
            // Builds placed on a recent unexplained report may still be
            // uploading, so their refusals must count against that one.
            let recent = self.unexplained_at.filter(|earlier| {
                report.observed_at().saturating_duration_since(*earlier) < FOREIGN_DISK_HOLD_TTL
            });
            self.unexplained_at = recent.or(Some(report.observed_at()));
            HoldReport::Replaced
        };
    }
}

#[derive(Debug)]
struct WorkerEndpointIncarnation {
    generation: AtomicU64,
    retired: AtomicBool,
}

/// Stable coordinates used by durable filesystem obligations. CPU capacity
/// and descriptive tags do not change the filesystem that failed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerEndpointIdentity {
    pub id: WorkerId,
    pub host: String,
    pub user: String,
    pub identity_file: String,
    pub declared_os: Option<String>,
}

impl WorkerEndpointIdentity {
    pub(crate) fn from_config(config: &WorkerConfig) -> Self {
        Self {
            id: config.id.clone(),
            host: config.host.clone(),
            user: config.user.clone(),
            identity_file: config.identity_file.clone(),
            declared_os: rch_common::declared_os(&config.tags),
        }
    }

    pub(crate) fn matches_config(&self, config: &WorkerConfig) -> bool {
        self.id == config.id
            && self.host == config.host
            && self.user == config.user
            && self.identity_file == config.identity_file
            && self.declared_os == rch_common::declared_os(&config.tags)
    }
}

impl WorkerEndpointSnapshot {
    pub(crate) fn has_runtime_identity(&self) -> bool {
        self.incarnation.is_some()
    }

    /// Retain a known retarget in durable decisions before process-local
    /// generation evidence is lost on restart. Retirement alone is not a
    /// retarget: the same filesystem may return after inventory removal.
    pub(crate) fn source_was_retargeted(&self) -> bool {
        self.incarnation.as_ref().is_some_and(|incarnation| {
            self.generation != incarnation.generation.load(Ordering::Acquire)
        })
    }
}

fn same_endpoint(left: &WorkerConfig, right: &WorkerConfig) -> bool {
    left.id == right.id
        && left.host == right.host
        && left.user == right.user
        && left.identity_file == right.identity_file
        && rch_common::declared_os(&left.tags) == rch_common::declared_os(&right.tags)
}

impl WorkerState {
    /// Create a new worker state from configuration.
    pub fn new(config: WorkerConfig) -> Self {
        Self::with_disk_slot_policy(
            config,
            DiskSlotPolicy::from(&rch_common::SelectionConfig::default()),
        )
    }

    fn with_disk_slot_policy(config: WorkerConfig, disk_slot_policy: DiskSlotPolicy) -> Self {
        Self::with_endpoint_transports(
            config,
            disk_slot_policy,
            Arc::new(EndpointTransports::default()),
            SharedBuildHistory::default(),
        )
    }

    fn with_endpoint_transports(
        config: WorkerConfig,
        disk_slot_policy: DiskSlotPolicy,
        endpoint_transports: Arc<EndpointTransports>,
        build_history: SharedBuildHistory,
    ) -> Self {
        let transport = endpoint_transports.get(&config);
        let capabilities = Self::unmeasured_capabilities(&config);
        let pressure = if capabilities.staging_disk.is_some() {
            refresh_pressure_policy(
                &capabilities,
                &PressureAssessment::default(),
                &DiskPressurePolicyConfig::configured(),
            )
        } else {
            PressureAssessment::default()
        };
        Self {
            id: config.id.clone(),
            config: RwLock::new(config),
            endpoint_incarnation: Arc::new(WorkerEndpointIncarnation {
                generation: AtomicU64::new(0),
                retired: AtomicBool::new(false),
            }),
            lifecycle: RwLock::new(WorkerLifecycle::new()),
            transport: std::sync::RwLock::new(transport),
            endpoint_transports,
            connection_ready: AtomicBool::new(true),
            ready_transport_revision: AtomicU64::new(0),
            network_changes: watch::channel(0).0,
            network_transition: Mutex::new(()),
            ssh_pools: RwLock::new(Vec::new()),
            used_slots: Arc::new(AtomicU32::new(0)),
            build_history,
            speed_score: AtomicU64::new(50.0_f64.to_bits()), // Default mid-range score
            last_latency_ms: AtomicU64::new(0),
            memory: std::sync::Mutex::default(),
            probe_times: std::sync::Mutex::default(),
            cached_projects: RwLock::new(Vec::new()),
            circuit: RwLock::new(CircuitStats::new()),
            last_error_msg: RwLock::new(None),
            registry_storage_pressure: RwLock::new(None),
            capabilities: RwLock::new(capabilities),
            disk_capacity_generation: Arc::new(AtomicU64::new(0)),
            disk_capacity_observation: RwLock::new(None),
            foreign_disk_hold: std::sync::Mutex::new(None),
            capability_probe: tokio::sync::Mutex::new(()),
            disk_refresh_pending: AtomicBool::new(false),
            disk_refresh_runner_active: AtomicBool::new(false),
            toolchain_preflight: RwLock::new(ToolchainPreflightCache::default()),
            pressure_assessment: RwLock::new(pressure),
            critical_pressure_since: std::sync::Mutex::new(None),
            lost_components: std::sync::Mutex::default(),
            unanswered_toolchain_checks: std::sync::Mutex::default(),
            disk_slot_policy,
            unmeasured_capacity_hold_until: std::sync::Mutex::new(None),
            disabled_reason: RwLock::new(None),
            drain_completion: RwLock::new(DrainCompletionAction::default()),
            removal_pending: AtomicBool::new(false),
            pinned_only: AtomicBool::new(false),
            disabled_at: AtomicI64::new(0),
        }
    }

    fn unmeasured_capabilities(config: &WorkerConfig) -> WorkerCapabilities {
        WorkerCapabilities {
            staging_disk: config.remote_base.as_ref().map(|root| {
                rch_common::types::StagingDiskProbe {
                    root: rch_common::types::validate_worker_remote_base(root, None)
                        .unwrap_or_else(|_| root.clone()),
                    ..Default::default()
                }
            }),
            ..Default::default()
        }
    }

    fn revoke_background_network(&self) {
        // Reconnecting or re-enabling cannot renew a pre-outage capacity
        // sample, including a clone already handed to admission/history.
        self.disk_capacity_generation.fetch_add(1, Ordering::AcqRel);
        self.network_changes
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    fn transport(&self) -> Arc<EndpointTransport> {
        self.transport
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub(crate) fn connection_is_ready(&self) -> bool {
        self.connection_ready.load(Ordering::Acquire)
            && self.ready_transport_revision.load(Ordering::Acquire) == self.transport().revision()
    }

    pub(crate) fn require_connection_probe(&self) {
        self.connection_ready.store(false, Ordering::Release);
        self.revoke_background_network();
    }

    async fn admin_allows_network(&self) -> bool {
        let admin = self.lifecycle.read().await.admin;
        !matches!(admin, AdminIntent::Disabled | AdminIntent::Drained)
            && !matches!(
                *self.drain_completion.read().await,
                DrainCompletionAction::Disable { .. }
            )
            && !self.is_endpoint_retired()
    }

    pub(crate) async fn background_network_allowed(&self) -> bool {
        self.connection_is_ready() && self.admin_allows_network().await
    }

    pub(crate) async fn background_probe(&self) -> Option<BackgroundProbe> {
        let permit = self.network_revision_guard();
        (self.background_network_allowed().await && permit.is_current()).then_some(permit)
    }

    /// Admit one newly unreachable worker without queueing the fleet's recovery
    /// scan behind its reload or another publication. The caller holds the
    /// bypass store; every worker guard is acquired before the synchronous
    /// callback can change either durable quarantine or live eligibility.
    pub(crate) fn try_with_unreachable_bypass<T>(
        &self,
        publish: impl FnOnce(&WorkerConfig, &mut WorkerLifecycle, Option<&str>) -> T,
    ) -> Option<T> {
        let config = self.config.try_read().ok()?;
        let provenance = self.network_revision_guard();
        let _publication = self.network_transition.try_lock().ok()?;
        let circuit = self.circuit.try_read().ok()?;
        let last_error = self.last_error_msg.try_read().ok()?;
        let mut lifecycle = self.lifecycle.try_write().ok()?;
        let drain = self.drain_completion.try_read().ok()?;
        if !self.connection_is_ready()
            || self.is_endpoint_retired()
            || lifecycle.admin != AdminIntent::Active
            || lifecycle.eligibility != EligibilityState::Unreachable
            || matches!(*drain, DrainCompletionAction::Disable { .. })
            || (circuit.state() == CircuitState::Closed
                && circuit.consecutive_failures() == 0
                && circuit.consecutive_command_failures() == 0)
        {
            return None;
        }
        provenance.with_current(|| publish(&config, &mut lifecycle, last_error.as_deref()))
    }

    /// Publish or clear the latest exact registry-storage result while the
    /// health monitor holds its endpoint and network-publication guards.
    /// Every non-pressure result, including an inconclusive/failed transport,
    /// clears the previous exception before that transport generation changes.
    pub(crate) async fn record_registry_storage_pressure(
        &self,
        endpoint: &WorkerEndpointSnapshot,
        network: &BackgroundProbe,
        pressure: Option<RegistryStoragePressure>,
    ) -> bool {
        let mut evidence = self.registry_storage_pressure.write().await;
        if self.is_endpoint_retired()
            || endpoint.generation != self.endpoint_incarnation.generation.load(Ordering::Acquire)
            || !endpoint
                .incarnation
                .as_ref()
                .is_some_and(|incarnation| Arc::ptr_eq(incarnation, &self.endpoint_incarnation))
        {
            return false;
        }
        let next = pressure.map(|reason| RegistryStoragePressureEvidence {
            reason,
            endpoint_generation: endpoint.generation,
            network: network.clone(),
        });
        network.with_current(|| *evidence = next).is_some()
    }

    /// Current storage evidence can skip a cleanup service's idle delay; it
    /// cannot bypass that service's lifecycle, transport, or circuit gates.
    pub(crate) async fn registry_storage_pressure(&self) -> Option<RegistryStoragePressure> {
        let evidence = self.registry_storage_pressure.read().await;
        let evidence = evidence.as_ref()?;
        (!self.is_endpoint_retired()
            && evidence.endpoint_generation
                == self.endpoint_incarnation.generation.load(Ordering::Acquire)
            && evidence.network.is_current())
        .then_some(evidence.reason)
    }

    /// Permit disk recovery on healthy workers and on a responsive worker
    /// excluded specifically by confirmed registry storage pressure. This is
    /// not build admission or recovery from an open command/transport circuit.
    /// Callers still execute under a revocable background network permit.
    pub(crate) async fn background_disk_recovery_allowed(&self) -> bool {
        if ensure_posix_gc_worker(&*self.config.read().await).is_err() {
            return false;
        }
        let Some(network) = self.background_probe().await else {
            return false;
        };
        // Match circuit-before-lifecycle publication order. Holding the read
        // guards prevents a mixed snapshot from blessing an open/quarantined
        // worker; the returned bool remains only a preflight, not a permit.
        let circuit = self.circuit.read().await;
        let pressure = self.registry_storage_pressure.read().await;
        let lifecycle = self.lifecycle.read().await;
        if circuit.state() != CircuitState::Closed || lifecycle.admin != AdminIntent::Active {
            return false;
        }
        let eligible = match lifecycle.eligibility {
            EligibilityState::Healthy => true,
            EligibilityState::Degraded | EligibilityState::Unreachable => {
                pressure.as_ref().is_some_and(|evidence| {
                    evidence.endpoint_generation
                        == self.endpoint_incarnation.generation.load(Ordering::Acquire)
                        && evidence.network.is_current()
                })
            }
            EligibilityState::TemporaryBypass | EligibilityState::RecoveredPendingCanary => false,
        };
        eligible && !self.is_endpoint_retired() && network.is_current()
    }

    /// Capture cancellation only. Recovery of a recorded orphan may use this
    /// after independently validating its durable evidence; it does not grant
    /// permission to probe an administratively disabled worker.
    pub(crate) fn network_revision_guard(&self) -> BackgroundProbe {
        let changes = self.network_changes.subscribe();
        let revision = *changes.borrow();
        let transport_changes = self.transport().changes.subscribe();
        let transport_revision = *transport_changes.borrow();
        BackgroundProbe {
            changes,
            revision,
            transport: Some((transport_changes, transport_revision)),
        }
    }

    /// Fence publication against disable/enable ABA. Endpoint guards protect
    /// retargeting; this short-lived lock protects the administrative epoch.
    /// Lock order: endpoint/config, then network publication; never hold it
    /// during network I/O.
    pub(crate) async fn lock_network_publication(
        &self,
        permit: &BackgroundProbe,
    ) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        let guard = self.network_transition.lock().await;
        permit.is_current().then_some(guard)
    }

    pub(crate) async fn transport_is_down(&self) -> bool {
        self.transport().state.lock().await.down
    }

    pub(crate) async fn next_health_probe_in(&self) -> Option<Duration> {
        let transport = self.transport();
        if !self.admin_allows_network().await || transport.probe.try_lock().is_err() {
            return None;
        }
        Some(
            transport
                .state
                .lock()
                .await
                .next_probe
                .map_or(Duration::ZERO, TransportProbeDeadline::remaining),
        )
    }

    /// Newly settled ownership may make a failed worker worth probing again.
    /// This schedules work only: it does not supply health evidence, clear a
    /// circuit/quarantine, reopen connections, or release any reservations.
    /// The caller holds the bypass store before entering this endpoint/admin
    /// fence, and its callback may only advance the matching probe schedule.
    pub(crate) async fn request_probe_after_settlement(
        &self,
        endpoint: &WorkerEndpointSnapshot,
        deadline: tokio::time::Instant,
        request_bypass_probe: impl FnOnce() -> bool,
    ) -> bool {
        let config = self.config.read().await;
        // A restored durable owner has no process-local incarnation. Its
        // exact saved coordinates can request a new probe, never publish a
        // recovered status. Live owners retain the stronger ABA fence.
        if self.is_endpoint_retired()
            || !same_endpoint(&config, &endpoint.config)
            || endpoint.incarnation.as_ref().is_some_and(|incarnation| {
                !Arc::ptr_eq(incarnation, &self.endpoint_incarnation)
                    || endpoint.generation
                        != self.endpoint_incarnation.generation.load(Ordering::Acquire)
            })
        {
            return false;
        }
        let _publication = self.network_transition.lock().await;
        let lifecycle = self.lifecycle.read().await;
        if lifecycle.admin != AdminIntent::Active
            || self.removal_pending.load(Ordering::Acquire)
            || matches!(
                *self.drain_completion.read().await,
                DrainCompletionAction::Disable { .. }
            )
        {
            return false;
        }
        let transport = self.transport();
        // A running probe owns its next outcome and backoff. Do not queue an
        // extra transport trial behind it or renew its original deadline.
        let probe = transport.probe.try_lock();
        let mut state = transport.state.lock().await;
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        let health_requested = probe.is_ok()
            && (state.down || !self.connection_is_ready() || !lifecycle.is_schedulable());
        let bypass_requested = request_bypass_probe();
        let health_requested = health_requested && tokio::time::Instant::now() < deadline;
        if health_requested {
            state.next_probe = None;
        }
        health_requested || bypass_requested
    }

    pub(crate) async fn attach_ssh_pool(&self, pool: Arc<rch_common::SshPool>) {
        let _transition = self.network_transition.lock().await;
        let enabled = self.background_network_allowed().await;
        pool.set_worker_enabled(&self.id, enabled).await;
        self.ssh_pools.write().await.push(pool);
    }

    async fn set_pooled_connections_enabled(&self, enabled: bool) {
        let pools = self.ssh_pools.read().await.clone();
        for pool in pools {
            pool.set_worker_enabled(&self.id, enabled).await;
        }
    }

    /// Claim one due health check. The deadline is set on admission as well as
    /// completion so cancellation cannot turn a slow recovery cadence into a
    /// retry storm. Different workers never wait for this worker's lock.
    pub(crate) async fn health_probe_permit(
        &self,
        normal_interval: Duration,
        circuit: &CircuitBreakerConfig,
    ) -> Option<HealthProbePermit> {
        let config = self.config.read().await;
        let transport = self.transport();
        let singleflight = transport.probe.clone().try_lock_owned().ok()?;
        let network = self.network_revision_guard();
        if !self.admin_allows_network().await || !network.is_current() {
            return None;
        }
        let mut state = transport.state.lock().await;
        if state
            .next_probe
            .is_some_and(|deadline| !deadline.remaining().is_zero())
        {
            return None;
        }
        let delay = if state.down {
            circuit.recovery_probe_interval()
        } else {
            normal_interval
        };
        state.next_probe = Some(TransportProbeDeadline::new(delay));
        drop(state);
        Some(HealthProbePermit {
            network,
            endpoint: WorkerEndpointSnapshot {
                config: config.clone(),
                generation: self.endpoint_incarnation.generation.load(Ordering::Acquire),
                incarnation: Some(self.endpoint_incarnation.clone()),
            },
            isolated: !self.connection_is_ready(),
            transport,
            _singleflight: singleflight,
        })
    }

    /// Apply connection-stage evidence only. Command/storage failures remain
    /// governed by the existing circuit and bypass policy. A successful full
    /// health command restores transport service on its first recovery probe.
    pub(crate) async fn record_transport_result(
        &self,
        connected: bool,
        normal_interval: Duration,
        circuit: &CircuitBreakerConfig,
    ) -> (bool, bool) {
        self.record_transport_result_for(&self.transport(), connected, normal_interval, circuit)
            .await
    }

    /// The health task owns the governor it actually probed. Its publication
    /// must never follow a mutable worker ID to a replacement endpoint.
    pub(crate) async fn record_health_transport_result(
        &self,
        permit: &HealthProbePermit,
        connected: bool,
        normal_interval: Duration,
        circuit: &CircuitBreakerConfig,
    ) -> Option<(bool, bool)> {
        if !permit.network.is_current() || !Arc::ptr_eq(&self.transport(), &permit.transport) {
            return None;
        }
        Some(
            self.record_transport_result_for(
                &permit.transport,
                connected,
                normal_interval,
                circuit,
            )
            .await,
        )
    }

    /// Call after a successful health probe was published, without any lock of
    /// this worker. The caller wakes the monitors if endpoints became due.
    pub(crate) async fn grant_early_probes_after_recovery(
        &self,
        permit: &HealthProbePermit,
    ) -> usize {
        self.endpoint_transports
            .grant_early_probes(&permit.transport)
            .await
    }

    async fn record_transport_result_for(
        &self,
        transport: &EndpointTransport,
        connected: bool,
        normal_interval: Duration,
        circuit: &CircuitBreakerConfig,
    ) -> (bool, bool) {
        let (was_down, down) = transport
            .record_result(connected, normal_interval, circuit)
            .await;
        if connected {
            // Do not reopen pools after a disable that raced the completed
            // probe. The health publisher also fences its network generation.
            let lifecycle = self.lifecycle.read().await;
            if !matches!(
                lifecycle.admin,
                AdminIntent::Disabled | AdminIntent::Drained
            ) && !matches!(
                *self.drain_completion.read().await,
                DrainCompletionAction::Disable { .. }
            ) && !self.is_endpoint_retired()
            {
                self.ready_transport_revision
                    .store(transport.revision(), Ordering::Release);
                self.connection_ready.store(true, Ordering::Release);
                self.set_pooled_connections_enabled(true).await;
            }
        } else {
            self.connection_ready.store(false, Ordering::Release);
            self.revoke_background_network();
            self.set_pooled_connections_enabled(false).await;
        }
        (was_down, down)
    }

    /// Snapshot the endpoint without retaining a configuration lock during I/O.
    pub(crate) async fn endpoint_snapshot(&self) -> WorkerEndpointSnapshot {
        let config = self.config.read().await;
        WorkerEndpointSnapshot {
            config: config.clone(),
            generation: self.endpoint_incarnation.generation.load(Ordering::Acquire),
            incarnation: Some(Arc::clone(&self.endpoint_incarnation)),
        }
    }

    /// Fence publication against retargeting, including an A -> B -> A change.
    /// Hold the returned guard only for local state updates, never network I/O
    /// or a method that reacquires `config`.
    pub(crate) async fn lock_current_endpoint(
        &self,
        snapshot: &WorkerEndpointSnapshot,
    ) -> Option<RwLockReadGuard<'_, WorkerConfig>> {
        let config = self.config.read().await;
        (!self.endpoint_incarnation.retired.load(Ordering::Acquire)
            && snapshot
                .incarnation
                .as_ref()
                .is_some_and(|incarnation| Arc::ptr_eq(incarnation, &self.endpoint_incarnation))
            && snapshot.generation == self.endpoint_incarnation.generation.load(Ordering::Acquire)
            && same_endpoint(&config, &snapshot.config))
        .then_some(config)
    }

    /// Durable filesystem failures survive daemon restart and inventory
    /// removal. A live retarget invalidates their publication, including ABA.
    /// A retired incarnation that never retargeted may resume its deferred
    /// obligation on matching coordinates; this does not authorize health or
    /// cache feedback from the old build.
    pub(crate) async fn lock_disk_fault_endpoint(
        &self,
        identity: &WorkerEndpointIdentity,
        runtime: Option<&WorkerEndpointSnapshot>,
    ) -> Option<RwLockReadGuard<'_, WorkerConfig>> {
        let config = self.config.read().await;
        let runtime_matches = runtime.is_none_or(|snapshot| {
            snapshot.incarnation.as_ref().is_some_and(|incarnation| {
                snapshot.generation == incarnation.generation.load(Ordering::Acquire)
                    && (Arc::ptr_eq(incarnation, &self.endpoint_incarnation)
                        || incarnation.retired.load(Ordering::Acquire))
            })
        });
        (!self.endpoint_incarnation.retired.load(Ordering::Acquire)
            && identity.matches_config(&config)
            && runtime_matches)
            .then_some(config)
    }

    pub(crate) fn is_endpoint_retired(&self) -> bool {
        self.endpoint_incarnation.retired.load(Ordering::Acquire)
    }

    /// Pool removal uses workers -> config order. A publication that already
    /// holds this config lock finishes before removal; one waiting elsewhere
    /// can never credit the ID after a replacement is installed.
    async fn retire_endpoint(&self) {
        let _config = self.config.write().await;
        let _transition = self.network_transition.lock().await;
        self.endpoint_incarnation
            .retired
            .store(true, Ordering::Release);
        self.require_connection_probe();
        self.set_pooled_connections_enabled(false).await;
    }

    /// Update configuration, returning whether health/recovery monitors need
    /// to wake for a new endpoint, changed tool declarations, or a resumed
    /// inventory drain. Resuming the same endpoint preserves its existing
    /// transport recovery deadline.
    pub async fn update_config(&self, new_config: WorkerConfig) -> bool {
        let mut config = self.config.write().await;
        let _transition = self.network_transition.lock().await;
        let endpoint_changed = !same_endpoint(&config, &new_config);
        let tools_changed = config.tools != new_config.tools;
        let storage_changed = config.remote_base != new_config.remote_base;
        self.disk_capacity_generation.fetch_add(1, Ordering::AcqRel);
        if endpoint_changed {
            self.require_connection_probe();
            *self
                .transport
                .write()
                .unwrap_or_else(|error| error.into_inner()) =
                self.endpoint_transports.get(&new_config);
            self.set_pooled_connections_enabled(false).await;
            self.endpoint_incarnation
                .generation
                .fetch_add(1, Ordering::AcqRel);
            // Observations of the previous host/key/OS cannot condemn (or
            // qualify) its replacement. Preserve build ownership and the
            // operator's administrative intent, including an active bypass.
            *self.circuit.write().await = CircuitStats::new();
            *self.last_error_msg.write().await = None;
            *self.registry_storage_pressure.write().await = None;
            self.last_latency_ms.store(0, Ordering::Relaxed);
            self.set_memory(None);
            *self.probe_times.lock().unwrap_or_else(|e| e.into_inner()) = Default::default();
            self.cached_projects.write().await.clear();
            self.toolchain_preflight.write().await.invalidate();
            let capabilities = Self::unmeasured_capabilities(&new_config);
            let pressure = if capabilities.staging_disk.is_some() {
                refresh_pressure_policy(
                    &capabilities,
                    &PressureAssessment::default(),
                    &DiskPressurePolicyConfig::configured(),
                )
            } else {
                PressureAssessment::default()
            };
            *self.capabilities.write().await = capabilities;
            self.lost_components
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.unanswered_toolchain_checks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            *self.disk_capacity_observation.write().await = None;
            self.set_pressure_assessment(pressure).await;
            self.lifecycle
                .write()
                .await
                .observe_health(EligibilityState::Unreachable);
        } else if tools_changed {
            // A successful old argv cannot qualify its replacement merely
            // because the operator kept the same tool name. Keep evidence only
            // when every declaration for that name is unchanged; comparing all
            // entries also handles inventories containing duplicate names.
            // The config guard prevents admission during this invalidation,
            // and the generation bump above fences probes already in flight.
            let unchanged = |name: &String| {
                let before = config.tools.iter().filter(|tool| tool.name == *name);
                let mut after = new_config
                    .tools
                    .iter()
                    .filter(|tool| tool.name == *name)
                    .peekable();
                after.peek().is_some() && before.eq(after)
            };
            let mut capabilities = self.capabilities.write().await;
            capabilities.tools_present.retain(unchanged);
            capabilities.tools_absent.retain(unchanged);
            capabilities.tools_pending.retain(unchanged);
            for tool in &new_config.tools {
                if !unchanged(&tool.name) && !capabilities.tools_pending.contains(&tool.name) {
                    capabilities.tools_pending.push(tool.name.clone());
                }
            }
            drop(capabilities);
        }

        if !endpoint_changed && storage_changed {
            let mut capabilities = self.capabilities.write().await;
            capabilities.staging_disk = Self::unmeasured_capabilities(&new_config).staging_disk;
            capabilities.disk_mounts_v1.staging = None;
            let mut pressure = self.pressure_assessment.write().await;
            *pressure = refresh_pressure_policy(
                &capabilities,
                &pressure,
                &DiskPressurePolicyConfig::configured(),
            );
            self.note_critical_pressure(pressure.state);
            *self.disk_capacity_observation.write().await = None;
        }

        if !endpoint_changed && (tools_changed || storage_changed) {
            // A healthy idle worker can refresh new declarations or storage now.
            // A running health check already owns its next capability refresh;
            // an offline worker must keep its bounded recovery cadence.
            let transport = self.transport();
            if let Ok(_probe) = transport.probe.try_lock() {
                let mut state = transport.state.lock().await;
                if self.connection_is_ready() && !state.down {
                    state.next_probe = None;
                }
            }
        }
        *config = new_config;

        let resume_inventory_drain = {
            let removed = self.removal_pending.swap(false, Ordering::AcqRel);
            let mut completion = self.drain_completion.write().await;
            let resume = removed && *completion == DrainCompletionAction::ResumeOnConfigReturn;
            if resume {
                *completion = DrainCompletionAction::StayDrained;
            }
            resume
        };

        if resume_inventory_drain {
            {
                let mut lifecycle = self.lifecycle.write().await;
                if matches!(
                    lifecycle.admin,
                    AdminIntent::Draining | AdminIntent::Drained
                ) {
                    lifecycle.set_admin(AdminIntent::Active);
                }
            }
            self.set_pooled_connections_enabled(self.background_network_allowed().await)
                .await;
        }
        endpoint_changed || tools_changed || storage_changed || resume_inventory_drain
    }

    /// Get the current worker status as the legacy single-axis [`WorkerStatus`].
    ///
    /// This is a *derived* view of the authoritative [`WorkerLifecycle`]: both
    /// quarantine states (`TemporaryBypass` / `RecoveredPendingCanary`) collapse
    /// to [`WorkerStatus::Unreachable`], so a bypassed worker is excluded from
    /// the legacy scheduler with no separate bookkeeping.
    pub async fn status(&self) -> WorkerStatus {
        self.lifecycle.read().await.legacy_status()
    }

    /// Get a copy of the authoritative two-axis [`WorkerLifecycle`].
    pub async fn lifecycle(&self) -> WorkerLifecycle {
        *self.lifecycle.read().await
    }

    /// Get the live scheduler-eligibility axis.
    pub async fn eligibility(&self) -> EligibilityState {
        self.lifecycle.read().await.eligibility
    }

    /// Set worker status from the legacy single-axis [`WorkerStatus`].
    ///
    /// Bridges through [`WorkerLifecycle::from_worker_status`]. This is a legacy
    /// setter for status-API and test call sites; the lifecycle-aware paths
    /// ([`Self::enter_bypass`], [`Self::recover_to_canary`],
    /// [`Self::promote_from_canary`], [`Self::apply_health_status`]) move the
    /// two axes independently and must be used for quarantine/recovery.
    pub async fn set_status(&self, status: WorkerStatus) {
        if status == WorkerStatus::Disabled {
            self.disable(None).await;
            return;
        }
        *self.lifecycle.write().await = WorkerLifecycle::from_worker_status(status);
    }

    /// Apply a health-derived status without overriding administrative lifecycle
    /// states *or* an active quarantine.
    ///
    /// Health probes may mark a worker healthy/degraded/unreachable, but they
    /// must not revive workers that are intentionally `Draining`, `Drained`, or
    /// `Disabled` (admin axis), and — critically for auto-rejoin safety — they
    /// must NOT clear a `TemporaryBypass` / `RecoveredPendingCanary` quarantine.
    /// Only the recovery probe/canary loop may do that. The observation routes
    /// through [`WorkerLifecycle::observe_health`], which refuses to overwrite a
    /// quarantine, so a single lucky health check can never auto-rejoin a
    /// bypassed worker. Returns the resulting legacy [`WorkerStatus`].
    pub async fn apply_health_status(&self, health_status: WorkerStatus) -> WorkerStatus {
        let mut lifecycle = self.lifecycle.write().await;
        if let Some(eligibility) = health_status_to_eligibility(health_status) {
            lifecycle.observe_health(eligibility);
        }
        lifecycle.legacy_status()
    }

    /// Quarantine this worker into [`EligibilityState::TemporaryBypass`] because
    /// a probe hit a concrete failure `class`. Never touches the admin axis
    /// (transient failure ≠ desired inventory). The worker immediately drops out
    /// of scheduling — its [`Self::status`] reads `Unreachable` — and stays out
    /// until the recovery probe/canary loop clears it.
    pub async fn enter_bypass(&self, class: BypassFailureClass) {
        self.lifecycle.write().await.enter_bypass(class);
    }

    /// Advance a bypassed worker to [`EligibilityState::RecoveredPendingCanary`]
    /// after a fully-healthy recovery-probe streak. Legal only from
    /// `TemporaryBypass`.
    pub async fn recover_to_canary(&self) -> Result<(), IllegalLifecycleTransition> {
        self.lifecycle.write().await.recover_to_canary()
    }

    /// Fully rejoin a worker after a passing canary build. Legal only from
    /// `RecoveredPendingCanary`; never changes admin intent (an
    /// operator-disabled worker stays disabled even after a clean canary).
    pub async fn promote_from_canary(&self) -> Result<(), IllegalLifecycleTransition> {
        self.lifecycle.write().await.promote_from_canary()
    }

    /// Whether this worker is cleared for exactly one canary build.
    pub async fn is_canary_pending(&self) -> bool {
        self.lifecycle.read().await.is_canary_pending()
    }

    /// Configured ceiling reduced by current disk headroom and by the CPU
    /// capacity the worker admits builds against.
    pub async fn effective_total_slots(&self) -> u32 {
        let config = self.config.read().await;
        let pressure = self.pressure_assessment.read().await;
        let disk = self.disk_capacity_observation.read().await;
        let slots = self.slots_for(config.total_slots, &pressure);
        disk.as_ref()
            .and_then(|sample| sample.ledger_cpu(config.id.as_str()))
            .map_or(slots, |cpu| slots.min(cpu.capacity))
    }

    /// The most slots this daemon's builds may hold right now: the ceiling
    /// above, less what other dispatchers' builds hold in the worker's ledger.
    ///
    /// Beyond that the worker refuses a build (`capacity_busy`), but only
    /// after its whole source sync (bd-cub1a). Those builds finish like this
    /// daemon's own, so they make a worker busy, which a request may wait
    /// out, and leave its total alone.
    fn reservable_slots(
        &self,
        config: &WorkerConfig,
        pressure: &PressureAssessment,
        disk: Option<&DiskCapacityObservation>,
    ) -> u32 {
        let slots = self.slots_for(config.total_slots, pressure);
        disk.and_then(|sample| sample.ledger_cpu(config.id.as_str()))
            .map_or(slots, |cpu| {
                slots.min(cpu.capacity.saturating_sub(cpu.others))
            })
    }

    /// Slots of this worker's total that other dispatchers' builds hold. This
    /// daemon cannot free them by keeping its own newer builds away.
    pub(crate) async fn slots_held_elsewhere(&self) -> u32 {
        let total = self.effective_total_slots().await;
        let config = self.config.read().await;
        let pressure = self.pressure_assessment.read().await;
        let disk = self.disk_capacity_observation.read().await;
        total.saturating_sub(self.reservable_slots(&config, &pressure, disk.as_ref()))
    }

    /// The same count as the worker's last report gave it, for the status.
    /// `None` if this worker does not report it.
    pub(crate) async fn last_slots_elsewhere(&self) -> Option<u32> {
        let disk = self.disk_capacity_observation.read().await;
        disk.as_ref()?.last_slots_elsewhere()
    }

    /// See [`DiskCapacityObservation::ram_left_if_short`].
    pub(crate) async fn ram_left_if_short(&self, bytes: u64) -> Option<u64> {
        let config = self.config.read().await;
        let disk = self.disk_capacity_observation.read().await;
        disk.as_ref()?.ram_left_if_short(config.id.as_str(), bytes)
    }

    /// Hold this worker at zero slots until its first disk capacity sample,
    /// or until `hold` elapses, whichever comes first.
    pub(crate) fn hold_until_capacity_measured(&self, hold: std::time::Duration) {
        *self
            .unmeasured_capacity_hold_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = std::time::Instant::now().checked_add(hold);
    }

    /// Disk-derated slots. A restarted daemon knows no worker's disk until the
    /// first capability probe lands, and `effective_slots` then grants the full
    /// configured ceiling. On 2026-10-16 a drain-restart of every dispatcher
    /// re-added a 193 GB worker with 12 GB free at its full 3 slots; one mtdt
    /// source sync was admitted and filled the disk to 0. While the hold is
    /// active, an unmeasured worker gets no slots. A worker whose telemetry
    /// never arrives keeps the previous fail-open ceiling after the hold.
    fn slots_for(&self, configured: u32, pressure: &PressureAssessment) -> u32 {
        let measured = pressure
            .capacity_free_gb()
            .is_some_and(|free| free.is_finite());
        if !measured && self.startup_hold_active() {
            return 0;
        }
        self.disk_slot_policy.effective_slots(configured, pressure)
    }

    fn startup_hold_active(&self) -> bool {
        self.unmeasured_capacity_hold_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| std::time::Instant::now() < until)
    }

    /// Whether this worker joined the pool too recently to refuse a request on
    /// its account: its startup hold is active, no capability report has
    /// arrived, and its connection has not been declared down. Until then its
    /// tools and disk read as absent, which is ignorance and not an answer.
    pub(crate) async fn awaiting_first_report(&self) -> bool {
        self.startup_hold_active()
            && matches!(
                self.status().await,
                WorkerStatus::Healthy | WorkerStatus::Degraded
            )
            && self.disk_capacity_observation.read().await.is_none()
            && !self.transport_is_down().await
    }

    /// Whether this worker missed its last health probe but too few in a row
    /// to be declared down. It gets no build until it answers again, and most
    /// likely it answers the next probe (bd-jpfso).
    pub(crate) async fn missed_probe_before_outage(&self) -> bool {
        if self.connection_is_ready()
            || !matches!(
                self.status().await,
                WorkerStatus::Healthy | WorkerStatus::Degraded
            )
            || self.circuit_state().await == Some(CircuitState::Open)
        {
            return false;
        }
        let transport = self.transport();
        let state = transport.state.lock().await;
        state.failures > 0 && !state.down
    }

    /// Whether this worker is out of service, but answered a health probe
    /// within `grace` (bd-6h6nr). Its connection, its circuit or both may have
    /// taken it out: a health command that times out opens the circuit of a
    /// worker that still connects. A half-open circuit counts, because it
    /// takes one build at a time. A quarantine or an operator's decision does
    /// not end by itself.
    pub(crate) async fn out_of_service_briefly(&self, grace: Duration) -> bool {
        let lifecycle = self.lifecycle().await;
        let in_service = matches!(
            lifecycle.eligibility,
            EligibilityState::Healthy | EligibilityState::Degraded
        ) && self.connection_is_ready()
            && self.circuit_state().await == Some(CircuitState::Closed);
        if in_service
            || lifecycle.admin != AdminIntent::Active
            || matches!(
                lifecycle.eligibility,
                EligibilityState::TemporaryBypass | EligibilityState::RecoveredPendingCanary
            )
        {
            return false;
        }
        self.probe_times()
            .last_success_unix_ms
            .and_then(|answered| {
                u64::try_from(chrono::Utc::now().timestamp_millis() - answered).ok()
            })
            .is_some_and(|age| Duration::from_millis(age) <= grace)
    }

    /// Available slots after disk derating, existing reservations, and the
    /// slots other dispatchers' builds hold on the worker.
    pub async fn available_slots(&self) -> u32 {
        let config = self.config.read().await;
        let pressure = self.pressure_assessment.read().await;
        let disk = self.disk_capacity_observation.read().await;
        self.reservable_slots(&config, &pressure, disk.as_ref())
            .saturating_sub(self.used_slots.load(Ordering::Relaxed))
    }

    /// Free GiB below which this worker refuses a large build, using the same
    /// reserve floor as slot derating and admission.
    pub(crate) fn large_build_free_gib(&self) -> u64 {
        self.disk_slot_policy.large_build_free_gib()
    }

    /// Free GiB at which this worker admits one more large build beside those
    /// in its ledger. `None` without a current probe.
    pub(crate) async fn large_build_room_gib(&self) -> Option<u64> {
        let sample = self.disk_capacity_observation().await?;
        let id = self.config.read().await.id.clone();
        sample.current_free_gib(id.as_str())?;
        Some(self.disk_slot_policy.large_build_room_gib(&sample))
    }

    /// Continuous disk-headroom credit using the same floor as slot admission.
    pub async fn disk_headroom(&self) -> f64 {
        let assessment = self.pressure_assessment.read().await;
        self.disk_slot_policy.headroom(&assessment)
    }

    /// Reserve capacity without an await after ownership is committed.
    ///
    /// All admission evidence is collected before the CAS. Retaining the
    /// config, pressure, and lifecycle read guards through the CAS prevents
    /// administrative, pressure, or capacity changes from racing that commit.
    /// Recheck Critical pressure here even if selection previously admitted the
    /// worker. Cancellation while awaiting those guards never changes accounting.
    pub async fn reserve_slots(&self, count: u32) -> bool {
        if count == 0 {
            return false;
        }
        let config = self.config.read().await;
        let pressure = self.pressure_assessment.read().await;
        let lifecycle = self.lifecycle.read().await;
        let disk = self.disk_capacity_observation.read().await;
        if self.pinned_only()
            || !lifecycle.is_schedulable()
            || pressure.state == PressureState::Critical
        {
            return false;
        }
        let ceiling = self.reservable_slots(&config, &pressure, disk.as_ref());
        self.reserve_slots_accounting(count, ceiling, None)
    }

    /// Reserve slots against the exact endpoint selected for a build and carry
    /// that endpoint's disk-capacity evidence across the durable-history handoff.
    ///
    /// There is no await after slot accounting succeeds. The caller can therefore
    /// synchronously publish durable ownership before cancellation becomes
    /// observable again. A retarget, retirement, stale lifecycle, Critical
    /// pressure, unsatisfied execution requirements, or insufficient capacity is
    /// refused before accounting changes.
    pub(crate) async fn reserve_slots_for_endpoint(
        &self,
        count: u32,
        endpoint: &WorkerEndpointSnapshot,
        requirements: &ExecutionRequirements<'_>,
    ) -> Option<WorkerSlotAdmission> {
        self.reserve_slots_for_selection(count, endpoint, requirements, None)
            .await
    }

    /// Revalidate the selection's circuit permit with endpoint and capacity
    /// evidence before accounting. Without a permit only a closed circuit may
    /// admit work. The caller commits the permit once durable ownership exists.
    pub(crate) async fn reserve_slots_for_selection(
        &self,
        count: u32,
        endpoint: &WorkerEndpointSnapshot,
        requirements: &ExecutionRequirements<'_>,
        permit: Option<&CircuitSelectionPermit>,
    ) -> Option<WorkerSlotAdmission> {
        if count == 0 {
            return None;
        }
        let config = self.config.read().await;
        // Recovery publishes circuit before lifecycle. Retain the circuit
        // guard through accounting without reversing that lock order.
        let circuit = self.circuit.read().await;
        // Match publish_capabilities' capability-before-pressure order and
        // retain this guard through the CAS. Every execution requirement must
        // still hold when a refresh publishes after selection. The optional
        // toolchain guard similarly fences a newly failed preflight without
        // cloning the inventory or doing remote work under these locks.
        let capabilities = self.capabilities.read().await;
        let toolchain_preflight = if requirements.preflight_cache_key().is_some() {
            Some(self.toolchain_preflight.read().await)
        } else {
            None
        };
        let pressure = self.pressure_assessment.read().await;
        let lifecycle = self.lifecycle.read().await;
        let disk_capacity = self
            .disk_capacity_observation
            .read()
            .await
            .clone()
            .map(|sample| self.charge_foreign_disk_hold(sample));

        let endpoint_current = !self.endpoint_incarnation.retired.load(Ordering::Acquire)
            && endpoint
                .incarnation
                .as_ref()
                .is_some_and(|incarnation| Arc::ptr_eq(incarnation, &self.endpoint_incarnation))
            && endpoint.generation == self.endpoint_incarnation.generation.load(Ordering::Acquire)
            && same_endpoint(&config, &endpoint.config)
            // Changing storage placement does not erase old physical-root
            // fences, but a new reservation must use its captured placement.
            && config.remote_base == endpoint.config.remote_base
            // A cap-only reload also leaves the physical endpoint intact.
            // Retry selection before spending slots under an obsolete limit.
            && rch_common::types::worker_growth_cap(&config.tags)
                == rch_common::types::worker_growth_cap(&endpoint.config.tags);
        if !endpoint_current
            || (self.pinned_only() && !requirements.pins(&config.id))
            || !permit.map_or(circuit.state() == CircuitState::Closed, |permit| {
                circuit.allows_selection(permit)
            })
            || !lifecycle.is_schedulable()
            || pressure.state == PressureState::Critical
            || !requirements.capabilities_satisfied(&capabilities)
        {
            return None;
        }
        let ceiling = self.reservable_slots(&config, &pressure, disk_capacity.as_ref());
        let preflight_provenance = match requirements.preflight_cache_key() {
            Some(cache_key) => {
                let evidence = toolchain_preflight.as_ref()?.verdicts.get(cache_key)?;
                if !evidence.verdict.usable || !evidence.verdict.is_fresh(TOOLCHAIN_PREFLIGHT_TTL) {
                    return None;
                }
                Some(&evidence.provenance)
            }
            None => None,
        };

        self.reserve_slots_accounting(count, ceiling, preflight_provenance)
            .then_some(WorkerSlotAdmission { disk_capacity })
    }

    /// Synchronous accounting boundary shared by ordinary and endpoint-bound
    /// admission. Successful ownership is returned in the same poll that
    /// changes the counter; there is no cancellable post-commit validation.
    fn reserve_slots_accounting(
        &self,
        count: u32,
        total_slots: u32,
        preflight_provenance: Option<&BackgroundProbe>,
    ) -> bool {
        let mut current = self.used_slots.load(Ordering::Relaxed);
        loop {
            if !self.connection_is_ready() {
                return false;
            }
            let Some(next) = current.checked_add(count) else {
                return false;
            };
            if next > total_slots {
                return false;
            }
            // Check readiness before acquiring watch guards. Retain the
            // preflight's original epochs across this CAS only, and recheck
            // them on every retry. Reconnection cannot revive old evidence.
            let commit = || {
                self.used_slots
                    .compare_exchange(current, next, Ordering::SeqCst, Ordering::Relaxed)
            };
            let result = match preflight_provenance {
                Some(provenance) => match provenance.with_current(commit) {
                    Some(result) => result,
                    None => return false,
                },
                None => commit(),
            };
            match result {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// Release slots after a job completes.
    ///
    /// If the worker is in `Draining` state and all slots are now free,
    /// automatically transitions to `Drained` state.
    pub async fn release_slots(&self, count: u32) {
        let mut current = self.used_slots.load(Ordering::Relaxed);
        loop {
            let new_val = current.saturating_sub(count);

            if count > current {
                let id = self.config.read().await.id.clone();
                tracing::warn!(
                    "Worker {}: attempted to release {} slots but only {} in use",
                    id,
                    count,
                    current
                );
            }

            match self.used_slots.compare_exchange(
                current,
                new_val,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }

        // Check if draining worker should transition to drained
        self.check_drain_complete().await;
    }

    /// Check if this worker has a cached copy of a project.
    pub async fn has_cached_project(&self, project: &str) -> bool {
        self.cached_projects
            .read()
            .await
            .iter()
            .any(|p| p == project)
    }

    /// Add a project to the cache list.
    pub async fn add_cached_project(&self, project: String) {
        let mut cache = self.cached_projects.write().await;
        if !cache.contains(&project) {
            // Limit cache size to prevent unbounded growth
            if cache.len() >= 100 {
                cache.remove(0);
            }
            cache.push(project);
        }
    }

    /// Update the speed score.
    pub fn set_speed_score(&self, score: f64) {
        self.speed_score.store(score.to_bits(), Ordering::Relaxed);
    }

    /// Get the current speed score.
    pub fn get_speed_score(&self) -> f64 {
        f64::from_bits(self.speed_score.load(Ordering::Relaxed))
    }

    /// Called only after the health monitor has validated the endpoint and
    /// publication permits. Build outcomes and status reads are not probes.
    pub(crate) fn record_probe_time(&self, finished_ms: i64, healthy: bool) {
        let mut times = self.probe_times.lock().unwrap_or_else(|e| e.into_inner());
        times.last_probe_unix_ms = Some(finished_ms);
        if healthy {
            times.last_success_unix_ms = Some(finished_ms);
        }
    }

    pub(crate) fn probe_times(&self) -> rch_common::readiness::WorkerProbeTimes {
        *self.probe_times.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Update the last observed worker latency (ms).
    pub fn set_last_latency_ms(&self, latency_ms: Option<u64>) {
        self.last_latency_ms
            .store(latency_ms.unwrap_or(0), Ordering::Relaxed);
    }

    /// Get the last observed worker latency (ms).
    pub fn last_latency_ms(&self) -> Option<u64> {
        let v = self.last_latency_ms.load(Ordering::Relaxed);
        if v == 0 { None } else { Some(v) }
    }

    pub(crate) fn memory(&self) -> Option<WorkerMemory> {
        *self.memory.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn set_memory(&self, memory: Option<WorkerMemory>) {
        *self.memory.lock().unwrap_or_else(|e| e.into_inner()) = memory;
    }

    /// Get the current circuit breaker state.
    pub async fn circuit_state(&self) -> Option<CircuitState> {
        Some(self.circuit.read().await.state())
    }

    /// Get the circuit stats (for internal use).
    pub async fn circuit_stats(&self) -> CircuitStats {
        self.circuit.read().await.clone()
    }

    /// Take the circuit failures, trips and recoveries not yet exported as
    /// metrics. Counted on this authoritative circuit, they include every
    /// writer: health probes, command outcomes, recovery and admin actions.
    pub async fn take_circuit_event_counts(&self) -> rch_common::CircuitEventCounts {
        self.circuit.write().await.take_event_counts()
    }

    /// Record a successful operation for circuit breaker.
    pub async fn record_success(&self) {
        let mut circuit = self.circuit.write().await;
        circuit.record_success();
    }

    /// Drive the authoritative circuit through a single health-check outcome.
    ///
    /// This is the ONE write path the health monitor uses to move
    /// `WorkerState.circuit` — the circuit the scheduler actually reads — so a
    /// worker that fails a probe short-circuits out of selection and a recovered
    /// worker rejoins, all through the shared
    /// [`CircuitStats::apply_health_outcome`] engine. Returns
    /// `(previous_state, new_state)` so the caller can detect transitions for
    /// alerting/metrics without a second lock.
    ///
    /// `transient` flags a retryable transport blip that survived the in-check
    /// retries; a transient half-open failure will not reopen the circuit.
    pub async fn record_health_check(
        &self,
        healthy: bool,
        transient: bool,
        config: &CircuitBreakerConfig,
    ) -> (CircuitState, CircuitState) {
        let mut circuit = self.circuit.write().await;
        let previous = circuit.state();
        let new = circuit.apply_health_outcome(healthy, transient, config);
        (previous, new)
    }

    /// Drive the authoritative circuit through a single *command-class*
    /// outcome (see [`CircuitStats::apply_command_outcome`]): an operation of
    /// the same shape as dispatched work — the telemetry poll, or a health
    /// probe whose session connected but whose command never completed.
    /// Returns `(previous_state, new_state)` like [`Self::record_health_check`].
    pub async fn record_command_outcome(
        &self,
        success: bool,
        config: &CircuitBreakerConfig,
    ) -> (CircuitState, CircuitState) {
        let mut circuit = self.circuit.write().await;
        let previous = circuit.state();
        let new = circuit.apply_command_outcome(success, config);
        (previous, new)
    }

    /// Acquire command-evidence publication within the caller's original
    /// deadline. Callers retain endpoint then network guards before this lock
    /// and commit without another await once all destination locks are held.
    pub(crate) async fn lock_command_outcome_before(
        &self,
        deadline: tokio::time::Instant,
    ) -> Option<tokio::sync::RwLockWriteGuard<'_, CircuitStats>> {
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        let guard = tokio::time::timeout_at(deadline, self.circuit.write())
            .await
            .ok()?;
        (tokio::time::Instant::now() < deadline).then_some(guard)
    }

    /// Acquire every live recovery destination before its durable commit.
    /// Callers retain store, endpoint, then network-publication guards. Match
    /// command failure's circuit-before-error order; lifecycle is acquired last.
    /// The callback must commit synchronously, without awaiting or reborrowing
    /// the admission watches, so cancellation cannot retire a durable quarantine
    /// and then abandon its matching live transition.
    pub(crate) async fn with_recovery_state_before<T>(
        &self,
        deadline: tokio::time::Instant,
        provenance: &BackgroundProbe,
        commit: impl FnOnce(&mut WorkerLifecycle, &mut CircuitStats, &mut Option<String>) -> T,
    ) -> Option<T> {
        if tokio::time::Instant::now() >= deadline || !provenance.is_current() {
            return None;
        }
        let acquire = async {
            let circuit = self.circuit.write().await;
            let last_error = self.last_error_msg.write().await;
            let lifecycle = self.lifecycle.write().await;
            (lifecycle, circuit, last_error)
        };
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => None,
            (mut lifecycle, mut circuit, mut last_error) = acquire => {
                provenance.with_current(|| {
                    if tokio::time::Instant::now() >= deadline {
                        return None;
                    }
                    Some(commit(&mut lifecycle, &mut circuit, &mut last_error))
                }).flatten()
            }
        }
    }

    /// Record a failed operation for circuit breaker.
    pub async fn record_failure(&self, error_msg: Option<String>) {
        let mut circuit = self.circuit.write().await;
        circuit.record_failure();

        if let Some(msg) = error_msg {
            *self.last_error_msg.write().await = Some(msg);
        }
    }

    /// Check if circuit should open based on config.
    pub async fn should_open_circuit(&self, config: &CircuitBreakerConfig) -> bool {
        self.circuit.read().await.should_open(config)
    }

    /// Check if circuit should transition to half-open.
    pub async fn should_half_open(&self, config: &CircuitBreakerConfig) -> bool {
        self.circuit.read().await.should_half_open(config)
    }

    /// Check if circuit should close.
    pub async fn should_close_circuit(&self, config: &CircuitBreakerConfig) -> bool {
        self.circuit.read().await.should_close(config)
    }

    /// Check if we can send a probe request.
    pub async fn can_probe(&self, config: &CircuitBreakerConfig) -> bool {
        self.circuit.read().await.can_probe(config)
    }

    /// Start a probe request.
    pub async fn start_probe(&self, config: &CircuitBreakerConfig) -> bool {
        self.circuit.write().await.start_probe(config)
    }

    /// Claim a selection's circuit admission atomically, with cancellation
    /// returning an unused half-open probe without another async operation.
    pub(crate) async fn reserve_circuit_selection(
        &self,
        config: &CircuitBreakerConfig,
    ) -> Option<CircuitSelectionPermit> {
        self.circuit.write().await.reserve_selection(config)
    }

    /// Open the circuit.
    pub async fn open_circuit(&self) {
        self.circuit.write().await.open();
    }

    /// Transition to half-open.
    pub async fn half_open_circuit(&self) {
        self.circuit.write().await.half_open();
    }

    /// Close the circuit.
    pub async fn close_circuit(&self) {
        self.circuit.write().await.close();
        // Clear last error on circuit close
        *self.last_error_msg.write().await = None;
    }

    /// Get the last error message.
    pub async fn last_error(&self) -> Option<String> {
        self.last_error_msg.read().await.clone()
    }

    /// Set an error message.
    pub async fn set_error(&self, msg: String) {
        *self.last_error_msg.write().await = Some(msg);
    }

    /// Skip overlapping probes instead of queuing more remote inventory scans.
    /// The guard releases on normal completion, error, panic or cancellation.
    pub fn try_capability_probe(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.capability_probe.try_lock().ok()
    }

    /// Wait up to `deadline` for an in-flight capability probe to finish before
    /// starting a fresh post-completion disk-capacity probe (bd-yeb9u).
    pub(crate) async fn lock_capability_probe_until(
        &self,
        deadline: tokio::time::Instant,
    ) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        tokio::time::timeout_at(deadline, self.capability_probe.lock())
            .await
            .ok()
    }

    /// Record that a build completion or disk invalidation requires a fresh
    /// post-event capability/disk-capacity observation (bd-yeb9u).
    ///
    /// Uses `SeqCst` to pair with `DiskRefreshRunnerGuard::release_or_reacquire`
    /// (Dekker store-load synchronization so no wakeup can be lost between
    /// setting `pending` and checking `runner_active`).
    pub(crate) fn request_disk_capacity_refresh(&self) {
        self.disk_refresh_pending.store(true, Ordering::SeqCst);
    }

    /// Atomically consume a pending disk-capacity refresh request.
    pub(crate) fn take_disk_capacity_refresh_pending(&self) -> bool {
        self.disk_refresh_pending.swap(false, Ordering::SeqCst)
    }

    /// Clear any pending disk-capacity refresh (e.g. when disabled/bypassed).
    pub(crate) fn clear_disk_capacity_refresh_pending(&self) {
        self.disk_refresh_pending.store(false, Ordering::SeqCst);
    }

    /// Whether a background disk-capacity refresh is still pending.
    pub(crate) fn disk_capacity_refresh_pending(&self) -> bool {
        self.disk_refresh_pending.load(Ordering::SeqCst)
    }

    /// Claim the single-flight background disk-capacity refresh runner for this
    /// worker. Returns `None` if a runner is already active (it will pick up the
    /// `disk_refresh_pending` flag on its next check).
    pub(crate) fn try_claim_disk_refresh_runner(
        self: &Arc<Self>,
    ) -> Option<DiskRefreshRunnerGuard> {
        self.disk_refresh_runner_active
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| DiskRefreshRunnerGuard {
                worker: Arc::clone(self),
                active: true,
            })
    }

    #[cfg(test)]
    pub(crate) fn disk_refresh_runner_active(&self) -> bool {
        self.disk_refresh_runner_active.load(Ordering::SeqCst)
    }
}

/// Single-flight guard for the background disk-capacity refresh runner on one
/// worker (`bd-yeb9u`). Ensures `disk_refresh_runner_active` is always reset on
/// exit, panic, or task cancellation, while `release_or_reacquire` closes the
/// lost-wakeup window when a new completion lands right as the runner finishes.
pub(crate) struct DiskRefreshRunnerGuard {
    worker: Arc<WorkerState>,
    active: bool,
}

impl DiskRefreshRunnerGuard {
    pub(crate) fn release_or_reacquire(&mut self) -> bool {
        if !self.active {
            return false;
        }
        self.active = false;
        self.worker
            .disk_refresh_runner_active
            .store(false, Ordering::SeqCst);
        if self.worker.disk_capacity_refresh_pending()
            && self
                .worker
                .disk_refresh_runner_active
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            self.active = true;
            return true;
        }
        false
    }
}

impl Drop for DiskRefreshRunnerGuard {
    fn drop(&mut self) {
        if self.active {
            self.worker
                .disk_refresh_runner_active
                .store(false, Ordering::SeqCst);
        }
    }
}

impl WorkerState {
    /// Test fixtures publish through the same generation-checked boundary.
    #[cfg(test)]
    pub async fn set_capabilities(&self, capabilities: WorkerCapabilities) {
        let context = self.capability_probe_context().await;
        assert!(self.publish_capabilities(context, capabilities).await);
    }

    pub(crate) async fn capability_probe_context(&self) -> CapabilityProbeContext {
        // Before `running_slots`: a build counted there that ends right after
        // must make this sample stale, not leave its slots subtracted from it.
        let started_at = Instant::now();
        let running_slots = match self.build_history.get() {
            Some(history) => history.running_slots(self.id.as_str()),
            None => self.used_slots.load(Ordering::Acquire),
        };
        let own_pools = self.own_overlay_pools();
        let config = self.config.read().await;
        let transport = self.transport();
        let preflight_epoch = Arc::clone(&self.toolchain_preflight.read().await.epoch);
        CapabilityProbeContext {
            config: config.clone(),
            started_at,
            running_slots,
            own_pools,
            generation: self.disk_capacity_generation.load(Ordering::Acquire),
            network_revision: *self.network_changes.borrow(),
            transport_generation: transport.disk_capacity_generation.load(Ordering::Acquire),
            current_transport_generation: Arc::clone(&transport.disk_capacity_generation),
            preflight_epoch,
            deadline: None,
            toolchain_verdicts: ToolchainVerdictRevocation::Always,
        }
    }

    fn own_overlay_pools(&self) -> HashSet<String> {
        self.build_history
            .get()
            .map_or_else(HashSet::new, |history| {
                history.overlay_pools(self.id.as_str())
            })
    }

    /// Whether another dispatcher's build uses this target pool's source folder
    /// here. A build sent after it can only wait, with its slots and its disk
    /// reserved (bd-ljbuy).
    pub(crate) async fn overlay_pool_used_elsewhere(&self, pool: &str) -> bool {
        self.disk_capacity_observation
            .read()
            .await
            .as_ref()
            .is_some_and(|sample| sample.pool_used_elsewhere(self.id.as_str(), pool))
    }

    /// Publish a probe only for the endpoint/generation that launched it. No
    /// config lock is held over SSH; this short read lock fences local publish
    /// against retargeting while the snapshots and preflight invalidation are
    /// committed together. Inventory is a reason to recheck execution, never
    /// a substitute for a successful concrete-toolchain execution probe; the
    /// context's [`ToolchainVerdictRevocation`] says whether an unchanged
    /// rustc/rustup inventory is such a reason.
    pub(crate) async fn publish_capabilities(
        &self,
        context: CapabilityProbeContext,
        mut capabilities: WorkerCapabilities,
    ) -> bool {
        let deadline = context.deadline;
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return false;
        }
        // A build of this daemon's that began during the probe may be in the
        // report too. Its pool must not look like somebody else's when it ends.
        let mut own_pools = context.own_pools.clone();
        own_pools.extend(self.own_overlay_pools());
        let publication = async {
            let config = self.config.read().await;
            let _publication = self.network_transition.lock().await;
            // Match reservation's capability -> preflight -> pressure -> disk order.
            // Acquire every destination before changing generation or any
            // cached snapshot: cancellation while queued keeps old evidence.
            let mut cached = self.capabilities.write().await;
            let mut preflight = self.toolchain_preflight.write().await;
            let mut pressure = self.pressure_assessment.write().await;
            let mut disk = self.disk_capacity_observation.write().await;
            if *self.network_changes.borrow() != context.network_revision
                || context.current_transport_generation.load(Ordering::Acquire)
                    != context.transport_generation
                || !Arc::ptr_eq(&context.preflight_epoch, &preflight.epoch)
            {
                return false;
            }
            if config.id != context.config.id
                || config.host != context.config.host
                || config.user != context.config.user
                || config.identity_file != context.config.identity_file
                || config.remote_base != context.config.remote_base
            {
                return false;
            }
            capabilities.bind_staging_disk(config.remote_base.as_deref());
            let pressure_config = DiskPressurePolicyConfig::configured();
            let next_pressure = refresh_pressure_policy(&capabilities, &pressure, &pressure_config);
            let generation = context.generation.wrapping_add(1);
            let observation = DiskCapacityObservation::from_capabilities(
                config.id.to_string(),
                &capabilities,
                generation,
                Arc::clone(&self.disk_capacity_generation),
                context.transport_generation,
                context.current_transport_generation,
                context.started_at,
            )
            .map(|sample| sample.beside_own_builds(context.running_slots, &own_pools));
            if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
                return false;
            }
            if self
                .disk_capacity_generation
                .compare_exchange(
                    context.generation,
                    generation,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return false;
            }
            let revoke_toolchain_verdicts = match context.toolchain_verdicts {
                ToolchainVerdictRevocation::Always => true,
                ToolchainVerdictRevocation::OnInventoryChange => {
                    !same_toolchain_inventory(&cached, &capabilities)
                }
            };
            if let Some(report) = &observation {
                self.weigh_foreign_disk_hold(report);
            }
            // No await follows the commit. Readers cannot observe a cancelled
            // publication's new disk generation paired with old capabilities.
            *disk = observation;
            self.note_lost_components(&cached, &capabilities);
            *cached = capabilities;
            self.note_critical_pressure(next_pressure.state);
            *pressure = next_pressure;
            if revoke_toolchain_verdicts {
                preflight.invalidate();
            }
            true
        };
        match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, publication)
                .await
                .unwrap_or(false),
            None => publication.await,
        }
    }

    /// Call while the capabilities are locked for writing, so that both agree.
    fn note_lost_components(&self, before: &WorkerCapabilities, after: &WorkerCapabilities) {
        let listed: HashSet<&String> = after.rustup_components.iter().collect();
        let now = Instant::now();
        let mut lost = self
            .lost_components
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        lost.retain(|component, _| !listed.contains(component));
        for component in &before.rustup_components {
            if !listed.contains(component) {
                lost.insert(component.clone(), now);
            }
        }
    }

    /// Toolchain components that this worker listed until less than `grace` ago
    /// (bd-0tzoj). It leaves out what rustup did not answer in time, and with a
    /// slow drive that can be every component of a toolchain. Never a reason to
    /// start a build, only to wait for the next report.
    pub(crate) fn components_lost_within(&self, grace: Duration) -> Vec<String> {
        self.lost_components
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, since)| since.elapsed() <= grace)
            .map(|(component, _)| component.clone())
            .collect()
    }

    /// Note the outcome of a toolchain check, and tell for how long this worker
    /// has given no answer about that toolchain. Nobody asks while no build
    /// needs it, so a series ends once `gap` passes without a check.
    pub(crate) fn toolchain_unanswered_for(
        &self,
        toolchain: &str,
        answered: bool,
        gap: Duration,
    ) -> Duration {
        let mut open = self
            .unanswered_toolchain_checks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        open.retain(|_, (_, last)| last.elapsed() <= gap);
        if answered {
            open.remove(toolchain);
            return Duration::ZERO;
        }
        let now = Instant::now();
        let (since, last) = open.entry(toolchain.to_owned()).or_insert((now, now));
        *last = now;
        since.elapsed()
    }

    /// Make the open series of unanswered toolchain checks look `age` old.
    #[cfg(test)]
    pub(crate) fn backdate_unanswered_toolchain_checks(&self, age: Duration) {
        let mut open = self.unanswered_toolchain_checks.lock().unwrap();
        assert!(!open.is_empty(), "no unanswered check to backdate");
        for (since, _) in open.values_mut() {
            *since = Instant::now().checked_sub(age).unwrap();
        }
    }

    /// Make the components that this worker no longer lists look lost for `age`.
    #[cfg(test)]
    pub(crate) fn backdate_lost_components(&self, age: Duration) {
        let mut lost = self.lost_components.lock().unwrap();
        assert!(!lost.is_empty(), "no lost component to backdate");
        for since in lost.values_mut() {
            *since = Instant::now().checked_sub(age).unwrap();
        }
    }

    /// Get worker capabilities.
    pub async fn capabilities(&self) -> WorkerCapabilities {
        self.capabilities.read().await.clone()
    }

    pub(crate) async fn disk_capacity_observation(&self) -> Option<DiskCapacityObservation> {
        self.disk_capacity_observation.read().await.clone()
    }

    /// The capacity sample as admission must use it: charged with any live
    /// hold for space other dispatchers reserve on this worker. Pressure,
    /// cleanup and footprint learning keep the measured sample.
    pub(crate) async fn admission_disk_capacity(&self) -> Option<DiskCapacityObservation> {
        let sample = self.disk_capacity_observation.read().await.clone()?;
        Some(self.charge_foreign_disk_hold(sample))
    }

    fn charge_foreign_disk_hold(&self, sample: DiskCapacityObservation) -> DiskCapacityObservation {
        let endpoint_generation = self.endpoint_incarnation.generation.load(Ordering::Acquire);
        let held = *self
            .foreign_disk_hold
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        match held.filter(|held| held.charged(Instant::now(), endpoint_generation)) {
            Some(held) => sample.withholding(held.withheld_gib, held.refused.disk),
            None => sample,
        }
    }

    /// Charge admission with space other dispatchers hold on this endpoint,
    /// inferred from its prelaunch refusal of a build this daemon placed
    /// there. Both a charged hold and a new one are lower bounds, so the
    /// larger stays, unless they are for the worker's two disks: only the
    /// newer one is kept then.
    pub(crate) async fn hold_foreign_disk_reservations(
        &self,
        endpoint: &WorkerEndpointSnapshot,
        withheld_gib: u64,
        refused: RefusedDiskPlacement,
    ) -> bool {
        if withheld_gib == 0 {
            return false;
        }
        let Some(_guard) = self.lock_current_endpoint(endpoint).await else {
            return false;
        };
        let now = Instant::now();
        let endpoint_generation = self.endpoint_incarnation.generation.load(Ordering::Acquire);
        let mut hold = self
            .foreign_disk_hold
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let previous = hold.filter(|held| {
            held.endpoint_generation == endpoint_generation
                && BuildDisk::may_share(held.refused.disk, refused.disk)
        });
        let charged = previous.filter(|held| held.charged(now, endpoint_generation));
        let charged_gib = charged.map_or(0, |held| held.withheld_gib);
        let misled = previous.is_some_and(|held| held.misled(refused.placed_at));
        if withheld_gib >= charged_gib || misled {
            *hold = Some(ForeignDiskHold {
                withheld_gib: withheld_gib.max(charged_gib),
                recorded_at: now,
                endpoint_generation,
                refused,
                unexplained_at: previous.and_then(|held| held.unexplained_at),
                refused_again: misled || charged.is_some_and(|held| held.refused_again),
                report: HoldReport::Awaited,
            });
        }
        true
    }

    /// The caller has just published `report` for the current endpoint.
    fn weigh_foreign_disk_hold(&self, report: &DiskCapacityObservation) {
        let endpoint_generation = self.endpoint_incarnation.generation.load(Ordering::Acquire);
        let mut hold = self
            .foreign_disk_hold
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(held) = hold
            .as_mut()
            .filter(|held| held.endpoint_generation == endpoint_generation)
        {
            held.weigh(report);
        }
    }

    #[cfg(test)]
    pub(crate) fn age_foreign_disk_hold(&self, by: Duration) {
        let mut hold = self
            .foreign_disk_hold
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let held = hold.as_mut().expect("no foreign disk hold to age");
        for at in std::iter::once(&mut held.recorded_at).chain(held.unexplained_at.as_mut()) {
            *at = at
                .checked_sub(by)
                .expect("the monotonic clock cannot go back that far");
        }
    }

    /// Invalidate cached disk capacity for the active endpoint after a
    /// prelaunch worker-side disk admission refusal (`RCH-E330`, exit 120).
    ///
    /// Bumps the generation fence, so neither the cached sample nor an
    /// in-flight capability probe can fund admission again, and clears
    /// `next_probe` so the refresh can run immediately without quarantining
    /// the worker or disrupting its SSH circuit.
    ///
    /// The sample itself stays, now stale, as after a shared-transport
    /// failure. Selection awaits or starts a fresh probe for a stale worker,
    /// and a queued request may keep waiting for one. A missing sample is
    /// `Unknown` instead, which selection never probes: clearing it refused
    /// pinned requests outright until the health loop's probe landed, 152 of
    /// 156 such refusals in 24 h on mac-studio (bd-4h757).
    pub(crate) async fn invalidate_disk_capacity_for_endpoint(
        &self,
        endpoint: &WorkerEndpointSnapshot,
    ) -> bool {
        let Some(_guard) = self.lock_current_endpoint(endpoint).await else {
            return false;
        };
        self.disk_capacity_generation.fetch_add(1, Ordering::AcqRel);
        let transport = self.transport();
        if let Ok(_probe) = transport.probe.try_lock() {
            let mut state = transport.state.lock().await;
            if self.connection_is_ready() && !state.down {
                state.next_probe = None;
            }
        }
        true
    }

    /// Re-evaluate concrete toolchains after a successful inventory reload.
    /// Keep existing ownership, health and disk observations, but also fence
    /// capability probes that started before this explicit refresh boundary.
    pub(crate) async fn invalidate_toolchain_preflight(&self) {
        let _config = self.config.read().await;
        let _publication = self.network_transition.lock().await;
        self.toolchain_preflight.write().await.invalidate();
    }

    /// Join the current probe for this toolchain or become its scoped owner.
    /// The registry lock never spans remote I/O, and dropping an owner removes
    /// its entry even when selection is cancelled before a verdict is stored.
    pub(crate) async fn claim_toolchain_preflight(
        &self,
        toolchain: &str,
    ) -> ToolchainPreflightAdmission {
        self.toolchain_preflight
            .read()
            .await
            .flights
            .claim(toolchain)
    }

    /// Become the only background renewal of this toolchain's verdict, or
    /// learn that one is already running. Selections claim `flights` and
    /// never wait here; an inventory refresh or reload cancels renewals too.
    pub(crate) async fn claim_toolchain_refresh(
        &self,
        toolchain: &str,
    ) -> ToolchainPreflightAdmission {
        self.toolchain_preflight
            .read()
            .await
            .refreshes
            .claim(toolchain)
    }

    /// Admit at most one background renewal of this toolchain's verdict per
    /// `interval`, whatever its outcome. A queued build polls selection every
    /// second, and while a worker cannot be reached each poll would otherwise
    /// start another renewal until the verdict expires. A refresh or reload
    /// starts a new schedule.
    pub(crate) async fn claim_toolchain_renewal(
        &self,
        toolchain: &str,
        interval: Duration,
    ) -> bool {
        let now = current_unix_ms();
        let mut cache = self.toolchain_preflight.write().await;
        if cache.renewal_attempts.get(toolchain).is_some_and(|last| {
            (0..duration_millis_i64(interval)).contains(&now.saturating_sub(*last))
        }) {
            return false;
        }
        cache.renewal_attempts.insert(toolchain.to_owned(), now);
        true
    }

    /// Register the latest attempt for one toolchain before remote I/O.
    /// Different toolchains can probe concurrently. For the same toolchain,
    /// only the newest attempt may publish, regardless of completion order.
    pub(crate) async fn begin_toolchain_preflight(
        &self,
        toolchain: &str,
    ) -> ToolchainPreflightProbe {
        let probe = ToolchainPreflightProbe {
            toolchain: toolchain.to_owned(),
            identity: Arc::new(()),
        };
        self.toolchain_preflight
            .write()
            .await
            .probes
            .insert(probe.toolchain.clone(), Arc::clone(&probe.identity));
        probe
    }

    /// Seed a current verdict in tests without running a remote probe.
    #[cfg(test)]
    pub async fn record_toolchain_preflight(
        &self,
        toolchain: String,
        usable: bool,
        reason: Option<String>,
    ) {
        self.record_toolchain_preflight_at(toolchain, usable, reason, current_unix_ms())
            .await;
    }

    /// Seed expired or future-dated evidence without sleeping in regressions.
    #[cfg(test)]
    pub(crate) async fn record_toolchain_preflight_at(
        &self,
        toolchain: String,
        usable: bool,
        reason: Option<String>,
        checked_at_unix_ms: i64,
    ) {
        let mut cache = self.toolchain_preflight.write().await;
        cache.probes.remove(&toolchain);
        cache.verdicts.insert(
            toolchain,
            ToolchainPreflightEvidence {
                verdict: ToolchainPreflightStatus {
                    usable,
                    reason,
                    checked_at_unix_ms,
                },
                provenance: self.network_revision_guard(),
            },
        );
    }

    /// Publish a completed verdict only for the latest attempt in its original
    /// inventory/network epochs and budget. Waiting for the cache lock cannot
    /// renew revoked, superseded or late evidence.
    pub(crate) async fn record_toolchain_preflight_before(
        &self,
        probe: &ToolchainPreflightProbe,
        usable: bool,
        reason: Option<String>,
        provenance: &BackgroundProbe,
        deadline: tokio::time::Instant,
    ) -> bool {
        if tokio::time::Instant::now() >= deadline || !provenance.is_current() {
            return false;
        }
        let Ok(mut cache) =
            tokio::time::timeout_at(deadline, self.toolchain_preflight.write()).await
        else {
            return false;
        };
        if tokio::time::Instant::now() >= deadline
            || !provenance.is_current()
            || !cache
                .probes
                .get(&probe.toolchain)
                .is_some_and(|current| Arc::ptr_eq(current, &probe.identity))
        {
            return false;
        }
        cache.probes.remove(&probe.toolchain);
        cache.verdicts.insert(
            probe.toolchain.clone(),
            ToolchainPreflightEvidence {
                verdict: ToolchainPreflightStatus {
                    usable,
                    reason,
                    checked_at_unix_ms: current_unix_ms(),
                },
                provenance: provenance.clone(),
            },
        );
        true
    }

    /// Retrieve a verdict only while its original worker and transport epochs
    /// remain current. Recovery requires a new probe for successes and failures.
    pub async fn toolchain_preflight_status(
        &self,
        toolchain: &str,
    ) -> Option<ToolchainPreflightStatus> {
        self.toolchain_preflight
            .read()
            .await
            .verdicts
            .get(toolchain)
            .filter(|evidence| evidence.provenance.is_current())
            .map(|evidence| evidence.verdict.clone())
    }

    /// Update the latest disk-pressure policy assessment.
    pub async fn set_pressure_assessment(&self, assessment: PressureAssessment) {
        let mut pressure = self.pressure_assessment.write().await;
        self.note_critical_pressure(assessment.state);
        *pressure = assessment;
    }

    /// Call while the assessment is locked for writing, so that both agree.
    fn note_critical_pressure(&self, state: PressureState) {
        let mut since = self
            .critical_pressure_since
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if state == PressureState::Critical {
            since.get_or_insert_with(Instant::now);
        } else {
            *since = None;
        }
    }

    /// Whether critical pressure has lasted longer than `grace` (bd-bwbpl). A
    /// stall while something writes or deletes a lot, or one large compile,
    /// often passes within minutes. It has not lasted if it ended after the
    /// caller read the assessment.
    pub(crate) fn critical_pressure_outlasted(&self, grace: Duration) -> bool {
        self.critical_pressure_since
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|since| since.elapsed() > grace)
    }

    /// Make the critical pressure of this worker look `age` old, or as if it
    /// ended after a caller had read the assessment.
    #[cfg(test)]
    pub(crate) fn backdate_critical_pressure(&self, age: Option<Duration>) {
        let mut since = self.critical_pressure_since.lock().unwrap();
        assert!(since.is_some(), "no critical pressure to backdate");
        *since = age.map(|age| Instant::now().checked_sub(age).unwrap());
    }

    /// Get the latest disk-pressure policy assessment.
    pub async fn pressure_assessment(&self) -> PressureAssessment {
        self.pressure_assessment.read().await.clone()
    }

    /// Check current capability evidence for a command's required runtime.
    pub async fn has_runtime(&self, required: RequiredRuntime) -> bool {
        self.capabilities.read().await.has_runtime(required)
    }

    /// Check if this worker has Bun installed.
    pub async fn has_bun(&self) -> bool {
        self.capabilities.read().await.has_bun()
    }

    /// Check if this worker has Node.js installed.
    pub async fn has_node(&self) -> bool {
        self.capabilities.read().await.has_node()
    }

    /// Check if this worker has Rust installed.
    pub async fn has_rust(&self) -> bool {
        self.capabilities.read().await.has_rust()
    }

    /// Check if this worker has Nix installed (nix binary + `/nix/store`).
    pub async fn has_nix(&self) -> bool {
        self.capabilities.read().await.has_nix()
    }

    /// Whether this worker has the Go toolchain installed.
    pub async fn has_go(&self) -> bool {
        self.capabilities.read().await.has_go()
    }

    /// Whether this worker can run `cargo zigbuild` (cargo-zigbuild + zig).
    pub async fn has_zig(&self) -> bool {
        self.capabilities.read().await.has_zig()
    }

    /// Disable the worker with an optional reason.
    /// Sets status to Disabled and records the timestamp and reason.
    pub async fn disable(&self, reason: Option<String>) {
        let _transition = self.network_transition.lock().await;
        self.disable_locked(reason).await;
    }

    /// Apply a completed probe's disable policy only to the worker and
    /// administrative decision that admitted it. Retain both guards through
    /// the transition so retarget, removal, and a later enable cannot race the
    /// comparison. Existing build reservations remain owned by this state.
    pub(crate) async fn disable_from_probe(
        &self,
        endpoint: &WorkerEndpointSnapshot,
        admission: &BackgroundProbe,
        admitted_admin: AdminIntent,
        reason: Option<String>,
    ) -> bool {
        let Some(_endpoint) = self.lock_current_endpoint(endpoint).await else {
            return false;
        };
        let Some(_transition) = self.lock_network_publication(admission).await else {
            return false;
        };
        if self.lifecycle.read().await.admin != admitted_admin
            || !self.background_network_allowed().await
        {
            return false;
        }
        self.disable_locked(reason).await;
        true
    }

    /// Caller owns network_transition; conditional publishers also retain the
    /// endpoint guard. Do not reacquire either lock while applying the change.
    async fn disable_locked(&self, reason: Option<String>) {
        *self.drain_completion.write().await = DrainCompletionAction::StayDrained;
        self.lifecycle
            .write()
            .await
            .set_admin(AdminIntent::Disabled);
        self.require_connection_probe();
        self.set_pooled_connections_enabled(false).await;
        *self.disabled_reason.write().await = reason;
        self.disabled_at
            .store(current_unix_secs_for_disabled_at(), Ordering::Relaxed);
    }

    pub(crate) fn pinned_only(&self) -> bool {
        self.pinned_only.load(Ordering::Acquire)
    }

    /// Start draining the worker (no new jobs, but finish existing).
    pub async fn drain(&self) {
        let transition = self.network_transition.lock().await;
        let admin = self.lifecycle.read().await.admin;
        let disabled = admin == AdminIntent::Disabled
            || matches!(
                *self.drain_completion.read().await,
                DrainCompletionAction::Disable { .. }
            );
        if !disabled {
            *self.drain_completion.write().await = DrainCompletionAction::StayDrained;
            if admin == AdminIntent::Active {
                self.lifecycle
                    .write()
                    .await
                    .set_admin(AdminIntent::Draining);
            }
            self.pinned_only.store(false, Ordering::Release);
        }
        drop(transition);
        self.check_drain_complete().await;
    }

    /// Start draining a worker that should be removed once active jobs finish.
    pub async fn drain_for_removal(&self) {
        let transition = self.network_transition.lock().await;
        self.removal_pending.store(true, Ordering::Release);
        let admin = self.lifecycle.read().await.admin;
        if admin == AdminIntent::Active {
            *self.drain_completion.write().await = DrainCompletionAction::ResumeOnConfigReturn;
            self.lifecycle
                .write()
                .await
                .set_admin(AdminIntent::Draining);
        }
        drop(transition);
        self.check_drain_complete().await;
    }

    /// Start draining a worker that should become disabled once active jobs finish.
    pub async fn drain_then_disable(&self, reason: Option<String>) {
        let transition = self.network_transition.lock().await;
        let disabled = self.lifecycle.read().await.admin == AdminIntent::Disabled;
        if disabled {
            // A repeated disable with drain requested must not relax an
            // already effective disable while its existing builds finish.
            *self.disabled_reason.write().await = reason;
            self.disabled_at
                .store(current_unix_secs_for_disabled_at(), Ordering::Relaxed);
        } else {
            *self.drain_completion.write().await = DrainCompletionAction::Disable { reason };
            self.lifecycle
                .write()
                .await
                .set_admin(AdminIntent::Draining);
        }
        self.require_connection_probe();
        self.set_pooled_connections_enabled(false).await;
        drop(transition);
        self.check_drain_complete().await;
    }

    /// Enable a previously disabled/draining worker.
    /// Clears disabled reason and timestamp, sets status to Healthy.
    pub async fn enable(&self) {
        let _transition = self.network_transition.lock().await;
        let removed = self.removal_pending.load(Ordering::Acquire);
        *self.drain_completion.write().await = if removed {
            DrainCompletionAction::ResumeOnConfigReturn
        } else {
            DrainCompletionAction::StayDrained
        };
        // Operator re-enable clears administrative disable and quarantine. It
        // does not reintroduce missing inventory: those owners remain draining
        // until their builds finish or configuration explicitly restores them.
        let mut lifecycle = WorkerLifecycle::new();
        if removed {
            lifecycle.set_admin(if self.used_slots() == 0 {
                AdminIntent::Drained
            } else {
                AdminIntent::Draining
            });
        }
        {
            let mut current = self.lifecycle.write().await;
            *current = lifecycle;
            self.pinned_only.store(false, Ordering::Release);
        }
        self.revoke_background_network();
        let ready = self.connection_is_ready();
        let transport = self.transport();
        transport.reset().await;
        self.connection_ready.store(ready, Ordering::Release);
        self.ready_transport_revision
            .store(transport.revision(), Ordering::Release);
        // Admission still requires the next health probe for monitored daemon
        // workers. An explicit enable does not prove the SSH endpoint is up.
        self.set_pooled_connections_enabled(self.background_network_allowed().await)
            .await;
        *self.disabled_reason.write().await = None;
        self.disabled_at.store(0, Ordering::Relaxed);
        // Also reset the circuit breaker — `WorkerState.circuit` is the single
        // source of truth the scheduler reads, and re-enabling a worker whose
        // circuit is still Open/HalfOpen would leave it short-circuited out of
        // selection despite the operator explicitly bringing it back. This is a
        // REAL reset (clears failure/success counters and error history), not a
        // status flip. (Also clears last_error_msg, matching close_circuit.)
        self.circuit.write().await.close();
        *self.last_error_msg.write().await = None;
    }

    /// Check if worker is disabled (operator admin intent).
    pub async fn is_disabled(&self) -> bool {
        self.lifecycle.read().await.admin == AdminIntent::Disabled
    }

    /// Check if worker is draining (operator admin intent).
    pub async fn is_draining(&self) -> bool {
        self.lifecycle.read().await.admin == AdminIntent::Draining
    }

    /// Check if worker is drained (drain complete, no active jobs).
    pub async fn is_drained(&self) -> bool {
        self.lifecycle.read().await.admin == AdminIntent::Drained
    }

    /// Check if draining worker has completed all jobs and apply the recorded completion action.
    ///
    /// Plain drains transition to `Drained`, config-removal drains become pruneable, and
    /// drain-before-disable transitions to `Disabled` while preserving the disable reason.
    pub async fn check_drain_complete(&self) {
        let _transition = self.network_transition.lock().await;
        let used = self.used_slots.load(Ordering::Acquire);
        if used != 0 || self.lifecycle.read().await.admin != AdminIntent::Draining {
            return;
        }

        let completion = self.drain_completion.read().await.clone();
        let mut lifecycle = self.lifecycle.write().await;
        if lifecycle.admin != AdminIntent::Draining || self.used_slots.load(Ordering::Acquire) != 0
        {
            return;
        }

        let disable_reason = match completion {
            DrainCompletionAction::StayDrained | DrainCompletionAction::ResumeOnConfigReturn => {
                lifecycle.set_admin(AdminIntent::Drained);
                None
            }
            DrainCompletionAction::Disable { reason } => {
                lifecycle.set_admin(AdminIntent::Disabled);
                Some(reason)
            }
        };
        drop(lifecycle);

        self.revoke_background_network();
        self.set_pooled_connections_enabled(false).await;

        if let Some(reason) = disable_reason {
            *self.disabled_reason.write().await = reason;
            self.disabled_at
                .store(current_unix_secs_for_disabled_at(), Ordering::Relaxed);
            *self.drain_completion.write().await = DrainCompletionAction::StayDrained;
        }
    }

    pub(crate) async fn remove_after_drain_pending(&self) -> bool {
        self.removal_pending.load(Ordering::Acquire)
    }

    /// Get the reason this worker was disabled (if any).
    pub async fn disabled_reason(&self) -> Option<String> {
        self.disabled_reason.read().await.clone()
    }

    /// Get the timestamp when this worker was disabled (Unix seconds).
    pub fn disabled_at(&self) -> Option<i64> {
        let v = self.disabled_at.load(Ordering::Relaxed);
        if v == 0 { None } else { Some(v) }
    }

    /// Get the number of slots currently in use.
    pub fn used_slots(&self) -> u32 {
        self.used_slots.load(Ordering::Relaxed)
    }

    /// Startup-only reconstruction, independent of present admission limits.
    pub fn restore_slots(&self, count: u32) -> std::io::Result<()> {
        self.used_slots
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                used.checked_add(count)
            })
            .map(|_| ())
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "durable reservation overflow",
                )
            })
    }
}

/// Opaque attempt identity. Clearing the cache revokes every outstanding
/// ticket, including a probe that finishes after a refresh or worker removal.
pub(crate) struct ToolchainPreflightProbe {
    toolchain: String,
    identity: Arc<()>,
}

#[derive(Debug, Default)]
struct ToolchainPreflightCache {
    /// Capability probes retain this identity to reject pre-reload inventory.
    epoch: Arc<()>,
    probes: HashMap<String, Arc<()>>,
    verdicts: HashMap<String, ToolchainPreflightEvidence>,
    flights: ToolchainPreflightFlights,
    /// Background renewals of still-current verdicts. Kept apart from
    /// `flights` so a selection never waits on a renewal it does not need.
    refreshes: ToolchainPreflightFlights,
    /// When each key's last renewal was admitted (Unix ms); one entry per key.
    renewal_attempts: HashMap<String, i64>,
}

impl ToolchainPreflightCache {
    fn invalidate(&mut self) {
        self.epoch = Arc::new(());
        self.probes.clear();
        self.verdicts.clear();
        self.flights.invalidate();
        self.refreshes.invalidate();
        self.renewal_attempts.clear();
    }
}

/// Only live probe owners occupy this registry. In particular, arbitrary
/// requested toolchain names do not leave a permanent map of mutexes behind.
#[derive(Debug, Default)]
struct ToolchainPreflightFlights {
    owners: Arc<std::sync::Mutex<HashMap<String, std::sync::Weak<ToolchainPreflightFlight>>>>,
}

#[derive(Debug)]
struct ToolchainPreflightFlight {
    current: watch::Sender<bool>,
}

pub(crate) enum ToolchainPreflightAdmission {
    Owner(ToolchainPreflightOwner),
    Waiting(watch::Receiver<bool>),
}

pub(crate) struct ToolchainPreflightOwner {
    toolchain: String,
    flight: Arc<ToolchainPreflightFlight>,
    owners: Arc<std::sync::Mutex<HashMap<String, std::sync::Weak<ToolchainPreflightFlight>>>>,
}

impl ToolchainPreflightFlights {
    fn claim(&self, toolchain: &str) -> ToolchainPreflightAdmission {
        let mut owners = self
            .owners
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(current) = owners.get(toolchain).and_then(std::sync::Weak::upgrade) {
            return ToolchainPreflightAdmission::Waiting(current.current.subscribe());
        }
        let (current, _) = watch::channel(true);
        let flight = Arc::new(ToolchainPreflightFlight { current });
        owners.insert(toolchain.to_owned(), Arc::downgrade(&flight));
        ToolchainPreflightAdmission::Owner(ToolchainPreflightOwner {
            toolchain: toolchain.to_owned(),
            flight,
            owners: Arc::clone(&self.owners),
        })
    }

    fn invalidate(&self) {
        let mut owners = self
            .owners
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        for owner in owners.drain().filter_map(|(_, owner)| owner.upgrade()) {
            // Wake existing waiters and cancel obsolete probe work. A fresh
            // request can claim this toolchain without waiting for old I/O.
            owner.current.send_replace(false);
        }
    }
}

impl ToolchainPreflightOwner {
    pub(crate) fn run<F: std::future::Future>(
        &mut self,
        operation: F,
    ) -> impl std::future::Future<Output = Option<F::Output>> {
        // Match BackgroundProbe: box before an async state machine captures
        // the large selection/SSH future, rather than storing it twice.
        let operation = Box::pin(operation);
        async move {
            let mut current = self.flight.current.subscribe();
            if !*current.borrow() {
                return None;
            }
            tokio::select! {
                biased;
                _ = current.changed() => None,
                result = operation => (*current.borrow()).then_some(result),
            }
        }
    }
}

impl Drop for ToolchainPreflightOwner {
    fn drop(&mut self) {
        let mut owners = self
            .owners
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if owners
            .get(&self.toolchain)
            .and_then(std::sync::Weak::upgrade)
            .is_some_and(|owner| Arc::ptr_eq(&owner, &self.flight))
        {
            owners.remove(&self.toolchain);
        }
        // Completion, cancellation and unwind all release waiters. This is
        // only a wakeup: they must reload current, fenced cache evidence.
        self.flight.current.send_replace(false);
    }
}

/// A completed preflight retains the permission that admitted its remote I/O.
/// Keep one entry per toolchain; revoked entries are replaced on the next probe.
#[derive(Debug, Clone)]
struct ToolchainPreflightEvidence {
    verdict: ToolchainPreflightStatus,
    provenance: BackgroundProbe,
}

/// Cached result of checking a concrete Rust toolchain on a worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainPreflightStatus {
    /// Whether both `rustc` and `cargo` work through `rustup run <toolchain>`.
    pub usable: bool,
    /// Stable diagnostic reason when unusable.
    pub reason: Option<String>,
    /// Epoch milliseconds when the verdict was recorded.
    pub checked_at_unix_ms: i64,
}

impl ToolchainPreflightStatus {
    /// Whether this verdict is fresh enough to reuse for dispatch decisions.
    pub fn is_fresh(&self, ttl: Duration) -> bool {
        let age_ms = current_unix_ms().saturating_sub(self.checked_at_unix_ms);
        age_ms >= 0 && age_ms <= duration_millis_i64(ttl)
    }

    /// Whether this verdict says anything about the toolchain itself.
    ///
    /// Only `toolchain_preflight_command_failed` with an ordinary command
    /// failure means the probe ran and the toolchain is missing or broken.
    /// A connect failure, SSH 255, timeout, or killed probe says nothing about
    /// the toolchain. Caching those as "unusable" for the full TTL would exclude
    /// a healthy worker from every build for that toolchain for 10 minutes.
    pub fn is_definitive(&self) -> bool {
        self.usable || self.reason.as_deref().is_some_and(is_definitive_failure)
    }

    /// Whether the next use of this still-current positive verdict should
    /// renew it in the background: it has lived at least `ttl - ahead`.
    /// Renewal runs the same probe again; it never extends this verdict.
    pub fn wants_refresh(&self, ttl: Duration, ahead: Duration) -> bool {
        let age_ms = current_unix_ms().saturating_sub(self.checked_at_unix_ms);
        self.usable
            && self.is_fresh(ttl)
            && age_ms >= duration_millis_i64(ttl.saturating_sub(ahead))
    }

    /// How long to reuse this verdict: `definitive_ttl` for a real answer,
    /// `transient_ttl` for a probe that never reached a conclusion.
    pub fn is_reusable(&self, definitive_ttl: Duration, transient_ttl: Duration) -> bool {
        self.is_fresh(if self.is_definitive() {
            definitive_ttl
        } else {
            transient_ttl
        })
    }
}

/// Whether a preflight failure reason is an answer about the toolchain: the
/// probe ran and `toolchain_preflight_command_failed` reports an ordinary
/// command exit status. See [`ToolchainPreflightStatus::is_definitive`].
pub(crate) fn is_definitive_failure(reason: &str) -> bool {
    reason
        .strip_prefix("toolchain_preflight_command_failed:")
        .and_then(|detail| detail.split_once(':'))
        .and_then(|(code, _)| code.parse::<i32>().ok())
        .is_some_and(|code| matches!(code, 1..=123 | 126..=127))
}

/// Upper bound on per-worker project lanes: each lane is a full extra mirror.
pub const MAX_PROJECT_LANES: u32 = 8;

type SharedBuildHistory = Arc<std::sync::OnceLock<Arc<crate::history::BuildHistory>>>;

/// Pool of all workers.
#[derive(Clone)]
pub struct WorkerPool {
    workers: Arc<RwLock<HashMap<WorkerId, Arc<WorkerState>>>>,
    /// Startup ownership for workers absent from the current configuration.
    /// These are reservations, not schedulable workers. The durable build
    /// history remains their source of truth across process restarts.
    /// Lock order is always `workers` before `recovered_absent_slots`.
    recovered_absent_slots: Arc<RwLock<HashMap<WorkerId, u32>>>,
    /// Track worker count atomically for sync access.
    worker_count: Arc<AtomicUsize>,
    disk_slot_policy: DiskSlotPolicy,
    /// Shared with every worker, including those added before the daemon
    /// loads its history. Without one, all of a worker's used slots count as
    /// running builds.
    build_history: SharedBuildHistory,
    /// Zero-slot hold for each newly added worker until its first disk sample.
    unmeasured_capacity_hold: Option<std::time::Duration>,
    /// Per-worker project lanes from daemon.toml `[project_lanes]` (bd-sgvod).
    project_lanes: Arc<std::sync::RwLock<HashMap<String, u32>>>,
    /// Broadcast retargets to health and bypass recovery even while they probe.
    endpoint_changes: watch::Sender<u64>,
    monitor_connections: bool,
    ssh_pools: Arc<RwLock<Vec<Arc<rch_common::SshPool>>>>,
    admin_disable_store: Option<Arc<Mutex<AdminDisableStore>>>,
    /// Shared across pool clones, including those created before the recovery
    /// service starts. A reintroduced ID must inherit its durable quarantine.
    bypass_store:
        Arc<std::sync::RwLock<Option<Arc<Mutex<rch_common::bypass_record::BypassRecordStore>>>>>,
    endpoint_transports: Arc<EndpointTransports>,
    recovery_transport_policy: RecoveryTransportPolicy,
}

impl WorkerPool {
    /// Create a new empty worker pool.
    pub fn new() -> Self {
        Self::with_selection_config(&rch_common::SelectionConfig::default())
    }

    /// Create a pool whose current and subsequently reloaded workers share a disk budget.
    pub fn with_selection_config(config: &rch_common::SelectionConfig) -> Self {
        Self {
            workers: Arc::new(RwLock::new(HashMap::new())),
            recovered_absent_slots: Arc::new(RwLock::new(HashMap::new())),
            worker_count: Arc::new(AtomicUsize::new(0)),
            disk_slot_policy: DiskSlotPolicy::from(config),
            build_history: SharedBuildHistory::default(),
            unmeasured_capacity_hold: None,
            project_lanes: Arc::new(std::sync::RwLock::new(HashMap::new())),
            endpoint_changes: watch::channel(0).0,
            monitor_connections: false,
            ssh_pools: Arc::new(RwLock::new(Vec::new())),
            admin_disable_store: None,
            bypass_store: Arc::new(std::sync::RwLock::new(None)),
            endpoint_transports: Arc::new(EndpointTransports::default()),
            recovery_transport_policy: RecoveryTransportPolicy::default(),
        }
    }

    /// Production pools verify a new/reloaded endpoint before any service can
    /// dial it or dispatch a build. This also makes restart ordering explicit.
    pub fn with_connection_monitoring(mut self) -> Self {
        self.monitor_connections = true;
        self
    }

    /// Historical endpoints obey the same failure threshold, normal cadence,
    /// recovery cadence and total probe budget as current health checks.
    pub fn with_recovery_transport_policy(
        mut self,
        circuit: CircuitBreakerConfig,
        normal_interval: Duration,
        probe_timeout: Duration,
    ) -> Self {
        self.recovery_transport_policy = RecoveryTransportPolicy {
            circuit,
            normal_interval: normal_interval.max(Duration::from_millis(1)),
            probe_timeout: probe_timeout.max(Duration::from_millis(1)),
        };
        self
    }

    /// Inspect eligibility without taking a lane, consuming a due probe, or
    /// performing I/O. Lease-directory scans may freely discard this permit;
    /// `run` rechecks and claims admission under the caller's admin guard.
    pub(crate) async fn owned_recovery_admission(
        &self,
        endpoint: &WorkerConfig,
    ) -> Option<OwnedRecoveryPermit> {
        {
            let workers = self.workers.read().await;
            if let Some(worker) = workers.get(&endpoint.id) {
                let config = worker.config.read().await;
                if same_endpoint(&config, endpoint) && !worker.is_endpoint_retired() {
                    let transport = worker.transport();
                    let network = worker.network_revision_guard();
                    let state = transport.state.lock().await;
                    if state.down
                        || (!state.connected && !worker.connection_is_ready())
                        || !network.is_current()
                        || transport.recovery.try_lock().is_err()
                    {
                        return None;
                    }
                    drop(state);
                    return Some(OwnedRecoveryPermit {
                        endpoint: endpoint.clone(),
                        transport,
                        policy: self.recovery_transport_policy.clone(),
                        current: Some(network),
                        health_changes: self.endpoint_changes.clone(),
                    });
                }
            }
        }
        let transport = self.endpoint_transports.get(endpoint);
        if !transport.historical_recovery_eligible().await {
            return None;
        }
        Some(OwnedRecoveryPermit {
            endpoint: endpoint.clone(),
            transport,
            policy: self.recovery_transport_policy.clone(),
            current: None,
            health_changes: self.endpoint_changes.clone(),
        })
    }

    /// Supply explicit transport evidence in tests that exercise admission
    /// around a local future rather than spawning an actual SSH subprocess.
    #[cfg(test)]
    pub(crate) async fn record_owned_recovery_transport_result(
        &self,
        endpoint: &WorkerConfig,
        connected: bool,
    ) {
        self.endpoint_transports
            .get(endpoint)
            .record_result(
                connected,
                self.recovery_transport_policy.normal_interval,
                &self.recovery_transport_policy.circuit,
            )
            .await;
    }

    pub fn with_admin_disable_store(mut self, store: Arc<Mutex<AdminDisableStore>>) -> Self {
        self.admin_disable_store = Some(store);
        self
    }

    pub(crate) fn attach_bypass_store(
        &self,
        store: Arc<Mutex<rch_common::bypass_record::BypassRecordStore>>,
    ) {
        *self
            .bypass_store
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Some(store);
    }

    /// Whether this worker's temporary bypass began within `grace` and can end
    /// by itself (bd-b7wsp). One build whose end nobody confirmed bypasses its
    /// worker until two probes and a canary pass: 41 to 118 s in 20 of 22 cases
    /// on one dispatcher. A full disk, a wrong binary or a missing tool usually
    /// lasts until somebody acts.
    pub(crate) async fn bypassed_briefly(&self, worker: &WorkerState, grace: Duration) -> bool {
        let lifecycle = worker.lifecycle().await;
        if lifecycle.admin != AdminIntent::Active
            || !matches!(
                lifecycle.eligibility,
                EligibilityState::TemporaryBypass | EligibilityState::RecoveredPendingCanary
            )
        {
            return false;
        }
        let id = worker.config.read().await.id.clone();
        let Some(store) = self
            .bypass_store
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
        else {
            return false;
        };
        // Somebody is writing a record, perhaps this one. Never make a
        // selection wait for that: the build asks again with its next poll.
        let Ok(store) = store.try_lock() else {
            return true;
        };
        let now = u64::try_from(current_unix_ms()).unwrap_or(0);
        store.get(id.as_str()).is_some_and(|record| {
            matches!(
                record.failure_class,
                BypassFailureClass::ProcessObservation
                    | BypassFailureClass::Ssh
                    | BypassFailureClass::CircuitBreaker
            ) && Duration::from_millis(now.saturating_sub(record.first_failure_unix_ms)) <= grace
        })
    }

    /// Honor only durable, explicit deadlines. Publish recovery quarantine
    /// before retiring administrative intent, so every crash boundary restores
    /// either the disable or the obligation to pass fresh probes and a canary.
    /// No reservation, circuit, disk fault, or missing-inventory state is reset.
    pub(crate) async fn expire_admin_disables(
        &self,
        bypass_store: &Mutex<rch_common::bypass_record::BypassRecordStore>,
        now_ms: u64,
    ) -> usize {
        let Some(admin_store) = &self.admin_disable_store else {
            return 0;
        };
        let Ok(mut administrative) = admin_store.try_lock() else {
            return 0;
        };
        let due: Vec<_> = administrative
            .all()
            .into_iter()
            .filter(|record| record.expiry_due(now_ms))
            .cloned()
            .collect();
        let mut expired = 0;
        for record in due {
            // A failed newer write remains effective intent, even when the
            // older successfully persisted deadline is now due.
            if administrative.effective_disable(&record.worker_id).as_ref() != Some(&record) {
                continue;
            }
            // Match administrative handlers: store -> registry -> bypass ->
            // endpoint -> network publication. A busy worker or store is
            // retried on the next scan without holding up unrelated recovery.
            let Ok(workers) = self.workers.try_read() else {
                continue;
            };
            let Some(worker) = workers.get(&WorkerId::new(&record.worker_id)) else {
                // Admission saved this quarantine while its endpoint was
                // known. Retiring expired intent permits only exact-owned
                // historical recovery; it does not recreate worker inventory.
                let Ok(mut bypass) = bypass_store.try_lock() else {
                    continue;
                };
                let Some(recovery) = bypass.get(&record.worker_id).cloned() else {
                    tracing::warn!(worker = %record.worker_id, "timed disable remains active: absent worker has no durable recovery quarantine");
                    continue;
                };
                if let Err(error) = bypass.upsert(recovery) {
                    tracing::warn!(worker = %record.worker_id, %error, "timed disable remains active: absent recovery quarantine was not persisted");
                    continue;
                }
                if let Err(error) = administrative.remove(&record.worker_id) {
                    tracing::warn!(worker = %record.worker_id, %error, "timed disable remains active: absent administrative retirement was not persisted");
                    continue;
                }
                expired += 1;
                continue;
            };
            let Ok(mut bypass) = bypass_store.try_lock() else {
                continue;
            };
            let Ok(config) = worker.config.try_read() else {
                continue;
            };
            let Ok(_publication) = worker.network_transition.try_lock() else {
                continue;
            };
            if worker.is_endpoint_retired() {
                continue;
            }
            let Ok(mut lifecycle) = worker.lifecycle.try_write() else {
                continue;
            };
            let Ok(mut drain) = worker.drain_completion.try_write() else {
                continue;
            };
            let Ok(mut reason) = worker.disabled_reason.try_write() else {
                continue;
            };
            if lifecycle.admin != AdminIntent::Disabled
                && !(lifecycle.admin == AdminIntent::Draining
                    && matches!(*drain, DrainCompletionAction::Disable { .. }))
            {
                continue;
            }
            let recovery = crate::bypass_recovery_service::recovery_after_timed_disable(
                bypass.get(&record.worker_id),
                &config,
                now_ms,
                bypass.policy(),
            );
            let failure_class = recovery.failure_class;
            if let Err(error) = bypass.upsert(recovery) {
                tracing::warn!(worker = %record.worker_id, %error, "timed disable remains active: recovery quarantine was not persisted");
                continue;
            }
            if let Err(error) = administrative.remove(&record.worker_id) {
                tracing::warn!(worker = %record.worker_id, %error, "timed disable remains active: administrative retirement was not persisted");
                continue;
            }
            // Every live destination is already locked. There is no await
            // between durable retirement and this matching live transition.
            worker.require_connection_probe();
            lifecycle.enter_bypass(failure_class);
            if worker.removal_pending.load(Ordering::Acquire) {
                lifecycle.set_admin(if worker.used_slots() == 0 {
                    AdminIntent::Drained
                } else {
                    AdminIntent::Draining
                });
                *drain = DrainCompletionAction::ResumeOnConfigReturn;
            } else {
                lifecycle.set_admin(AdminIntent::Active);
                *drain = DrainCompletionAction::StayDrained;
            }
            *reason = None;
            worker.disabled_at.store(0, Ordering::Relaxed);
            expired += 1;
        }
        drop(administrative);
        if expired > 0 {
            self.notify_endpoint_change();
        }
        expired
    }

    pub async fn attach_ssh_pool(&self, pool: Arc<rch_common::SshPool>) {
        let mut pools = self.ssh_pools.write().await;
        for worker in self.all_workers().await {
            worker.attach_ssh_pool(pool.clone()).await;
        }
        pools.push(pool);
    }

    /// Tell capability probes where to find this daemon's running builds. Set
    /// once at startup; a later call changes nothing.
    pub(crate) fn set_build_history(&self, history: Arc<crate::history::BuildHistory>) {
        let _ = self.build_history.set(history);
    }

    /// Replace the per-worker project lane counts (`[project_lanes]` in
    /// daemon.toml, bd-sgvod). Unlisted workers keep one lane.
    pub fn set_project_lanes(&self, lanes: HashMap<String, u32>) {
        *self
            .project_lanes
            .write()
            .unwrap_or_else(|e| e.into_inner()) = lanes;
    }

    /// How many builds of one project this worker may run at once, each in its
    /// own mirror (`<root>.rch-lane-<k>`). At least 1, at most
    /// [`MAX_PROJECT_LANES`].
    pub fn project_lanes(&self, worker_id: &str) -> u32 {
        self.project_lanes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(worker_id)
            .copied()
            .unwrap_or(1)
            .clamp(1, MAX_PROJECT_LANES)
    }

    /// Give every worker this pool adds a zero-slot hold until its first disk
    /// capacity sample, bounded by `hold` (see [`WorkerState::slots_for`]).
    pub fn with_unmeasured_capacity_hold(mut self, hold: std::time::Duration) -> Self {
        self.unmeasured_capacity_hold = Some(hold);
        self
    }

    pub(crate) fn subscribe_endpoint_changes(&self) -> watch::Receiver<u64> {
        self.endpoint_changes.subscribe()
    }

    pub(crate) fn notify_endpoint_change(&self) {
        self.endpoint_changes
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Add a worker to the pool.
    pub async fn add_worker(&self, config: WorkerConfig) {
        let id = config.id.clone();

        {
            let workers = self.workers.read().await;
            if let Some(existing) = workers.get(&id) {
                debug!("Updating existing worker: {}", id);
                if existing.update_config(config).await {
                    self.notify_endpoint_change();
                }
                return;
            }
        }

        let state = Arc::new(WorkerState::with_endpoint_transports(
            config,
            self.disk_slot_policy,
            self.endpoint_transports.clone(),
            Arc::clone(&self.build_history),
        ));
        // Keep the durable intent lock through registry publication. Otherwise
        // an enable racing a remove/re-add could publish a stale disable (or
        // admit a previously disabled ID before its record is applied).
        let durable = match &self.admin_disable_store {
            Some(store) => Some(store.lock().await),
            None => None,
        };
        if let Some(record) = durable
            .as_ref()
            .and_then(|store| store.effective_disable(id.as_str()))
        {
            state.disable(record.reason).await;
        } else if durable
            .as_ref()
            .is_some_and(|store| store.pinned_only(id.as_str()))
        {
            state.pinned_only.store(true, Ordering::Release);
        } else if durable
            .as_ref()
            .is_some_and(|store| store.drained(id.as_str()))
        {
            // Draining, not drained: startup counts the builds it took over
            // only after this, and a drained worker refuses their connections.
            // The next cleanup pass ends the drain once no slot is in use.
            state
                .lifecycle
                .write()
                .await
                .set_admin(AdminIntent::Draining);
        }
        if self.monitor_connections {
            state.require_connection_probe();
        }
        if let Some(hold) = self.unmeasured_capacity_hold {
            state.hold_until_capacity_measured(hold);
        }
        // Match attach_ssh_pool's pools -> workers order. Only the state that
        // wins registry insertion may change admission for this worker ID;
        // a discarded candidate must not revoke the winner's healthy pools.
        let pools = self.ssh_pools.read().await;
        let mut workers = self.workers.write().await;
        // Check again under write lock
        if let Some(existing) = workers.get(&id) {
            // Race condition: added between read and write lock
            // Just update config on the existing one, drop the new state
            let config = state.config.read().await.clone();
            if existing.update_config(config).await {
                self.notify_endpoint_change();
            }
        } else {
            let bypass_store = self
                .bypass_store
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            if let Some(store) = bypass_store {
                let mut store = store.lock().await;
                if let Some(mut record) = store.get(id.as_str()).cloned() {
                    let config = state.config.read().await;
                    // A newly registered incarnation cannot inherit a prior
                    // endpoint's partially successful recovery sequence.
                    crate::bypass_recovery_service::reset_recovery(
                        &mut record,
                        &config,
                        u64::try_from(current_unix_ms()).unwrap_or(0),
                        store.policy(),
                    );
                    state.enter_bypass(record.failure_class).await;
                    if let Err(error) = store.upsert(record) {
                        tracing::warn!(worker = %id, %error, "reintroduced worker retains quarantine: fresh recovery state was not persisted");
                    }
                }
            }
            for pool in pools.iter() {
                state.attach_ssh_pool(pool.clone()).await;
            }
            // Publish a reintroduced worker only after restoring its surviving
            // builds. Holding the registry's write lock makes this transfer
            // atomic with release_slots, including a completion that arrived
            // while the worker was absent. There is no await after removing
            // the pending count and before inserting the initialized state.
            let restored = self
                .recovered_absent_slots
                .write()
                .await
                .remove(&id)
                .unwrap_or(0);
            // `state` is freshly constructed and has never been published.
            // Restore ownership even when it exceeds the new capacity; free
            // slots saturate at zero until the existing builds finish.
            state.used_slots.store(restored, Ordering::SeqCst);
            workers.insert(id.clone(), state);
            self.worker_count.fetch_add(1, Ordering::SeqCst);
            debug!("Added worker: {}", id);
            self.notify_endpoint_change();
        }
    }

    /// Add a worker with a pre-configured state (for testing).
    #[cfg(test)]
    pub async fn add_worker_state(&self, mut state: WorkerState) {
        let config = state.config.read().await.clone();
        let id = config.id.clone();
        // Preserve the explicitly prepared test state's evidence while making
        // later inventory changes use the same endpoint registry as the pool.
        self.endpoint_transports
            .endpoints
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(
                WorkerEndpointIdentity::from_config(&config),
                state.transport(),
            );
        state.endpoint_transports = self.endpoint_transports.clone();
        let mut workers = self.workers.write().await;
        if workers.insert(id.clone(), Arc::new(state)).is_none() {
            self.worker_count.fetch_add(1, Ordering::SeqCst);
        }
        debug!("Added worker: {}", id);
    }

    /// Remove a worker from the pool.
    pub async fn remove_worker(&self, id: &WorkerId) -> bool {
        let mut workers = self.workers.write().await;
        if let Some(worker) = workers.get(id) {
            worker.retire_endpoint().await;
            workers.remove(id);
            self.worker_count.fetch_sub(1, Ordering::SeqCst);
            debug!("Removed worker: {}", id);
            true
        } else {
            false
        }
    }

    /// Prune workers that were removed from config and have finished draining.
    ///
    /// Returns the number of workers removed.
    pub async fn prune_drained(&self) -> usize {
        let snapshot: Vec<(WorkerId, Arc<WorkerState>)> = {
            let workers = self.workers.read().await;
            workers
                .iter()
                .map(|(id, worker)| (id.clone(), Arc::clone(worker)))
                .collect()
        };

        let mut to_remove = Vec::new();
        for (id, worker) in snapshot {
            worker.check_drain_complete().await;
            let status = worker.status().await;

            if matches!(status, WorkerStatus::Drained | WorkerStatus::Disabled)
                && worker.used_slots() == 0
                && worker.remove_after_drain_pending().await
            {
                to_remove.push((id, worker));
            }
        }

        let mut count = 0;
        let mut workers = self.workers.write().await;
        for (id, worker) in to_remove {
            let still_same_worker = workers
                .get(&id)
                .is_some_and(|current| Arc::ptr_eq(current, &worker));
            if !still_same_worker {
                continue;
            }

            worker.check_drain_complete().await;
            let should_remove = matches!(
                worker.status().await,
                WorkerStatus::Drained | WorkerStatus::Disabled
            ) && worker.used_slots() == 0
                && worker.remove_after_drain_pending().await;
            if should_remove {
                worker.retire_endpoint().await;
                workers.remove(&id);
                count += 1;
                debug!("Pruned drained worker: {}", id);
            }
        }

        if count > 0 {
            self.worker_count.fetch_sub(count, Ordering::SeqCst);
        }

        count
    }

    /// Get the number of workers in the pool.
    pub fn len(&self) -> usize {
        self.worker_count.load(Ordering::SeqCst)
    }

    /// Check if pool is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Get all workers (regardless of status) for health monitoring.
    pub async fn all_workers(&self) -> Vec<Arc<WorkerState>> {
        let workers = self.workers.read().await;
        workers.values().cloned().collect()
    }

    /// Get all healthy workers (for job assignment).
    ///
    /// Includes workers with status Healthy or Degraded.
    pub async fn healthy_workers(&self) -> Vec<Arc<WorkerState>> {
        let workers = self.workers.read().await;
        let mut healthy = Vec::new();
        for worker in workers.values() {
            let status = worker.status().await;
            if (status == WorkerStatus::Healthy || status == WorkerStatus::Degraded)
                && worker.connection_is_ready()
            {
                healthy.push(worker.clone());
            }
        }
        healthy
    }

    /// Get a worker by ID.
    pub async fn get(&self, id: &WorkerId) -> Option<Arc<WorkerState>> {
        let workers = self.workers.read().await;
        workers.get(id).cloned()
    }

    /// Update worker status.
    pub async fn set_status(&self, id: &WorkerId, status: WorkerStatus) {
        let workers = self.workers.read().await;
        if let Some(worker) = workers.get(id) {
            worker.set_status(status).await;
            debug!("Set {} status to {:?}", id, status);
        }
    }

    /// Release reserved slots on a worker.
    pub async fn release_slots(&self, id: &WorkerId, slots: u32) {
        let workers = self.workers.read().await;
        if let Some(worker) = workers.get(id) {
            worker.release_slots(slots).await;
            debug!("Released {} slots on worker {}", slots, id);
        } else {
            let mut absent = self.recovered_absent_slots.write().await;
            if let Some(used) = absent.get_mut(id) {
                *used = used.saturating_sub(slots);
                if *used == 0 {
                    absent.remove(id);
                }
                debug!("Released {} recovered slots on absent worker {}", slots, id);
            } else {
                debug!("Worker {} has no reserved slots to release", id);
            }
        }
    }

    /// Reconstruct one durable build's reservation before daemon admission.
    ///
    /// Returns whether the worker is currently configured. An absent worker's
    /// reservation is retained without inventing a host or making it eligible
    /// for selection. Config reload consumes the remaining count exactly once.
    /// Call once per active build during startup, not periodically: this is an
    /// additive reconstruction, just like WorkerState::restore_slots.
    pub async fn restore_recovered_slots(
        &self,
        id: &WorkerId,
        slots: u32,
    ) -> std::io::Result<bool> {
        let workers = self.workers.read().await;
        if let Some(worker) = workers.get(id) {
            worker.restore_slots(slots)?;
            return Ok(true);
        }
        let mut absent = self.recovered_absent_slots.write().await;
        let used = absent.get(id).copied().unwrap_or(0);
        let restored = used.checked_add(slots).ok_or_else(|| {
            std::io::Error::other(format!("recovered slot count overflow for worker {id}"))
        })?;
        if restored != 0 {
            absent.insert(id.clone(), restored);
        }
        Ok(false)
    }
}

fn current_unix_secs_for_disabled_at() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(duration_secs_i64)
        .unwrap_or(1)
        .max(1)
}

impl Default for WorkerPool {
    fn default() -> Self {
        Self::new()
    }
}

fn current_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(duration_millis_i64)
        .unwrap_or_default()
}

// ============================================================================
// Worker API Response Types
// ============================================================================

/// Worker capabilities information.
#[derive(Debug, Serialize)]
pub struct WorkerCapabilitiesInfo {
    pub id: String,
    pub host: String,
    pub user: String,
    pub capabilities: WorkerCapabilities,
    /// Permanent incompatibilities for specific requested namespaces. Ordinary
    /// capability/liveness success is not evidence that these mappings changed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_topology_mismatches: Vec<rch_common::SourceTopologyMismatch>,
    pub pressure_assessment: PressureAssessment,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh: Option<WorkerCapabilitiesRefreshInfo>,
}

/// Freshness information for a capabilities refresh request.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerCapabilitiesRefreshInfo {
    pub attempted: bool,
    pub live: bool,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl WorkerCapabilitiesRefreshInfo {
    fn live_probe() -> Self {
        Self {
            attempted: true,
            live: true,
            source: "live_probe".to_string(),
            message: None,
        }
    }

    fn cached_after_probe_failure(message: impl Into<String>) -> Self {
        Self {
            attempted: true,
            live: false,
            source: "cached_after_probe_failure".to_string(),
            message: Some(message.into()),
        }
    }
}

/// Worker capabilities response.
#[derive(Debug, Serialize)]
pub struct WorkerCapabilitiesResponse {
    pub workers: Vec<WorkerCapabilitiesInfo>,
}

/// Response for worker state changes (drain/enable/disable).
#[derive(Debug, Serialize)]
pub struct WorkerStateResponse {
    pub status: String,
    pub worker_id: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_slots: Option<u32>,
    /// Confirmed durable deadline; absent for permanent disables and errors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_unix_ms: Option<u64>,
}

// ============================================================================
// Worker API Handlers
// ============================================================================

/// Collect worker capabilities, optionally refreshing via SSH probe.
pub async fn get_workers_capabilities(
    ctx: &DaemonContext,
    refresh: bool,
    worker_id: Option<&WorkerId>,
) -> WorkerCapabilitiesResponse {
    // A CLI probe refreshes only the daemon's current incarnation of that
    // worker. Never accept capability facts collected by an outside caller.
    let workers = match worker_id {
        Some(id) => ctx.pool.get(id).await.into_iter().collect(),
        None => ctx.pool.all_workers().await,
    };
    let mut entries = Vec::with_capacity(workers.len());
    let mut refresh_results = if refresh {
        // Both probes are read-only and independent. Preserve the existing
        // response budget instead of adding a second serial network timeout.
        let (results, ()) =
            tokio::join!(refresh_worker_capabilities_concurrently(&workers), async {
                let mut revalidations = tokio::task::JoinSet::new();
                for worker in &workers {
                    let worker = Arc::clone(worker);
                    let history = Arc::clone(&ctx.history);
                    revalidations.spawn(async move {
                        revalidate_source_topologies(&worker, &history).await
                    });
                }
                while let Some(result) = revalidations.join_next().await {
                    if let Err(error) = result {
                        tracing::warn!("source topology revalidation task failed: {error}");
                    }
                }
            });
        results
    } else {
        HashMap::new()
    };

    for worker in workers {
        let (id, host, user) = {
            let config = worker.config.read().await;
            (
                config.id.to_string(),
                config.host.clone(),
                config.user.clone(),
            )
        };
        let capabilities = worker.capabilities().await;
        let source_topology_mismatches =
            source_topology_mismatches(&ctx.history, &*worker.config.read().await, &capabilities);
        let pressure_assessment = worker.pressure_assessment().await;
        let refresh = refresh_results.remove(&id);

        entries.push(WorkerCapabilitiesInfo {
            id,
            host,
            user,
            capabilities,
            source_topology_mismatches,
            pressure_assessment,
            refresh,
        });
    }

    WorkerCapabilitiesResponse { workers: entries }
}

pub(crate) fn source_topology_mismatches(
    history: &crate::history::BuildHistory,
    config: &WorkerConfig,
    capabilities: &WorkerCapabilities,
) -> Vec<rch_common::SourceTopologyMismatch> {
    let mut mismatches: Vec<_> = history
        .source_topology_fences()
        .into_iter()
        .filter(|fence| fence.endpoint.matches_config(config))
        .map(|fence| fence.mismatch)
        .collect();
    if let Some(probed) = capabilities.source_topology_mismatch()
        && !mismatches
            .iter()
            .any(|recorded| recorded.topology == probed.topology)
    {
        mismatches.push(probed);
    }
    mismatches
}

/// The same read-only physical-directory predicate used by namespace
/// initialization. No alias is created/replaced and no source grant is taken.
fn source_topology_revalidation_command(fences: &[crate::history::SourceTopologyFence]) -> String {
    // Define the production predicate once, in a subshell because it exits
    // after its check. Large fleets must not repeat the entire program for
    // every previously refused mapping.
    let mut command = format!(
        "set -eu\nrch_source_topology_matches() (\nset -- check \"$1\" \"$2\"\n{}\n)\n",
        // rchd's own copy, so the published package builds; the hook's file
        // stays canonical and a test below fails when the two drift.
        rch_common::source_namespace_paths::shell_script(include_str!("source_namespace_paths.sh")),
    );
    for (index, fence) in fences.iter().enumerate() {
        let topology = &fence.mismatch.topology;
        command.push_str(&format!(
            "if rch_source_topology_matches {} {}; then printf '%s\\n' '{index}'; fi\n",
            shell_escape::escape(topology.canonical_root.as_str().into()),
            shell_escape::escape(topology.alias_root.as_str().into()),
        ));
    }
    command.push_str("printf 'RCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\\n'\n");
    command
}

// System SSH carries `sh -c <quoted command>` in an argument. Leave margin
// below Linux's 128 KiB single-argument limit, including the outer quoting.
const SOURCE_TOPOLOGY_REVALIDATION_MAX_ARG_BYTES: usize = 120 * 1024;

fn source_topology_revalidation_batches(
    fences: &[crate::history::SourceTopologyFence],
) -> Vec<(std::ops::Range<usize>, String)> {
    let mut batches = Vec::new();
    let mut start = 0;
    while start < fences.len() {
        let mut accepted = None;
        for end in start + 1..=fences.len() {
            let command = source_topology_revalidation_command(&fences[start..end]);
            let argument_bytes =
                shell_escape::escape(command.as_str().into()).len() + "sh -c ".len();
            if argument_bytes > SOURCE_TOPOLOGY_REVALIDATION_MAX_ARG_BYTES {
                break;
            }
            accepted = Some((end, command));
        }
        if let Some((end, command)) = accepted {
            batches.push((start..end, command));
            start = end;
        } else {
            // Corrupt or future oversized metadata cannot strand unrelated
            // mappings. Its exclusion remains until a bounded probe is possible.
            start += 1;
        }
    }
    batches
}

fn revalidated_source_topologies(output: &rch_common::CommandResult, count: usize) -> Vec<usize> {
    if !output.success() {
        return Vec::new();
    }
    let Some(indices) = output
        .stdout
        .strip_suffix("RCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n")
    else {
        return Vec::new();
    };
    let parsed = indices
        .lines()
        .map(|line| line.parse::<usize>().ok().filter(|index| *index < count))
        .collect::<Option<Vec<_>>>();
    parsed.unwrap_or_default()
}

// False means the shared deadline expired. Timely but invalid output contributes
// no indices; neither case may discard acknowledgments from an earlier batch.
fn acknowledge_source_topology_batch(
    output: &rch_common::CommandResult,
    range: std::ops::Range<usize>,
    deadline: tokio::time::Instant,
    revalidated: &mut Vec<usize>,
) -> bool {
    if tokio::time::Instant::now() >= deadline {
        return false;
    }
    let indices = revalidated_source_topologies(output, range.len());
    // Parsing is part of the observation, including for an already-ready result.
    if tokio::time::Instant::now() >= deadline {
        return false;
    }
    revalidated.extend(indices.into_iter().map(|index| range.start + index));
    true
}

async fn revalidate_source_topologies(
    worker: &Arc<WorkerState>,
    history: &crate::history::BuildHistory,
) {
    let endpoint = worker.endpoint_snapshot().await;
    let fences = history
        .source_topology_fences()
        .into_iter()
        .filter(|fence| fence.endpoint.matches_config(&endpoint.config))
        .collect::<Vec<_>>();
    if fences.is_empty() {
        return;
    }
    let Some(mut permit) = worker.background_probe().await else {
        return;
    };
    let batches = source_topology_revalidation_batches(&fences);
    if batches.is_empty() {
        return;
    }
    let Some(deadline) =
        tokio::time::Instant::now().checked_add(scale_duration(Duration::from_secs(20)))
    else {
        return;
    };
    let mut revalidated = Vec::new();
    let probe = async {
        let mut client = rch_common::SshClient::new(
            endpoint.config.clone(),
            rch_common::SshOptions {
                connect_timeout: scale_duration(Duration::from_secs(10)),
                command_timeout: scale_duration(Duration::from_secs(15)),
                control_master: false,
                ..Default::default()
            },
        );
        client.connect().await?;
        let result = async {
            for (range, command) in batches {
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                let output = client.execute(&command).await?;
                if !acknowledge_source_topology_batch(&output, range, deadline, &mut revalidated) {
                    break;
                }
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        let _ = client.disconnect().await;
        result
    };
    // Preserve fully acknowledged earlier batches even if a later read-only
    // probe fails or exceeds the overall budget. Incomplete or late output
    // proves nothing and never contributes an index to this list.
    if permit
        .run(tokio::time::timeout_at(deadline, probe))
        .await
        .is_none()
        || revalidated.is_empty()
    {
        return;
    }
    let Some(_endpoint_guard) = worker.lock_current_endpoint(&endpoint).await else {
        return;
    };
    let Some(_network_guard) = worker.lock_network_publication(&permit).await else {
        return;
    };
    let observed: Vec<_> = revalidated
        .into_iter()
        .map(|index| fences[index].clone())
        .collect();
    if let Err(error) = history.clear_source_topology_fences(&observed) {
        tracing::warn!(worker = %endpoint.config.id, "could not persist source topology revalidation: {error}");
    }
}

async fn refresh_worker_capabilities_concurrently(
    workers: &[Arc<WorkerState>],
) -> HashMap<String, WorkerCapabilitiesRefreshInfo> {
    let mut handles = Vec::with_capacity(workers.len());

    for worker in workers {
        let id = {
            let config = worker.config.read().await;
            config.id.to_string()
        };
        let worker = Arc::clone(worker);
        handles.push((
            id,
            tokio::spawn(async move { refresh_worker_capabilities_for_worker(worker).await }),
        ));
    }

    let mut results = HashMap::with_capacity(handles.len());
    for (id, handle) in handles {
        let refresh = match handle.await {
            Ok(refresh) => refresh,
            Err(err) => WorkerCapabilitiesRefreshInfo::cached_after_probe_failure(format!(
                "capabilities refresh task failed: {err}; returning cached capability snapshot"
            )),
        };
        results.insert(id, refresh);
    }

    results
}

async fn refresh_worker_capabilities_for_worker(
    worker: Arc<WorkerState>,
) -> WorkerCapabilitiesRefreshInfo {
    let probe_timeout = scale_duration(CAPABILITIES_REFRESH_PROBE_TIMEOUT);
    let worker_budget = scale_duration(CAPABILITIES_REFRESH_WORKER_BUDGET);
    let Some(deadline) = tokio::time::Instant::now().checked_add(worker_budget) else {
        return WorkerCapabilitiesRefreshInfo::cached_after_probe_failure(
            "capabilities probe deadline exceeds the monotonic clock range",
        );
    };
    // Carry the operator response deadline through collection and publication;
    // a ready inner future must not publish after this shorter outer budget.
    let probe = probe_worker_capabilities_until(&worker, probe_timeout, None, deadline).await;

    match probe {
        Some(_capabilities) => WorkerCapabilitiesRefreshInfo::live_probe(),
        None if tokio::time::Instant::now() >= deadline => {
            WorkerCapabilitiesRefreshInfo::cached_after_probe_failure(format!(
                "capabilities probe exceeded {}s response budget; returning cached capability snapshot",
                worker_budget.as_secs_f64()
            ))
        }
        None => WorkerCapabilitiesRefreshInfo::cached_after_probe_failure(
            "capabilities probe failed; returning cached capability snapshot",
        ),
    }
}

/// Handle a worker drain request.
pub async fn handle_worker_drain(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
    allow_pinned: bool,
) -> WorkerStateResponse {
    let mut durable = match &ctx.admin_disable_store {
        Some(store) => Some(store.lock().await),
        None => None,
    };
    // Keep the resolved incarnation registered through publication, just as
    // enable/disable do. Reload cannot replace it while this action waits on
    // an existing transition and then receive a drain of only its retired Arc.
    let workers = ctx.pool.workers.read().await;
    match workers.get(worker_id) {
        Some(worker) => {
            let active_slots = worker.used_slots();
            let refuse = |message: String| WorkerStateResponse {
                status: "error".into(),
                worker_id: worker_id.to_string(),
                action: "drain".into(),
                new_status: None,
                reason: None,
                message: Some(message),
                active_slots: Some(active_slots),
                expires_unix_ms: None,
            };
            if allow_pinned {
                let Some(store) = durable.as_deref_mut() else {
                    return refuse(
                        "Pinned-only drain requires durable administrative state".into(),
                    );
                };
                let _transition = worker.network_transition.lock().await;
                if worker.lifecycle.read().await.admin != AdminIntent::Active
                    || worker.removal_pending.load(Ordering::Acquire)
                {
                    return refuse(
                        "Enable the worker before requesting a pinned-only drain".into(),
                    );
                }
                if let Err(error) = store.set_pinned_only(worker_id.as_str(), true) {
                    return refuse(format!("Cannot persist pinned-only drain: {error}"));
                }
                // No reservation holding a previous lifecycle read lease can
                // spend slots after the operator receives this acknowledgement.
                let _lifecycle = worker.lifecycle.write().await;
                worker.pinned_only.store(true, Ordering::Release);
                return WorkerStateResponse {
                    status: "ok".into(),
                    worker_id: worker_id.to_string(),
                    action: "drain".into(),
                    new_status: Some("pinned_only".into()),
                    reason: None,
                    message: Some("Worker accepts only explicitly pinned jobs".into()),
                    active_slots: Some(active_slots),
                    expires_unix_ms: None,
                };
            }
            let saved = durable
                .as_deref_mut()
                .map_or(Ok(()), |store| store.set_drained(worker_id.as_str()));
            worker.drain().await;
            let new_status = worker.status().await;
            if let Err(error) = saved {
                // Stop new builds all the same, as a disable does, but do not
                // promise that this drain survives a restart.
                return WorkerStateResponse {
                    new_status: Some(worker_status_label(new_status).to_string()),
                    ..refuse(format!(
                        "Worker is {} in this daemon; the drain could not be saved and ends with a restart: {error}",
                        worker_status_label(new_status),
                    ))
                };
            }
            WorkerStateResponse {
                status: "ok".to_string(),
                worker_id: worker_id.to_string(),
                action: "drain".to_string(),
                new_status: Some(worker_status_label(new_status).to_string()),
                reason: None,
                message: Some(format!(
                    "Worker is {}. {} slot(s) currently in use.",
                    worker_status_label(new_status),
                    active_slots,
                )),
                active_slots: Some(active_slots),
                expires_unix_ms: None,
            }
        }
        None => WorkerStateResponse {
            status: "error".to_string(),
            worker_id: worker_id.to_string(),
            action: "drain".to_string(),
            new_status: None,
            reason: None,
            message: Some(format!("Worker '{}' not found", worker_id)),
            active_slots: None,
            expires_unix_ms: None,
        },
    }
}

fn clear_bypass_for_enable(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
    store: Option<&mut rch_common::BypassRecordStore>,
) -> std::io::Result<()> {
    if let Some(store) = store {
        if let Some(record) = store.get(worker_id.as_str()) {
            ctx.history.retain_cancel_incidents(record)?;
        }
        store.remove(worker_id.as_str())?;
    }
    Ok(())
}

/// Handle a worker enable request.
pub async fn handle_worker_enable(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
) -> WorkerStateResponse {
    // Historical builds survive inventory removal and daemon restart. Read
    // their ownership before taking administration/registry locks; no history
    // guard may span durable writes or publication of administrative intent.
    let historical_slots = historical_worker_slots(ctx, worker_id);
    // Resolve the ID only after serializing durable intent, and retain the
    // registry lease through the live change. Otherwise reload can replace a
    // worker while this handler waits, and an acknowledged enable can affect
    // only a retired Arc. Match add_worker: durable store -> registry -> worker.
    let mut durable = match &ctx.admin_disable_store {
        Some(store) => Some(store.lock().await),
        None => None,
    };
    let workers = ctx.pool.workers.read().await;
    // Keep retirement and live enable ordered with fault publication. A
    // different build's new incident must win if it arrives after enable.
    let mut bypass = match &ctx.bypass_store {
        Some(store) => Some(store.lock().await),
        None => None,
    };
    match workers.get(worker_id) {
        Some(worker) => {
            let old_status = worker.status().await;
            // Operator re-enable must be DURABLE: delete the worker's persisted
            // bypass record too. `worker.enable()` only resets the in-memory
            // lifecycle/circuit; if the record survives, `reconcile_on_start`
            // re-quarantines the worker from it on the next daemon restart (and
            // the live recovery loop can re-touch it). Mirrors `rejoin`'s
            // `store.remove(worker_id)`. (2026-07-16 offload meltdown follow-up.)
            if let Err(error) = clear_bypass_for_enable(ctx, worker_id, bypass.as_deref_mut()) {
                return WorkerStateResponse {
                    status: "error".into(),
                    worker_id: worker_id.to_string(),
                    action: "enable".into(),
                    new_status: Some(worker_status_label(old_status).into()),
                    reason: None,
                    message: Some(format!(
                        "Worker remains disabled: could not clear durable bypass: {error}"
                    )),
                    active_slots: Some(worker.used_slots()),
                    expires_unix_ms: None,
                };
            }
            // Same durability rule for the admin-disable record (bd-8zxz7):
            // an enable that leaves the record behind would be undone by the
            // next daemon restart's re-apply pass.
            if let Some(store) = &mut durable
                && let Err(e) = store.remove(worker_id.as_str())
            {
                return WorkerStateResponse {
                    status: "error".into(),
                    worker_id: worker_id.to_string(),
                    action: "enable".into(),
                    new_status: Some(worker_status_label(old_status).into()),
                    reason: None,
                    message: Some(format!(
                        "Worker remains disabled: could not clear durable disable: {e}"
                    )),
                    active_slots: Some(worker.used_slots()),
                    expires_unix_ms: None,
                };
            }
            worker.enable().await;
            ctx.pool.notify_endpoint_change();
            WorkerStateResponse {
                status: "ok".to_string(),
                worker_id: worker_id.to_string(),
                action: "enable".to_string(),
                new_status: Some(worker_status_label(worker.status().await).to_string()),
                reason: None,
                message: Some(format!("Worker enabled (was {:?})", old_status)),
                active_slots: None,
                expires_unix_ms: None,
            }
        }
        None => {
            let mut response = WorkerStateResponse {
                status: "error".to_string(),
                worker_id: worker_id.to_string(),
                action: "enable".to_string(),
                new_status: None,
                reason: None,
                message: Some(format!("Worker '{}' not found", worker_id)),
                active_slots: None,
                expires_unix_ms: None,
            };
            // A restricted worker can leave inventory without ever having
            // owned a build. Enable must still clear its durable routing.
            let known_intent = durable.as_ref().is_some_and(|store| {
                store.pinned_only(worker_id.as_str())
                    || store.drained(worker_id.as_str())
                    || store.effective_disable(worker_id.as_str()).is_some()
            });
            if historical_slots.is_none() && !known_intent {
                return response;
            }
            response.active_slots = Some(historical_slots.unwrap_or(0));
            let Some(store) = &mut durable else {
                response.message = Some(
                    "Historical worker administration requires durable administrative state".into(),
                );
                return response;
            };
            if let Err(error) = clear_bypass_for_enable(ctx, worker_id, bypass.as_deref_mut()) {
                response.message = Some(format!(
                    "Could not clear durable bypass for historical worker: {error}"
                ));
                return response;
            }
            if let Err(error) = store.remove(worker_id.as_str()) {
                response.message = Some(format!(
                    "Could not clear durable disable for historical worker: {error}"
                ));
                return response;
            }
            // Clearing intent permits only recovery of already-owned work.
            // Keep the ID absent from inventory and leave its slots/history
            // untouched. A concurrent re-add inherits the durable enable.
            response.status = "ok".into();
            response.message = Some(
                "Historical worker enabled for recovery; it remains absent from inventory".into(),
            );
            response
        }
    }
}

/// Handle a worker disable request.
pub async fn handle_worker_disable(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
    reason: Option<String>,
    drain_first: bool,
    for_secs: Option<u64>,
) -> WorkerStateResponse {
    let disabled_unix_ms = u64::try_from(current_unix_ms()).unwrap_or(0);
    let expires_unix_ms = match for_secs {
        None => None,
        Some(seconds) => match seconds
            .checked_mul(1000)
            .filter(|duration| *duration > 0)
            .and_then(|duration| disabled_unix_ms.checked_add(duration))
        {
            Some(deadline) if ctx.admin_disable_store.is_some() && ctx.bypass_store.is_some() => {
                Some(deadline)
            }
            _ => {
                return WorkerStateResponse {
                    status: "error".into(),
                    worker_id: worker_id.to_string(),
                    action: "disable".into(),
                    new_status: None,
                    reason,
                    message: Some("Timed disable requires durable administrative state and a positive duration with a representable deadline".into()),
                    active_slots: None,
                    expires_unix_ms: None,
                };
            }
        },
    };
    let historical_slots = historical_worker_slots(ctx, worker_id);
    let historical_endpoint = for_secs.and_then(|_| {
        ctx.history.active_builds().into_iter().find_map(|build| {
            (build.worker_id == worker_id.as_str())
                .then_some(build.worker_endpoint)
                .flatten()
                .map(|endpoint| endpoint.config)
        })
    });
    // Keep the same store -> registry -> worker order as enable and insertion.
    // A concurrent remove/re-add must either precede this lookup or inherit the
    // disable after publication; it cannot remain active behind a successful
    // response that changed only its retired predecessor.
    let mut durable = match &ctx.admin_disable_store {
        Some(store) => Some(store.lock().await),
        None => None,
    };
    let workers = ctx.pool.workers.read().await;
    match workers.get(worker_id) {
        Some(worker) => {
            let active_slots = worker.used_slots();
            let mut persistence_error = None;
            if for_secs.is_some() {
                let endpoint = worker.config.read().await.clone();
                if let Err(error) = prepare_timed_disable_recovery(
                    ctx,
                    worker_id,
                    Some(&endpoint),
                    disabled_unix_ms,
                )
                .await
                {
                    // The disable intent still fences traffic when recovery
                    // persistence fails. Refuse the timer and retain a
                    // permanent disable until an explicit successful change.
                    if let Some(store) = &mut durable {
                        let _ = store.upsert(rch_common::bypass_record::AdminDisableRecord {
                            worker_id: worker_id.to_string(),
                            reason: reason.clone(),
                            disabled_unix_ms,
                            expires_unix_ms: None,
                        });
                    }
                    worker.disable(reason.clone()).await;
                    return WorkerStateResponse {
                        status: "error".into(),
                        worker_id: worker_id.to_string(),
                        action: "disable".into(),
                        new_status: Some(worker_status_label(worker.status().await).into()),
                        reason,
                        message: Some(format!("Worker disabled without automatic expiry: {error}")),
                        active_slots: Some(active_slots),
                        expires_unix_ms: None,
                    };
                }
            }

            // Durable admin disable (bd-8zxz7): persist the intent BEFORE the
            // in-memory flip, for both the drain and immediate branches — a
            // disable that only lives in memory evaporates on daemon restart.
            // Persistence failures still stop live traffic, but return an
            // error so the caller knows restart durability was not achieved.
            if let Some(store) = &mut durable {
                let record = rch_common::bypass_record::AdminDisableRecord {
                    worker_id: worker_id.to_string(),
                    reason: reason.clone(),
                    disabled_unix_ms,
                    expires_unix_ms,
                };
                if let Err(e) = store.upsert(record) {
                    tracing::warn!(
                        "Failed to persist durable admin-disable record for {}: {}",
                        worker_id,
                        e
                    );
                    persistence_error = Some(e.to_string());
                }
            }

            if let Some(error) = persistence_error {
                // Stop live traffic even when disk persistence fails, but do
                // not promise that this disable will survive a restart.
                worker.disable(reason.clone()).await;
                return WorkerStateResponse {
                    status: "error".into(),
                    worker_id: worker_id.to_string(),
                    action: "disable".into(),
                    new_status: Some("disabled".into()),
                    reason,
                    message: Some(format!(
                        "Worker disabled in this daemon; durable state could not be saved: {error}"
                    )),
                    active_slots: Some(active_slots),
                    expires_unix_ms: None,
                };
            }

            if drain_first && active_slots > 0 {
                worker.drain_then_disable(reason.clone()).await;
                let new_status = worker.status().await;
                WorkerStateResponse {
                    status: "ok".to_string(),
                    worker_id: worker_id.to_string(),
                    action: "disable".to_string(),
                    new_status: Some(worker_status_label(new_status).to_string()),
                    reason: reason.clone(),
                    message: Some(format!(
                        "Worker is {} before disable. {} slot(s) in use. Reason: {}",
                        worker_status_label(new_status),
                        active_slots,
                        reason.as_deref().unwrap_or("none provided")
                    )),
                    active_slots: Some(active_slots),
                    expires_unix_ms,
                }
            } else {
                // Disable immediately
                worker.disable(reason.clone()).await;
                WorkerStateResponse {
                    status: "ok".to_string(),
                    worker_id: worker_id.to_string(),
                    action: "disable".to_string(),
                    new_status: Some("disabled".to_string()),
                    reason: reason.clone(),
                    message: Some(format!(
                        "Worker disabled. Reason: {}",
                        reason.as_deref().unwrap_or("none provided")
                    )),
                    active_slots: Some(active_slots),
                    expires_unix_ms,
                }
            }
        }
        None => {
            let mut response = WorkerStateResponse {
                status: "error".to_string(),
                worker_id: worker_id.to_string(),
                action: "disable".to_string(),
                new_status: None,
                reason: reason.clone(),
                message: Some(format!("Worker '{}' not found", worker_id)),
                active_slots: None,
                expires_unix_ms: None,
            };
            let known_intent = durable.as_ref().is_some_and(|store| {
                store.pinned_only(worker_id.as_str())
                    || store.drained(worker_id.as_str())
                    || store.effective_disable(worker_id.as_str()).is_some()
            });
            if historical_slots.is_none() && !known_intent {
                return response;
            }
            if for_secs.is_some()
                && let Err(error) = prepare_timed_disable_recovery(
                    ctx,
                    worker_id,
                    historical_endpoint.as_ref(),
                    disabled_unix_ms,
                )
                .await
            {
                if let Some(store) = &mut durable {
                    let _ = store.upsert(rch_common::bypass_record::AdminDisableRecord {
                        worker_id: worker_id.to_string(),
                        reason: reason.clone(),
                        disabled_unix_ms,
                        expires_unix_ms: None,
                    });
                }
                response.message = Some(format!(
                    "Worker recovery disabled without automatic expiry: {error}"
                ));
                return response;
            }
            response.active_slots = Some(historical_slots.unwrap_or(0));
            let Some(store) = &mut durable else {
                response.message = Some(
                    "Historical worker administration requires durable administrative state".into(),
                );
                return response;
            };
            // An absent worker has no live drain state. Suspend automatic
            // historical recovery immediately even for drain-first requests,
            // retaining the build's exact endpoint and reservation. Upsert
            // revokes active stable-ID permits before its fallible write.
            let saved = store.upsert(rch_common::bypass_record::AdminDisableRecord {
                worker_id: worker_id.to_string(),
                reason,
                disabled_unix_ms,
                expires_unix_ms,
            });
            response.new_status = Some("disabled".into());
            match saved {
                Ok(()) => {
                    response.status = "ok".into();
                    response.expires_unix_ms = expires_unix_ms;
                    response.message = Some(
                        "Historical worker disabled for automatic recovery; existing ownership and slots are retained".into(),
                    );
                }
                Err(error) => {
                    response.message = Some(format!(
                        "Worker recovery suspended in this daemon; durable state could not be saved: {error}"
                    ));
                }
            }
            response
        }
    }
}

async fn prepare_timed_disable_recovery(
    ctx: &DaemonContext,
    worker_id: &WorkerId,
    endpoint: Option<&WorkerConfig>,
    now_ms: u64,
) -> Result<(), String> {
    let store = ctx
        .bypass_store
        .as_ref()
        .ok_or_else(|| "Timed disable requires durable recovery state".to_owned())?;
    ctx.pool.attach_bypass_store(Arc::clone(store));
    let mut store = store.lock().await;
    let mut recovery = if let Some(endpoint) = endpoint {
        crate::bypass_recovery_service::recovery_after_timed_disable(
            store.get(worker_id.as_str()),
            endpoint,
            now_ms,
            store.policy(),
        )
    } else {
        store.get(worker_id.as_str()).cloned().ok_or_else(|| {
            "Timed disable requires a known worker endpoint or existing durable quarantine"
                .to_owned()
        })?
    };
    recovery.state = rch_common::bypass_record::BypassState::TemporaryBypass;
    recovery.consecutive_passes = 0;
    recovery.auto_rejoin.required_consecutive_passes =
        recovery.auto_rejoin.required_consecutive_passes.max(2);
    recovery.auto_rejoin.canary_required = true;
    store.upsert(recovery).map_err(|error| {
        format!("Timed disable was not recorded: could not persist recovery quarantine: {error}")
    })
}

fn historical_worker_slots(ctx: &DaemonContext, worker_id: &WorkerId) -> Option<u32> {
    ctx.history
        .active_builds()
        .into_iter()
        .filter(|build| build.worker_id == worker_id.as_str())
        .map(|build| build.slots)
        .reduce(u32::saturating_add)
}

fn worker_status_label(status: WorkerStatus) -> &'static str {
    match status {
        WorkerStatus::Healthy => "healthy",
        WorkerStatus::Degraded => "degraded",
        WorkerStatus::Unreachable => "unreachable",
        WorkerStatus::Draining => "draining",
        WorkerStatus::Drained => "drained",
        WorkerStatus::Disabled => "disabled",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_packaged_topology_predicate_matches_the_hook_script() {
        assert!(
            include_str!("source_namespace_paths.sh")
                == include_str!("../../rch/src/hook/source_namespace_paths.sh"),
            "rchd/src/source_namespace_paths.sh is stale: copy rch/src/hook/source_namespace_paths.sh over it"
        );
    }

    #[test]
    fn source_topology_revalidation_batches_bound_ssh_arguments_and_keep_exact_indices() {
        let endpoint =
            WorkerEndpointIdentity::from_config(&recovered_worker_config("many-layouts", 8));
        let fences = (0..64)
            .map(|index| crate::history::SourceTopologyFence {
                endpoint: endpoint.clone(),
                mismatch: rch_common::SourceTopologyMismatch {
                    topology: rch_common::SourceTopology {
                        canonical_root: format!("/{}-canonical-{index}", "'".repeat(3500)),
                        alias_root: format!("/{}-alias-{index}", "'".repeat(3500)),
                    },
                    detail: "conflicting alias base".into(),
                },
                build_id: index + 1,
            })
            .collect::<Vec<_>>();
        for fence in &fences {
            fence.mismatch.validate().unwrap();
        }
        let batches = source_topology_revalidation_batches(&fences);
        assert!(batches.len() > 1);
        let mut covered = Vec::new();
        for (range, command) in batches {
            assert!(
                shell_escape::escape(command.as_str().into()).len() + "sh -c ".len()
                    <= SOURCE_TOPOLOGY_REVALIDATION_MAX_ARG_BYTES
            );
            assert_eq!(command.matches("rch_wkr_locate() {").count(), 1);
            assert_eq!(command.matches("source-namespace-paths probe").count(), 1);
            assert_eq!(
                command.matches("if rch_source_topology_matches ").count(),
                range.len()
            );
            covered.extend(range);
        }
        assert_eq!(covered, (0..fences.len()).collect::<Vec<_>>());
    }

    #[test]
    fn source_topology_revalidation_oversized_mapping_does_not_block_other_records() {
        let endpoint =
            WorkerEndpointIdentity::from_config(&recovered_worker_config("bounded-layout", 8));
        let fence = |canonical: String, build_id| crate::history::SourceTopologyFence {
            endpoint: endpoint.clone(),
            mismatch: rch_common::SourceTopologyMismatch {
                topology: rch_common::SourceTopology {
                    canonical_root: canonical,
                    alias_root: "/alias".into(),
                },
                detail: "conflicting alias base".into(),
            },
            build_id,
        };
        let fences = [
            fence("/first".into(), 1),
            fence(
                format!(
                    "/{}",
                    "x".repeat(SOURCE_TOPOLOGY_REVALIDATION_MAX_ARG_BYTES)
                ),
                2,
            ),
            fence("/last".into(), 3),
        ];
        // Persistence rejects this today. The builder still fails closed if
        // oversized metadata ever reaches it, while valid peers make progress.
        assert!(fences[1].mismatch.validate().is_err());
        let batches = source_topology_revalidation_batches(&fences);
        let covered = batches
            .into_iter()
            .flat_map(|(range, _)| range)
            .collect::<Vec<_>>();
        assert_eq!(covered, [0, 2]);
    }

    #[cfg(unix)]
    #[test]
    fn source_topology_revalidation_checks_physical_mappings_without_writing() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let canonical = temp.path().join("canonical ' $(not-a-command)");
        let other = temp.path().join("other");
        let alias = temp.path().join("alias");
        let compatible_alias = temp.path().join("compatible-alias");
        std::fs::create_dir(&canonical).unwrap();
        std::fs::create_dir(&other).unwrap();
        std::fs::write(canonical.join("preserved"), b"canonical contents").unwrap();
        std::fs::write(other.join("preserved"), b"other contents").unwrap();
        symlink(&other, &alias).unwrap();
        symlink(&canonical, &compatible_alias).unwrap();
        let endpoint =
            WorkerEndpointIdentity::from_config(&recovered_worker_config("layout-worker", 8));
        let fence = |canonical: &std::path::Path, alias: &std::path::Path, build_id| {
            crate::history::SourceTopologyFence {
                endpoint: endpoint.clone(),
                mismatch: rch_common::SourceTopologyMismatch {
                    topology: rch_common::SourceTopology::from_policy(
                        &rch_common::path_topology::PathTopologyPolicy::new(
                            canonical.into(),
                            alias.into(),
                        ),
                    ),
                    detail: "conflicting alias base".into(),
                },
                build_id,
            }
        };
        let fences = vec![
            fence(&canonical, &alias, 1),
            fence(&canonical, &compatible_alias, 2),
            fence(
                &temp.path().join("missing-canonical"),
                &temp.path().join("missing-alias"),
                3,
            ),
        ];
        let run = || {
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(source_topology_revalidation_command(&fences))
                .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
                .output()
                .unwrap();
            rch_common::CommandResult {
                exit_code: output.status.code().unwrap_or(1),
                stdout: String::from_utf8(output.stdout).unwrap(),
                stderr: String::from_utf8(output.stderr).unwrap(),
                duration_ms: 0,
            }
        };
        let output = run();
        assert_eq!(output.exit_code, 0, "{}", output.stderr);
        assert_eq!(
            revalidated_source_topologies(&output, fences.len()),
            vec![1]
        );
        assert_eq!(std::fs::read_link(&alias).unwrap(), other);
        assert_eq!(
            std::fs::read(canonical.join("preserved")).unwrap(),
            b"canonical contents"
        );
        assert_eq!(
            std::fs::read(other.join("preserved")).unwrap(),
            b"other contents"
        );
        assert!(!temp.path().join("missing-canonical").exists());
        assert!(!temp.path().join("missing-alias").exists());

        // Simulate a deliberate repair that preserves the previous directory
        // and leaves the existing alias untouched. Only a fresh matching
        // physical-directory check can make this stored refusal eligible again.
        let preserved = temp.path().join("preserved-canonical");
        std::fs::rename(&canonical, &preserved).unwrap();
        symlink(&other, &canonical).unwrap();
        let repaired = run();
        assert_eq!(
            revalidated_source_topologies(&repaired, fences.len()),
            vec![0, 1]
        );
        assert_eq!(
            std::fs::read(preserved.join("preserved")).unwrap(),
            b"canonical contents"
        );
        assert_eq!(std::fs::read_link(&alias).unwrap(), other);
    }

    #[test]
    fn source_topology_revalidation_requires_complete_successful_protocol() {
        let output = |exit_code, stdout: &str| rch_common::CommandResult {
            exit_code,
            stdout: stdout.into(),
            stderr: String::new(),
            duration_ms: 0,
        };
        assert_eq!(
            revalidated_source_topologies(
                &output(0, "0\nRCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n"),
                1
            ),
            vec![0]
        );
        for response in [
            output(1, "0\nRCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n"),
            output(0, "0\n"),
            output(0, "1\nRCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n"),
            output(0, "0\nunknown\nRCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n"),
        ] {
            assert!(revalidated_source_topologies(&response, 1).is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn source_topology_acknowledgments_require_time_remaining() {
        let output = rch_common::CommandResult {
            exit_code: 0,
            stdout: "0\n1\nRCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n".into(),
            stderr: String::new(),
            duration_ms: 0,
        };
        for scale in [1.0, 2.0, 10.0] {
            let timing = rch_common::timing::TimingScale::try_from(scale).unwrap();
            let budget = timing.duration(Duration::from_secs(20));
            let deadline = tokio::time::Instant::now().checked_add(budget).unwrap();
            let mut revalidated = Vec::new();
            tokio::time::advance(budget - Duration::from_millis(1)).await;
            assert!(acknowledge_source_topology_batch(
                &output,
                10..12,
                deadline,
                &mut revalidated,
            ));
            assert_eq!(revalidated, [10, 11]);

            tokio::time::advance(Duration::from_millis(1)).await;
            assert_eq!(tokio::time::Instant::now(), deadline);
            assert!(!acknowledge_source_topology_batch(
                &output,
                20..22,
                deadline,
                &mut revalidated,
            ));
            assert_eq!(revalidated, [10, 11]);

            tokio::time::advance(Duration::from_millis(1)).await;
            assert!(!acknowledge_source_topology_batch(
                &output,
                30..32,
                deadline,
                &mut revalidated,
            ));
            assert_eq!(revalidated, [10, 11]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn source_topology_acknowledgments_preserve_earlier_valid_evidence() {
        let output = |exit_code, stdout: &str| rch_common::CommandResult {
            exit_code,
            stdout: stdout.into(),
            stderr: String::new(),
            duration_ms: 0,
        };
        let ready = output(0, "0\n1\nRCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n");
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_secs(20))
            .unwrap();
        let mut revalidated = Vec::new();
        assert!(acknowledge_source_topology_batch(
            &ready,
            0..2,
            deadline,
            &mut revalidated,
        ));
        for invalid in [
            output(1, "0\nRCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n"),
            output(0, "0\n"),
            output(0, "2\nRCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n"),
        ] {
            assert!(acknowledge_source_topology_batch(
                &invalid,
                2..4,
                deadline,
                &mut revalidated,
            ));
            assert_eq!(revalidated, [0, 1]);
        }
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(!acknowledge_source_topology_batch(
            &ready,
            2..4,
            deadline,
            &mut revalidated,
        ));
        assert_eq!(revalidated, [0, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn late_ready_source_topology_acknowledgment_cannot_win_timeout_race() {
        let output = rch_common::CommandResult {
            exit_code: 0,
            stdout: "0\nRCH_SOURCE_TOPOLOGY_REVALIDATION_COMPLETE\n".into(),
            stderr: String::new(),
            duration_ms: 0,
        };
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_secs(20))
            .unwrap();
        let mut revalidated = Vec::new();
        assert!(acknowledge_source_topology_batch(
            &output,
            7..8,
            deadline,
            &mut revalidated,
        ));
        tokio::time::advance(Duration::from_secs(20)).await;
        // A ready future can finish even when the enclosing timeout is due.
        // Either timeout ordering must leave the late batch unacknowledged.
        let result = tokio::time::timeout_at(deadline, async {
            let output = std::future::ready(&output).await;
            acknowledge_source_topology_batch(output, 20..21, deadline, &mut revalidated)
        })
        .await;
        assert!(!result.unwrap_or(false));
        assert_eq!(revalidated, [7]);
    }

    fn recovered_worker_config(id: &str, slots: u32) -> WorkerConfig {
        WorkerConfig {
            id: WorkerId::new(id),
            host: "localhost".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: slots,
            priority: 100,
            tags: Vec::new(),
            tools: Vec::new(),
            remote_base: None,
        }
    }

    fn execution_request(required_runtime: RequiredRuntime) -> rch_common::SelectionRequest {
        rch_common::SelectionRequest {
            project: "admission-fixture".into(),
            command: None,
            command_priority: rch_common::CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            disk_observation_version: 0,
            disk_growth_version: 0,
            preferred_workers: Vec::new(),
            toolchain: None,
            required_runtime,
            classification_duration_us: None,
            job_mode: false,
            required_tools: Vec::new(),
            source_topology: None,
            isolated_source: false,
            hook_pid: None,
        }
    }

    #[tokio::test]
    async fn reservation_cancelled_while_waiting_does_not_consume_capacity() {
        let worker = WorkerState::new(recovered_worker_config("cancel-wait", 8));
        assert!(worker.reserve_slots(3).await);
        let pressure = worker.pressure_assessment.write().await;
        {
            let pending = worker.reserve_slots(2);
            tokio::pin!(pending);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        drop(pressure);
        assert_eq!(worker.used_slots(), 3);
        assert!(worker.reserve_slots(5).await);
        assert_eq!(worker.used_slots(), 8);
    }

    #[tokio::test]
    async fn failed_slot_reservation_returns_selection_probe_and_preserves_other_owners() {
        let worker = WorkerState::new(recovered_worker_config("probe-capacity", 8));
        assert!(worker.reserve_slots(7).await);
        let endpoint = worker.endpoint_snapshot().await;
        let request = execution_request(RequiredRuntime::None);
        let requirements = ExecutionRequirements::new(&request);
        let circuit = CircuitBreakerConfig {
            half_open_max_probes: 1,
            ..Default::default()
        };
        worker.half_open_circuit().await;
        let permit = worker.reserve_circuit_selection(&circuit).await.unwrap();
        assert!(
            worker
                .reserve_slots_for_selection(2, &endpoint, &requirements, Some(&permit))
                .await
                .is_none()
        );
        drop(permit);
        assert_eq!(worker.used_slots(), 7);
        assert!(worker.can_probe(&circuit).await);

        let permit = worker.reserve_circuit_selection(&circuit).await.unwrap();
        assert!(
            worker
                .reserve_slots_for_selection(1, &endpoint, &requirements, Some(&permit))
                .await
                .is_some()
        );
        permit.commit();
        assert_eq!(worker.used_slots(), 8);
        assert!(!worker.can_probe(&circuit).await);
        worker.record_success().await;
        worker.release_slots(1).await;
        assert_eq!(worker.used_slots(), 7);
        assert!(worker.can_probe(&circuit).await);
    }

    #[tokio::test]
    async fn cancelled_slot_reservation_returns_selection_probe_without_spending_slots() {
        let worker = WorkerState::new(recovered_worker_config("probe-cancel", 8));
        assert!(worker.reserve_slots(3).await);
        let endpoint = worker.endpoint_snapshot().await;
        let request = execution_request(RequiredRuntime::None);
        let requirements = ExecutionRequirements::new(&request);
        let circuit = CircuitBreakerConfig {
            half_open_max_probes: 1,
            ..Default::default()
        };
        worker.half_open_circuit().await;
        let lifecycle = worker.lifecycle.write().await;
        {
            let pending = async {
                let permit = worker.reserve_circuit_selection(&circuit).await.unwrap();
                worker
                    .reserve_slots_for_selection(2, &endpoint, &requirements, Some(&permit))
                    .await
            };
            tokio::pin!(pending);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            assert!(!worker.can_probe(&circuit).await);
        }
        assert!(worker.can_probe(&circuit).await);
        assert_eq!(worker.used_slots(), 3);
        drop(lifecycle);
    }

    #[tokio::test]
    async fn slot_reservation_rejects_circuit_changes_after_selection() {
        let worker = WorkerState::new(recovered_worker_config("probe-generation", 8));
        let endpoint = worker.endpoint_snapshot().await;
        let request = execution_request(RequiredRuntime::None);
        let requirements = ExecutionRequirements::new(&request);
        let circuit = CircuitBreakerConfig {
            half_open_max_probes: 1,
            ..Default::default()
        };
        let closed = worker.reserve_circuit_selection(&circuit).await.unwrap();
        worker.open_circuit().await;
        assert!(
            worker
                .reserve_slots_for_selection(1, &endpoint, &requirements, Some(&closed))
                .await
                .is_none()
        );
        worker.half_open_circuit().await;
        assert!(
            worker
                .reserve_slots_for_selection(1, &endpoint, &requirements, Some(&closed))
                .await
                .is_none()
        );
        let old = worker.reserve_circuit_selection(&circuit).await.unwrap();
        worker.open_circuit().await;
        worker.half_open_circuit().await;
        let current = worker.reserve_circuit_selection(&circuit).await.unwrap();
        assert!(
            worker
                .reserve_slots_for_selection(1, &endpoint, &requirements, Some(&old))
                .await
                .is_none()
        );
        drop(old);
        assert_eq!(worker.used_slots(), 0);
        assert!(!worker.can_probe(&circuit).await);
        assert!(
            worker
                .reserve_slots_for_endpoint(1, &endpoint, &requirements)
                .await
                .is_none(),
            "a caller without a permit cannot bypass the recovery probe budget"
        );
        assert!(
            worker
                .reserve_slots_for_selection(1, &endpoint, &requirements, Some(&current))
                .await
                .is_some()
        );
        current.commit();
        assert_eq!(worker.used_slots(), 1);
    }

    #[tokio::test]
    async fn reservation_uses_current_lifecycle_and_preserves_existing_owner() {
        let worker = WorkerState::new(recovered_worker_config("stale-selection", 8));
        assert!(worker.reserve_slots(3).await);
        worker.apply_health_status(WorkerStatus::Unreachable).await;
        assert!(!worker.reserve_slots(2).await);
        assert_eq!(worker.used_slots(), 3);
        worker.apply_health_status(WorkerStatus::Healthy).await;
        assert!(worker.reserve_slots(2).await);
        worker.release_slots(2).await;
        worker.disable(Some("operator maintenance".into())).await;
        assert!(!worker.reserve_slots(1).await);
        assert_eq!(worker.used_slots(), 3);
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_rejects_retarget_without_spending_slots() {
        let pool = WorkerPool::new();
        let original = recovered_worker_config("endpoint-bound-retarget", 8);
        pool.add_worker(original.clone()).await;
        let worker = pool.get(&original.id).await.unwrap();
        assert!(worker.reserve_slots(3).await);
        let selected = worker.endpoint_snapshot().await;

        let mut replacement = original.clone();
        replacement.host = "replacement.invalid".into();
        worker.update_config(replacement).await;

        assert!(
            worker
                .reserve_slots_for_endpoint(
                    2,
                    &selected,
                    &ExecutionRequirements::new(&execution_request(RequiredRuntime::None)),
                )
                .await
                .is_none()
        );
        assert_eq!(worker.used_slots(), 3);
    }

    #[tokio::test]
    async fn worker_growth_cap_reload_invalidates_pending_reservations_only() {
        let mut config = recovered_worker_config("cap-race", 8);
        let worker = WorkerState::new(config.clone());
        assert!(worker.reserve_slots(1).await);
        let request = execution_request(RequiredRuntime::None);
        let requirements = ExecutionRequirements::new(&request);
        for limit in [Some(12), Some(5), None] {
            let previous = worker.endpoint_snapshot().await;
            rch_common::types::set_worker_growth_cap(
                &mut config.tags,
                limit.and_then(std::num::NonZeroU32::new),
            );
            worker.update_config(config.clone()).await;
            assert!(!previous.source_was_retargeted());
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &previous, &requirements)
                    .await
                    .is_none()
            );
            assert_eq!(worker.used_slots(), 1);
            let current = worker.endpoint_snapshot().await;
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &current, &requirements)
                    .await
                    .is_some()
            );
            worker.release_slots(1).await;
        }
        assert_eq!(worker.used_slots(), 1);
    }

    #[tokio::test]
    async fn staging_capacity_is_root_bound_and_reload_preserves_existing_ownership() {
        let mut config = recovered_worker_config("staging-capacity", 8);
        config.remote_base = Some("/mnt/original/rch///".into());
        let worker = WorkerState::new(config.clone());
        assert!(!worker.reserve_slots(1).await);
        let capabilities = |root: Option<&str>| WorkerCapabilities {
            rustc_version: Some("1.97.0".into()),
            disk_free_gb: Some(300.0),
            disk_total_gb: Some(1000.0),
            build_disk_free_gb: Some(300.0),
            build_disk_total_gb: Some(1000.0),
            staging_disk: root.map(|root| rch_common::types::StagingDiskProbe {
                root: root.to_owned(),
                free_gb: Some(80.0),
                total_gb: Some(100.0),
            }),
            ..Default::default()
        };
        for root in [None, Some("/mnt/unrelated/rch")] {
            worker.set_capabilities(capabilities(root)).await;
            assert!(worker.disk_capacity_observation().await.is_none());
            assert!(!worker.reserve_slots(1).await);
            assert_eq!(worker.used_slots(), 0);
            let observed = worker.capabilities().await.staging_disk.unwrap();
            assert_eq!(observed.root, "/mnt/original/rch");
            assert_eq!(observed.measured_gb(), None);
        }

        worker
            .set_capabilities(capabilities(Some("/mnt/original/rch")))
            .await;
        let old_capacity = worker.disk_capacity_observation().await.unwrap();
        assert_eq!(old_capacity.current_free_gib("staging-capacity"), Some(80));
        assert!(worker.reserve_slots(1).await);
        worker
            .record_toolchain_preflight("stable".into(), true, None)
            .await;
        let in_flight = worker.capability_probe_context().await;
        config.remote_base = Some("/mnt/replacement/rch///".into());
        assert!(
            worker.update_config(config).await,
            "root changes must wake probes"
        );
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(worker.status().await, WorkerStatus::Healthy);
        assert!(worker.toolchain_preflight_status("stable").await.is_some());
        assert!(worker.disk_capacity_observation().await.is_none());
        assert_eq!(old_capacity.current_free_gib("staging-capacity"), None);
        assert!(!worker.reserve_slots(1).await);
        assert!(
            !worker
                .publish_capabilities(in_flight, capabilities(Some("/mnt/original/rch")))
                .await
        );
        worker
            .set_capabilities(capabilities(Some("/mnt/replacement/rch")))
            .await;
        assert!(worker.reserve_slots(1).await);
        assert_eq!(worker.used_slots(), 2);

        // The root can lose write/search access without a config reload.
        // Revoke the old measurement while preserving both outstanding grants.
        let prior = worker.disk_capacity_observation().await.unwrap();
        let mut denied = capabilities(Some("/mnt/replacement/rch"));
        let staging = denied.staging_disk.as_mut().unwrap();
        staging.free_gb = None;
        staging.total_gb = None;
        worker.set_capabilities(denied).await;
        assert_eq!(prior.current_free_gib("staging-capacity"), None);
        assert!(worker.disk_capacity_observation().await.is_none());
        assert_eq!(
            worker.pressure_assessment().await.reason_code,
            "staging_disk_unavailable"
        );
        assert!(!worker.reserve_slots(1).await);
        assert_eq!(worker.used_slots(), 2);
        worker.release_slots(2).await;
        worker
            .set_capabilities(capabilities(Some("/mnt/replacement/rch")))
            .await;
        assert!(worker.reserve_slots(1).await);
        worker.release_slots(1).await;
    }

    #[tokio::test]
    async fn worker_remote_base_reservation_rechecks_placement_and_exact_topology() {
        let mut config = recovered_worker_config("staging-reservation", 8);
        config.remote_base = Some("/mnt/original/rch".into());
        let worker = WorkerState::new(config.clone());
        let original = worker.endpoint_snapshot().await;
        let request = execution_request(RequiredRuntime::None);
        let original_topology = rch_common::SourceTopology {
            canonical_root: "/mnt/original/rch".into(),
            alias_root: "/mnt/original/rch".into(),
        };
        config.remote_base = Some("/mnt/replacement/rch".into());
        worker.update_config(config).await;
        assert!(
            !original.source_was_retargeted(),
            "physical endpoint identity is unchanged"
        );
        assert!(
            worker
                .reserve_slots_for_endpoint(
                    1,
                    &original,
                    &ExecutionRequirements::new(&request).with_source_topology(&original_topology),
                )
                .await
                .is_none()
        );
        assert_eq!(worker.used_slots(), 0);

        let current = worker.endpoint_snapshot().await;
        let current_topology = rch_common::SourceTopology {
            canonical_root: "/mnt/replacement/rch".into(),
            alias_root: "/mnt/replacement/rch".into(),
        };
        let mut caps = WorkerCapabilities {
            build_disk_free_gb: Some(100.0),
            build_disk_total_gb: Some(200.0),
            staging_disk: Some(rch_common::types::StagingDiskProbe {
                root: "/mnt/replacement/rch".into(),
                free_gb: Some(100.0),
                total_gb: Some(200.0),
            }),
            projects_root_ok: Some(false),
            projects_root_topology: Some(original_topology),
            projects_root_issue: Some("canonical_not_directory".into()),
            ..Default::default()
        };
        worker.set_capabilities(caps.clone()).await;
        assert!(
            worker
                .reserve_slots_for_endpoint(
                    1,
                    &current,
                    &ExecutionRequirements::new(&request).with_source_topology(&current_topology),
                )
                .await
                .is_some()
        );
        caps.projects_root_topology = Some(current_topology.clone());
        worker.set_capabilities(caps).await;
        assert!(
            worker
                .reserve_slots_for_endpoint(
                    1,
                    &current,
                    &ExecutionRequirements::new(&request).with_source_topology(&current_topology),
                )
                .await
                .is_none()
        );
        assert_eq!(
            worker.used_slots(),
            1,
            "rejected refresh cannot consume another slot"
        );
        worker.release_slots(1).await;
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_carries_same_generation_disk_evidence() {
        let worker = WorkerState::new(recovered_worker_config("endpoint-bound-disk", 8));
        let selected = worker.endpoint_snapshot().await;
        let before = worker.disk_capacity_observation().await;
        let admission = worker
            .reserve_slots_for_endpoint(
                2,
                &selected,
                &ExecutionRequirements::new(&execution_request(RequiredRuntime::None)),
            )
            .await
            .expect("current healthy endpoint should reserve");
        assert_eq!(admission.disk_capacity.is_some(), before.is_some());
        assert_eq!(worker.used_slots(), 2);
        worker.release_slots(2).await;
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_waits_for_current_runtime_evidence() {
        let _guard = rch_common::test_guard!();
        for owned_slots in [0, 3] {
            for required in [RequiredRuntime::Rust, RequiredRuntime::Zig] {
                let worker = WorkerState::new(recovered_worker_config("runtime-race", 8));
                let request = execution_request(required);
                let requirements = ExecutionRequirements::new(&request);
                let available = WorkerCapabilities {
                    rustc_version: Some("rustc fixture".into()),
                    rustup_toolchains: vec!["nightly-fixture".into()],
                    rustup_components: vec!["nightly-fixture:clippy".into()],
                    node_version: Some("node fixture".into()),
                    zig_version: Some("zig fixture".into()),
                    cargo_zigbuild_version: Some("cargo-zigbuild fixture".into()),
                    ..Default::default()
                };
                worker.set_capabilities(available.clone()).await;
                if owned_slots > 0 {
                    assert!(worker.reserve_slots(owned_slots).await);
                }
                let selected = worker.endpoint_snapshot().await;
                assert!(worker.has_runtime(required).await);

                // Pause the real reservation at the capability lock, after an
                // eligible endpoint was selected. No sleeps or scheduler races
                // are needed to publish a refusal before admission resumes.
                let mut publication = worker.capabilities.write().await;
                let pending = worker.reserve_slots_for_endpoint(1, &selected, &requirements);
                tokio::pin!(pending);
                std::future::poll_fn(|cx| {
                    assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                assert_eq!(worker.used_slots(), owned_slots);
                publication.rustc_version = None;
                publication
                    .probe_warnings
                    .push("Cargo execution check failed: fixture wrapper refusal".into());
                drop(publication);

                assert!(pending.await.is_none(), "{required:?}");
                assert_eq!(worker.used_slots(), owned_slots);
                let unavailable = worker.capabilities().await;
                assert_eq!(unavailable.rustup_toolchains, available.rustup_toolchains);
                assert_eq!(unavailable.rustup_components, available.rustup_components);
                for independent in [RequiredRuntime::Node, RequiredRuntime::None] {
                    assert!(
                        worker
                            .reserve_slots_for_endpoint(
                                1,
                                &selected,
                                &ExecutionRequirements::new(&execution_request(independent)),
                            )
                            .await
                            .is_some(),
                        "{independent:?} remains usable"
                    );
                    assert_eq!(worker.used_slots(), owned_slots + 1);
                    worker.release_slots(1).await;
                }

                worker.set_capabilities(available).await;
                assert!(
                    worker
                        .reserve_slots_for_endpoint(1, &selected, &requirements)
                        .await
                        .is_some(),
                    "fresh successful evidence restores admission for {required:?}"
                );
                assert_eq!(worker.used_slots(), owned_slots + 1);
            }
        }
    }

    fn pinned_runtime_capabilities_without_default_rustc() -> WorkerCapabilities {
        WorkerCapabilities {
            rustup_toolchains: vec![
                "1.99.0-x86_64-unknown-linux-gnu".into(),
                "stable-x86_64-unknown-linux-gnu".into(),
            ],
            rustup_components: vec![
                "1.99.0-x86_64-unknown-linux-gnu:cargo".into(),
                "1.99.0-x86_64-unknown-linux-gnu:rustc".into(),
                "1.99.0-x86_64-unknown-linux-gnu:rust-std".into(),
            ],
            zig_version: Some("zig fixture".into()),
            cargo_zigbuild_version: Some("cargo-zigbuild fixture".into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_uses_pinned_runtime_without_default_rustc() {
        let _guard = rch_common::test_guard!();
        for runtime in [RequiredRuntime::Rust, RequiredRuntime::Zig] {
            let worker = WorkerState::new(recovered_worker_config("pinned-runtime", 8));
            let capabilities = pinned_runtime_capabilities_without_default_rustc();
            worker.set_capabilities(capabilities.clone()).await;
            let selected = worker.endpoint_snapshot().await;
            let mut request = execution_request(runtime);
            request.toolchain = Some(rch_common::ToolchainInfo::new("1.99.0", None, "1.99.0"));
            let requirements = ExecutionRequirements::new(&request);
            let key = requirements.preflight_cache_key().unwrap();
            assert!(!worker.has_runtime(runtime).await);

            // An installed alternative does not supply the unspecified default.
            assert!(
                worker
                    .reserve_slots_for_endpoint(
                        1,
                        &selected,
                        &ExecutionRequirements::new(&execution_request(runtime)),
                    )
                    .await
                    .is_none()
            );
            worker
                .record_toolchain_preflight("1.100.0".into(), true, None)
                .await;
            for evidence in ["missing", "failed", "expired", "usable"] {
                if evidence != "missing" {
                    worker
                        .record_toolchain_preflight(
                            key.into(),
                            evidence != "failed",
                            (evidence == "failed").then(|| {
                                "toolchain_preflight_command_failed:1:cargo failed".into()
                            }),
                        )
                        .await;
                }
                if evidence == "expired" {
                    worker
                        .toolchain_preflight
                        .write()
                        .await
                        .verdicts
                        .get_mut(key)
                        .unwrap()
                        .verdict
                        .checked_at_unix_ms = current_unix_ms()
                        .saturating_sub(duration_millis_i64(TOOLCHAIN_PREFLIGHT_TTL) + 1000);
                }
                assert_eq!(
                    worker
                        .reserve_slots_for_endpoint(2, &selected, &requirements)
                        .await
                        .is_some(),
                    evidence == "usable",
                    "{runtime:?}: {evidence}"
                );
                assert_eq!(
                    worker.used_slots(),
                    if evidence == "usable" { 2 } else { 0 }
                );
            }

            // Refreshing even the same inventory revokes the execution proof.
            worker.set_capabilities(capabilities).await;
            assert!(worker.toolchain_preflight_status(key).await.is_none());
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &selected, &requirements)
                    .await
                    .is_none()
            );
            assert_eq!(worker.used_slots(), 2);
            worker
                .record_toolchain_preflight(key.into(), true, None)
                .await;
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &selected, &requirements)
                    .await
                    .is_some()
            );
            assert_eq!(worker.used_slots(), 3);
        }
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_rechecks_pinned_runtime_inventory() {
        let _guard = rch_common::test_guard!();
        for missing in [
            "rustc",
            "cargo",
            "toolchain",
            "different-toolchain",
            "zig",
            "cargo-zigbuild",
        ] {
            let worker = WorkerState::new(recovered_worker_config("pinned-runtime-race", 8));
            let available = pinned_runtime_capabilities_without_default_rustc();
            worker.set_capabilities(available.clone()).await;
            let runtime = if matches!(missing, "zig" | "cargo-zigbuild") {
                RequiredRuntime::Zig
            } else {
                RequiredRuntime::Rust
            };
            let mut request = execution_request(runtime);
            request.toolchain = Some(rch_common::ToolchainInfo::new("1.99.0", None, "1.99.0"));
            let requirements = ExecutionRequirements::new(&request);
            let key = requirements.preflight_cache_key().unwrap();
            worker
                .record_toolchain_preflight(key.into(), true, None)
                .await;
            let selected = worker.endpoint_snapshot().await;
            assert!(
                worker
                    .reserve_slots_for_endpoint(3, &selected, &requirements)
                    .await
                    .is_some(),
                "{missing}: pinned runtime initially admits work"
            );

            // Hold admission at the capability lock, then change the selected
            // toolchain inventory while leaving its old positive preflight.
            let mut publication = worker.capabilities.write().await;
            let pending = worker.reserve_slots_for_endpoint(1, &selected, &requirements);
            tokio::pin!(pending);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            match missing {
                "rustc" | "cargo" => {
                    publication
                        .rustup_components
                        .retain(|fact| !fact.ends_with(&format!(":{missing}")));
                    publication
                        .rustup_components
                        .push(format!("stable-x86_64-unknown-linux-gnu:{missing}"));
                }
                "toolchain" => publication.rustup_toolchains.clear(),
                "different-toolchain" => {
                    publication.rustup_toolchains = vec!["1.99.01-x86_64-unknown-linux-gnu".into()];
                }
                "zig" => publication.zig_version = None,
                "cargo-zigbuild" => publication.cargo_zigbuild_version = None,
                _ => unreachable!(),
            }
            drop(publication);
            assert!(
                pending.await.is_none(),
                "{missing}: stale selection must fail"
            );
            assert_eq!(
                worker.used_slots(),
                3,
                "{missing}: existing owners are retained"
            );

            worker.set_capabilities(available).await;
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &selected, &requirements)
                    .await
                    .is_none(),
                "{missing}: restored inventory requires a fresh preflight"
            );
            worker
                .record_toolchain_preflight(key.into(), true, None)
                .await;
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &selected, &requirements)
                    .await
                    .is_some()
            );
            assert_eq!(worker.used_slots(), 4);
        }
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_retains_runtime_guard_until_accounting() {
        let _guard = rch_common::test_guard!();
        let worker = WorkerState::new(recovered_worker_config("runtime-publication", 8));
        worker
            .set_capabilities(WorkerCapabilities::mock_with_rust())
            .await;
        let selected = worker.endpoint_snapshot().await;
        let pressure = worker.pressure_assessment.write().await;
        let request = execution_request(RequiredRuntime::Rust);
        let requirements = ExecutionRequirements::new(&request);
        let pending = worker.reserve_slots_for_endpoint(1, &selected, &requirements);
        tokio::pin!(pending);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(
            worker.capabilities.try_write().is_err(),
            "admission must retain capability evidence while awaiting the remaining guards"
        );

        let publication = worker.set_capabilities(WorkerCapabilities::default());
        tokio::pin!(publication);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(worker.used_slots(), 0);
        drop(pressure);

        // The reservation already holds the positive evidence, so its CAS
        // linearizes before the waiting publisher. Neither side deadlocks.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), pending)
                .await
                .expect("reservation completes before capability publication")
                .is_some()
        );
        tokio::time::timeout(Duration::from_secs(1), publication)
            .await
            .expect("publication resumes after admission releases its guards");
        assert!(
            worker
                .reserve_slots_for_endpoint(1, &selected, &requirements)
                .await
                .is_none()
        );
        assert_eq!(worker.used_slots(), 1, "existing ownership is preserved");
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_rechecks_every_execution_requirement() {
        let _guard = rch_common::test_guard!();
        for case in [
            "tool", "native", "node", "bun", "clippy", "rustfmt", "channel", "version",
        ] {
            let worker = WorkerState::new(recovered_worker_config("requirements-race", 8));
            let mut request = execution_request(RequiredRuntime::Rust);
            let available = WorkerCapabilities {
                rustc_version: Some("rustc 1.90.0 (fixture)".into()),
                node_version: Some("v26.7.0".into()),
                bun_version: Some("1.3.0".into()),
                tools_present: vec!["clang".into(), "node@26.7.0".into(), "bun@1.3.0".into()],
                native_tools: rch_common::types::NativeToolCapabilities {
                    present: vec!["clang".into()],
                    ..Default::default()
                },
                rustup_toolchains: vec!["nightly-2026-08-31-x86_64-unknown-linux-gnu".into()],
                rustup_components: vec![
                    "nightly-2026-08-31-x86_64-unknown-linux-gnu:clippy".into(),
                    "nightly-2026-08-31-x86_64-unknown-linux-gnu:rustfmt".into(),
                ],
                ..Default::default()
            };
            let mut unavailable = available.clone();
            // Inventory can no longer refuse a pinned toolchain: since 87587b80
            // the worker's default rustc cannot reject an installed alternative,
            // and the exact toolchain's execution preflight is the requirement.
            // A real publication (`publish_capabilities`) revokes that proof in
            // the same critical section that swaps the inventory; these cases
            // model that, so the revoked proof is what refuses the stale selection.
            let mut publication_revokes_toolchain_proof = false;
            match case {
                "tool" => {
                    request.required_runtime = RequiredRuntime::None;
                    request.required_tools.push("clang".into());
                    unavailable.tools_present.retain(|tool| tool != "clang");
                    unavailable.tools_absent.push("clang".into());
                }
                "native" => {
                    request.required_runtime = RequiredRuntime::None;
                    request.command = Some("clang -c source.c".into());
                    unavailable.native_tools.pending.push("clang".into());
                }
                "node" => {
                    request.required_runtime = RequiredRuntime::Node;
                    request.required_tools.push("node@26.7.0".into());
                    unavailable.node_version = Some("v22.0.0".into());
                }
                "bun" => {
                    request.required_runtime = RequiredRuntime::Bun;
                    request.required_tools.push("bun@1.3.0".into());
                    unavailable.bun_version = Some("1.2.9".into());
                }
                "clippy" | "rustfmt" => {
                    request.toolchain = Some(rch_common::ToolchainInfo::new(
                        "nightly",
                        Some("2026-08-31".into()),
                        "nightly-2026-08-31",
                    ));
                    request.command = Some(if case == "clippy" {
                        "cargo clippy --workspace".into()
                    } else {
                        request.project.push_str("::clean-overlay::fixture");
                        "cargo fmt --check".into()
                    });
                    unavailable
                        .rustup_components
                        .retain(|component| !component.ends_with(&format!(":{case}")));
                }
                "channel" => {
                    request.toolchain = Some(rch_common::ToolchainInfo::new(
                        "stable",
                        None,
                        "rustc 1.90.0 (fixture)",
                    ));
                    unavailable.rustc_version = Some("rustc 1.91.0-nightly (fixture)".into());
                    publication_revokes_toolchain_proof = true;
                }
                "version" => {
                    request.toolchain = Some(rch_common::ToolchainInfo::new(
                        "1.90.0",
                        None,
                        "rustc 1.90.0 (fixture)",
                    ));
                    unavailable.rustc_version = Some("rustc 1.90.1 (fixture)".into());
                    publication_revokes_toolchain_proof = true;
                }
                _ => unreachable!(),
            }
            let requirements = ExecutionRequirements::new(&request);
            worker.set_capabilities(available.clone()).await;
            if let Some(toolchain) = requirements.preflight_toolchain() {
                worker
                    .record_toolchain_preflight(toolchain.to_owned(), true, None)
                    .await;
            }
            let selected = worker.endpoint_snapshot().await;
            assert!(
                worker
                    .reserve_slots_for_endpoint(3, &selected, &requirements)
                    .await
                    .is_some(),
                "{case}: initial evidence admits an existing owner"
            );

            // Selection succeeded, then a real inventory update queues ahead
            // of admission. Runtime presence stays true in every case: checking
            // only has_runtime would spend another slot on an unusable worker.
            let mut publication = worker.capabilities.write().await;
            let pending = worker.reserve_slots_for_endpoint(1, &selected, &requirements);
            tokio::pin!(pending);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            assert!(unavailable.has_runtime(request.required_runtime), "{case}");
            *publication = unavailable;
            if publication_revokes_toolchain_proof {
                // Same order as publish_capabilities: capabilities, then preflight.
                worker.toolchain_preflight.write().await.invalidate();
            }
            drop(publication);
            assert!(
                pending.await.is_none(),
                "{case}: stale selection is refused"
            );
            assert_eq!(
                worker.used_slots(),
                3,
                "{case}: existing owner is untouched"
            );

            let independent = execution_request(if case == "node" {
                RequiredRuntime::Bun
            } else {
                RequiredRuntime::Node
            });
            assert!(
                worker
                    .reserve_slots_for_endpoint(
                        1,
                        &selected,
                        &ExecutionRequirements::new(&independent)
                    )
                    .await
                    .is_some(),
                "{case}: unrelated commands remain available"
            );
            worker.release_slots(1).await;
            worker.set_capabilities(available).await;
            if let Some(toolchain) = requirements.preflight_toolchain() {
                assert!(
                    worker
                        .reserve_slots_for_endpoint(1, &selected, &requirements)
                        .await
                        .is_none(),
                    "{case}: restored inventory still requires new concrete-toolchain proof"
                );
                assert_eq!(worker.used_slots(), 3);
                worker
                    .record_toolchain_preflight(toolchain.to_owned(), true, None)
                    .await;
            }
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &selected, &requirements)
                    .await
                    .is_some(),
                "{case}: fresh successful evidence restores admission"
            );
            assert_eq!(worker.used_slots(), 4);
        }
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_requires_exact_target_set_and_owner() {
        let _guard = rch_common::test_guard!();
        let worker = WorkerState::new(recovered_worker_config("target-proof", 8));
        worker
            .set_capabilities(WorkerCapabilities::mock_with_rust())
            .await;
        let selected = worker.endpoint_snapshot().await;
        let mut request = execution_request(RequiredRuntime::Rust);
        request.toolchain = Some(rch_common::ToolchainInfo::new("stable", None, ""));
        request.command = Some("cargo +nightly build --target wasm32-wasip1".into());
        let requirements = ExecutionRequirements::new(&request);
        let key = requirements.preflight_cache_key().unwrap();
        for (command, toolchain) in [
            ("cargo build", "nightly"),
            ("cargo +stable build --target wasm32-wasip1", "stable"),
            (
                "cargo +nightly build --target thumbv7em-none-eabi",
                "nightly",
            ),
        ] {
            let mut other_request = request.clone();
            other_request.command = Some(command.into());
            other_request.toolchain = Some(rch_common::ToolchainInfo::new(toolchain, None, ""));
            let other = ExecutionRequirements::new(&other_request);
            let other_key = other.preflight_cache_key().unwrap();
            assert_ne!(key, other_key);
            worker
                .record_toolchain_preflight(other_key.to_owned(), true, None)
                .await;
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &selected, &requirements)
                    .await
                    .is_none(),
                "{command}"
            );
            assert_eq!(worker.used_slots(), 0);
        }

        worker
            .record_toolchain_preflight(key.to_owned(), true, None)
            .await;
        assert!(
            worker
                .reserve_slots_for_endpoint(1, &selected, &requirements)
                .await
                .is_some()
        );
        assert_eq!(worker.used_slots(), 1);
        worker
            .record_toolchain_preflight(
                key.to_owned(),
                false,
                Some("missing_rustup_target:nightly:wasm32-wasip1".into()),
            )
            .await;
        assert!(
            worker
                .reserve_slots_for_endpoint(1, &selected, &requirements)
                .await
                .is_none()
        );
        assert_eq!(worker.used_slots(), 1, "existing owner is retained");

        worker
            .set_capabilities(WorkerCapabilities::mock_with_rust())
            .await;
        assert!(
            worker
                .reserve_slots_for_endpoint(1, &selected, &requirements)
                .await
                .is_none()
        );
        worker
            .record_toolchain_preflight(key.to_owned(), true, None)
            .await;
        assert!(
            worker
                .reserve_slots_for_endpoint(1, &selected, &requirements)
                .await
                .is_some()
        );
        assert_eq!(worker.used_slots(), 2);
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_requires_current_toolchain_preflight() {
        let _guard = rch_common::test_guard!();
        for case in ["missing", "expired", "failed", "transport-failed"] {
            let worker = WorkerState::new(recovered_worker_config("preflight-race", 8));
            worker
                .set_capabilities(WorkerCapabilities::mock_with_rust())
                .await;
            let mut request = execution_request(RequiredRuntime::Rust);
            request.toolchain = Some(rch_common::ToolchainInfo::new(
                "nightly",
                Some("2026-08-31".into()),
                "nightly-2026-08-31",
            ));
            let requirements = ExecutionRequirements::new(&request);
            let toolchain = requirements.preflight_toolchain().unwrap();
            worker
                .record_toolchain_preflight(toolchain.to_owned(), true, None)
                .await;
            let selected = worker.endpoint_snapshot().await;
            assert!(
                worker
                    .reserve_slots_for_endpoint(3, &selected, &requirements)
                    .await
                    .is_some()
            );

            let mut publication = worker.toolchain_preflight.write().await;
            let pending = worker.reserve_slots_for_endpoint(1, &selected, &requirements);
            tokio::pin!(pending);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            match case {
                "missing" => {
                    let verdict = publication.verdicts.remove(toolchain).unwrap();
                    publication
                        .verdicts
                        .insert("another-toolchain".into(), verdict);
                }
                "expired" => {
                    publication
                        .verdicts
                        .get_mut(toolchain)
                        .unwrap()
                        .verdict
                        .checked_at_unix_ms = current_unix_ms()
                        .saturating_sub(duration_millis_i64(TOOLCHAIN_PREFLIGHT_TTL) + 1000);
                }
                "failed" | "transport-failed" => {
                    let verdict = &mut publication.verdicts.get_mut(toolchain).unwrap().verdict;
                    verdict.usable = false;
                    verdict.reason = Some(if case == "failed" {
                        "toolchain_preflight_command_failed:1:wrapper refused".into()
                    } else {
                        "toolchain_preflight_connect_failed:fixture timeout".into()
                    });
                }
                _ => unreachable!(),
            }
            drop(publication);
            assert!(pending.await.is_none(), "{case}");
            assert_eq!(worker.used_slots(), 3, "{case}: no additional ownership");
            assert!(worker.has_runtime(RequiredRuntime::Rust).await);

            // No toolchain requirement means this cache cannot condemn a
            // command, and a later successful probe can restore the pinned one.
            assert!(
                worker
                    .reserve_slots_for_endpoint(
                        1,
                        &selected,
                        &ExecutionRequirements::new(&execution_request(RequiredRuntime::None)),
                    )
                    .await
                    .is_some()
            );
            worker.release_slots(1).await;
            worker
                .record_toolchain_preflight(toolchain.to_owned(), true, None)
                .await;
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &selected, &requirements)
                    .await
                    .is_some()
            );
            assert_eq!(worker.used_slots(), 4);
        }
    }

    #[tokio::test]
    async fn capability_refresh_revokes_toolchain_preflight_before_new_slot_admission() {
        for old_usable in [false, true] {
            let worker = WorkerState::new(recovered_worker_config("refreshed-toolchain", 8));
            let caps = WorkerCapabilities::mock_with_rust();
            worker.set_capabilities(caps.clone()).await;
            let mut request = execution_request(RequiredRuntime::Rust);
            request.toolchain = Some(rch_common::ToolchainInfo::new(
                "nightly",
                Some("2026-11-11".into()),
                "nightly-2026-11-11",
            ));
            let requirements = ExecutionRequirements::new(&request);
            let toolchain = requirements.preflight_toolchain().unwrap();
            worker
                .record_toolchain_preflight(
                    toolchain.into(),
                    old_usable,
                    (!old_usable)
                        .then(|| "toolchain_preflight_command_failed:1:not installed".into()),
                )
                .await;
            assert!(worker.reserve_slots(2).await);
            let selected = worker.endpoint_snapshot().await;
            let old_probe = worker.begin_toolchain_preflight(toolchain).await;
            let permission = worker.background_probe().await.unwrap();

            // Even an unchanged inventory is new evidence: it does not attest
            // that rustup's named Cargo/rustc entry points can execute.
            worker.set_capabilities(caps).await;
            assert!(worker.toolchain_preflight_status(toolchain).await.is_none());
            assert!(
                worker
                    .reserve_slots_for_endpoint(1, &selected, &requirements)
                    .await
                    .is_none(),
                "inventory alone cannot authorize a concrete toolchain"
            );
            assert!(
                !worker
                    .record_toolchain_preflight_before(
                        &old_probe,
                        old_usable,
                        None,
                        &permission,
                        tokio::time::Instant::now() + Duration::from_secs(1),
                    )
                    .await,
                "a pre-refresh completion cannot repopulate the cache"
            );
            assert_eq!(worker.used_slots(), 2, "existing ownership is retained");

            let fresh = worker.begin_toolchain_preflight(toolchain).await;
            assert!(
                worker
                    .record_toolchain_preflight_before(
                        &fresh,
                        true,
                        None,
                        &permission,
                        tokio::time::Instant::now() + Duration::from_secs(1),
                    )
                    .await
            );
            for _ in 0..3 {
                assert!(
                    worker
                        .reserve_slots_for_endpoint(1, &selected, &requirements)
                        .await
                        .is_some(),
                    "a fresh execution verdict must support repeated builds"
                );
                worker.release_slots(1).await;
            }
            assert_eq!(worker.used_slots(), 2);
        }
    }

    #[tokio::test]
    async fn reload_invalidation_fences_capability_probe_without_revoking_disk_or_slots() {
        use crate::disk_pressure::DiskHeadroomAdmission;

        let worker = WorkerState::new(recovered_worker_config("reload-toolchain", 8));
        let caps = WorkerCapabilities {
            build_disk_free_gb: Some(80.0),
            build_disk_total_gb: Some(100.0),
            ..WorkerCapabilities::mock_with_rust()
        };
        worker.set_capabilities(caps.clone()).await;
        worker
            .record_toolchain_preflight("stable".into(), false, Some("old failure".into()))
            .await;
        assert!(worker.reserve_slots(2).await);
        let disk = DiskHeadroomAdmission {
            requested_gib: 64,
            floor_gib: 0,
            warm_policy: None,
            capacity: worker.disk_capacity_observation().await,
        };
        let stale_inventory = worker.capability_probe_context().await;
        worker.invalidate_toolchain_preflight().await;
        assert!(worker.toolchain_preflight_status("stable").await.is_none());
        assert!(disk.check("reload-toolchain", 0).is_ok());
        assert_eq!(worker.used_slots(), 2);
        assert!(worker.background_network_allowed().await);
        worker
            .record_toolchain_preflight("stable".into(), true, None)
            .await;

        assert!(!worker.publish_capabilities(stale_inventory, caps).await);
        assert!(
            worker
                .toolchain_preflight_status("stable")
                .await
                .unwrap()
                .usable
        );
        assert!(disk.check("reload-toolchain", 0).is_ok());
        assert_eq!(worker.used_slots(), 2);
    }

    #[tokio::test]
    async fn replacement_worker_rejects_original_capability_and_toolchain_probe_tickets() {
        let pool = WorkerPool::new();
        let config = recovered_worker_config("replaced-toolchain", 8);
        pool.add_worker(config.clone()).await;
        let original = pool.get(&config.id).await.unwrap();
        let inventory = original.capability_probe_context().await;
        let attempt = original.begin_toolchain_preflight("stable").await;
        let original_permission = original.background_probe().await.unwrap();
        pool.remove_worker(&config.id).await;
        pool.add_worker(config.clone()).await;
        let replacement = pool.get(&config.id).await.unwrap();
        replacement
            .set_capabilities(WorkerCapabilities::mock_with_rust())
            .await;
        replacement
            .record_toolchain_preflight("stable".into(), false, Some("new failure".into()))
            .await;
        let permission = replacement.background_probe().await.unwrap();
        assert!(
            !replacement
                .publish_capabilities(inventory, WorkerCapabilities::mock_with_rust())
                .await,
            "identical coordinates do not make an old worker incarnation current"
        );
        for (worker, provenance) in [
            (original.as_ref(), &original_permission),
            (replacement.as_ref(), &permission),
        ] {
            assert!(
                !worker
                    .record_toolchain_preflight_before(
                        &attempt,
                        true,
                        None,
                        provenance,
                        tokio::time::Instant::now() + Duration::from_secs(1),
                    )
                    .await
            );
        }
        let verdict = replacement
            .toolchain_preflight_status("stable")
            .await
            .unwrap();
        assert!(!verdict.usable);
        assert_eq!(verdict.reason.as_deref(), Some("new failure"));
    }

    #[tokio::test]
    async fn endpoint_bound_reservation_retains_preflight_guard_until_accounting() {
        let _guard = rch_common::test_guard!();
        let worker = WorkerState::new(recovered_worker_config("preflight-publication", 8));
        worker
            .set_capabilities(WorkerCapabilities::mock_with_rust())
            .await;
        let mut request = execution_request(RequiredRuntime::Rust);
        request.toolchain = Some(rch_common::ToolchainInfo::new(
            "nightly",
            Some("2026-08-31".into()),
            "nightly-2026-08-31",
        ));
        let requirements = ExecutionRequirements::new(&request);
        let toolchain = requirements.preflight_toolchain().unwrap();
        worker
            .record_toolchain_preflight(toolchain.to_owned(), true, None)
            .await;
        let selected = worker.endpoint_snapshot().await;
        let pressure = worker.pressure_assessment.write().await;
        let pending = worker.reserve_slots_for_endpoint(1, &selected, &requirements);
        tokio::pin!(pending);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(worker.capabilities.try_write().is_err());
        assert!(worker.toolchain_preflight.try_write().is_err());

        let publication = worker.record_toolchain_preflight(
            toolchain.to_owned(),
            false,
            Some("toolchain_preflight_command_failed:1:wrapper refused".into()),
        );
        tokio::pin!(publication);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(worker.used_slots(), 0);
        drop(pressure);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), pending)
                .await
                .expect("positive admission precedes waiting publication")
                .is_some()
        );
        tokio::time::timeout(Duration::from_secs(1), publication)
            .await
            .expect("preflight publication resumes after accounting");
        assert!(
            worker
                .reserve_slots_for_endpoint(1, &selected, &requirements)
                .await
                .is_none()
        );
        assert_eq!(worker.used_slots(), 1, "existing ownership is preserved");
    }

    #[tokio::test]
    async fn recovered_worker_requires_new_toolchain_evidence_without_losing_slots() {
        for transition in [
            "disable-enable",
            "transport-failure",
            "shared-transport-failure",
        ] {
            for old_usable in [false, true] {
                let worker = WorkerState::new(recovered_worker_config("preflight-recovery", 8));
                worker
                    .set_capabilities(WorkerCapabilities::mock_with_rust())
                    .await;
                let mut request = execution_request(RequiredRuntime::Rust);
                request.toolchain = Some(rch_common::ToolchainInfo::new(
                    "nightly",
                    Some("2026-08-31".into()),
                    "nightly-2026-08-31",
                ));
                let requirements = ExecutionRequirements::new(&request);
                let toolchain = requirements.preflight_toolchain().unwrap();
                worker
                    .record_toolchain_preflight(
                        toolchain.to_owned(),
                        old_usable,
                        (!old_usable)
                            .then(|| "toolchain_preflight_command_failed:1:old failure".into()),
                    )
                    .await;
                assert!(worker.reserve_slots(3).await);
                let selected = worker.endpoint_snapshot().await;
                let original = worker.background_probe().await.unwrap();
                let heartbeat = Duration::from_secs(30);
                let circuit = CircuitBreakerConfig {
                    failure_threshold: 1,
                    ..Default::default()
                };
                match transition {
                    "disable-enable" => {
                        worker.disable(Some("maintenance".into())).await;
                        worker.enable().await;
                    }
                    "transport-failure" => {
                        worker
                            .record_transport_result(false, heartbeat, &circuit)
                            .await;
                    }
                    "shared-transport-failure" => {
                        // Historical recovery revokes the shared endpoint
                        // without changing this worker's local watch revision.
                        worker
                            .transport()
                            .record_result(false, heartbeat, &circuit)
                            .await;
                        assert_eq!(*original.changes.borrow(), original.revision);
                    }
                    _ => unreachable!(),
                }
                assert!(!original.is_current(), "{transition}, usable={old_usable}");
                assert!(!worker.background_network_allowed().await);
                worker
                    .record_transport_result(true, heartbeat, &circuit)
                    .await;
                assert!(worker.background_network_allowed().await);
                assert!(worker.lock_current_endpoint(&selected).await.is_some());
                assert!(worker.has_runtime(RequiredRuntime::Rust).await);
                assert!(worker.toolchain_preflight_status(toolchain).await.is_none());
                assert!(
                    worker
                        .reserve_slots_for_endpoint(1, &selected, &requirements)
                        .await
                        .is_none(),
                    "{transition}, usable={old_usable}: recovery cannot revive old evidence"
                );
                assert_eq!(worker.used_slots(), 3, "existing ownership is preserved");

                // Transport is healthy and unrelated work is eligible, but the
                // pinned toolchain must publish new evidence before admission.
                assert!(worker.reserve_slots(1).await);
                worker.release_slots(1).await;
                let fresh = worker.background_probe().await.unwrap();
                let attempt = worker.begin_toolchain_preflight(toolchain).await;
                assert!(
                    worker
                        .record_toolchain_preflight_before(
                            &attempt,
                            true,
                            None,
                            &fresh,
                            tokio::time::Instant::now() + Duration::from_secs(1),
                        )
                        .await
                );
                assert!(
                    worker
                        .reserve_slots_for_endpoint(1, &selected, &requirements)
                        .await
                        .is_some()
                );
                assert_eq!(worker.used_slots(), 4);
                assert_eq!(worker.toolchain_preflight.read().await.verdicts.len(), 1);
            }
        }
    }

    #[tokio::test]
    async fn critical_pressure_after_selection_cannot_spend_remaining_slots() {
        let worker = WorkerState::new(recovered_worker_config("pressure-race", 8));
        let caps = WorkerCapabilities {
            disk_free_gb: Some(30.0),
            disk_total_gb: Some(900.0),
            build_disk_free_gb: Some(30.0),
            build_disk_total_gb: Some(900.0),
            ..Default::default()
        };
        worker.set_capabilities(caps.clone()).await;
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::Warning
        );
        assert!(worker.reserve_slots(1).await);
        let selected = worker.endpoint_snapshot().await;

        // The endpoint and absolute slot capacity are unchanged, but an
        // operator's unconditional ratio rule makes this worker Critical after
        // selection. Admission must recheck that verdict before its CAS.
        let strict = DiskPressurePolicyConfig::from_selection(&rch_common::SelectionConfig {
            disk_critical_ratio_cap_gb: None,
            ..Default::default()
        });
        worker
            .set_pressure_assessment(crate::disk_pressure::evaluate_pressure_policy(
                &caps, None, &strict,
            ))
            .await;
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::Critical
        );
        assert_eq!(worker.available_slots().await, 1);
        assert!(!worker.reserve_slots(1).await);
        assert!(
            worker
                .reserve_slots_for_endpoint(
                    1,
                    &selected,
                    &ExecutionRequirements::new(&execution_request(RequiredRuntime::None)),
                )
                .await
                .is_none()
        );
        assert_eq!(
            worker.used_slots(),
            1,
            "the existing owner keeps its reservation"
        );

        // Re-evaluating recovery permits new work without resetting usage.
        worker.set_capabilities(caps).await;
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::Warning
        );
        assert!(
            worker
                .reserve_slots_for_endpoint(
                    1,
                    &selected,
                    &ExecutionRequirements::new(&execution_request(RequiredRuntime::None)),
                )
                .await
                .is_some()
        );
        assert_eq!(worker.used_slots(), 2);
        assert!(!worker.reserve_slots(1).await);
        worker.release_slots(2).await;
    }

    #[tokio::test]
    async fn offline_worker_racing_registration_cannot_revoke_the_healthy_winner() {
        let pool = WorkerPool::new().with_connection_monitoring();
        let ssh_pool = Arc::new(rch_common::SshPool::new(rch_common::SshOptions {
            connect_timeout: Duration::ZERO,
            ..Default::default()
        }));
        pool.attach_ssh_pool(ssh_pool.clone()).await;
        let config = recovered_worker_config("concurrent-registration", 4);

        // Suspend one actual add after it has observed the ID absent and
        // constructed a candidate. Another add can then publish first.
        let registrations = pool.ssh_pools.write().await;
        let late_registration = pool.add_worker(config.clone());
        tokio::pin!(late_registration);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(late_registration.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(registrations);
        tokio::time::timeout(Duration::from_secs(1), pool.add_worker(config.clone()))
            .await
            .expect("another registration can acquire the shared pool lock and win");

        let winner = pool.get(&config.id).await.unwrap();
        winner
            .record_transport_result(
                true,
                Duration::from_secs(30),
                &CircuitBreakerConfig::default(),
            )
            .await;
        assert!(winner.background_network_allowed().await);
        late_registration.await;
        assert!(Arc::ptr_eq(&winner, &pool.get(&config.id).await.unwrap()));
        assert!(winner.background_network_allowed().await);
        assert_eq!(winner.ssh_pools.read().await.len(), 1);

        // A zero connection budget refuses before any SSH process or socket.
        // Reaching that refusal proves the losing candidate did not revoke
        // the already-healthy winner's shared worker-ID pool admission.
        let error = ssh_pool
            .get_or_connect(&config)
            .await
            .err()
            .expect("the zero connection budget must refuse without dialing");
        assert!(
            format!("{error:#}").contains("SSH connection timed out before spawn"),
            "the healthy winner lost pooled admission: {error:#}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn offline_worker_retired_endpoint_rejects_late_build_reservations() {
        let pool = WorkerPool::new();
        let config = recovered_worker_config("removed-worker", 4);
        pool.add_worker(config.clone()).await;
        let retired = pool.get(&config.id).await.unwrap();
        let old_probe = retired.background_probe().await.unwrap();
        assert!(pool.remove_worker(&config.id).await);
        assert!(!old_probe.is_current());
        assert!(!retired.reserve_slots(1).await);
        assert_eq!(retired.used_slots(), 0);

        pool.add_worker(config.clone()).await;
        let replacement = pool.get(&config.id).await.unwrap();
        assert!(replacement.reserve_slots(1).await);
        assert!(!retired.reserve_slots(1).await);
        replacement.release_slots(1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn offline_worker_owned_recovery_uses_only_matching_transport_evidence() {
        let config = recovered_worker_config("owned-recovery", 4);
        let pool = WorkerPool::new();
        pool.add_worker(config.clone()).await;
        let worker = pool.get(&config.id).await.unwrap();
        worker
            .record_transport_result(
                true,
                Duration::from_secs(30),
                &CircuitBreakerConfig::default(),
            )
            .await;
        worker.require_connection_probe();
        worker.open_circuit().await;
        worker
            .enter_bypass(BypassFailureClass::DiskInodePressure)
            .await;
        assert!(!worker.background_network_allowed().await);
        // Admission/readiness and storage/circuit quarantine cannot prohibit
        // recovery of a process group that this worker already owns.
        let mut permit = pool
            .owned_recovery_admission(&config)
            .await
            .expect("non-transport quarantine blocked authenticated owned recovery");
        let operation = permit.run(std::future::pending::<()>());
        tokio::pin!(operation);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(operation.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let circuit = CircuitBreakerConfig {
            failure_threshold: 1,
            ..Default::default()
        };
        worker
            .record_transport_result(false, Duration::from_secs(30), &circuit)
            .await;
        assert!(
            operation.await.is_none(),
            "new outage must revoke in-flight recovery"
        );
        assert!(pool.owned_recovery_admission(&config).await.is_none());

        let historical = WorkerConfig {
            host: "old-owned.example".into(),
            ..config.clone()
        };
        assert!(pool.owned_recovery_admission(&historical).await.is_some());
        worker
            .record_transport_result(true, Duration::from_secs(30), &circuit)
            .await;
        assert!(pool.owned_recovery_admission(&config).await.is_some());
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        assert_eq!(worker.circuit_state().await, Some(CircuitState::Open));
    }

    fn historical_transport_policy() -> CircuitBreakerConfig {
        CircuitBreakerConfig {
            failure_threshold: 3,
            open_cooldown_secs: 900,
            ..Default::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn historical_recovery_deadline_fences_queued_admission_and_allows_fresh_retry() {
        for lateness in [Duration::ZERO, Duration::from_millis(1)] {
            let pool = WorkerPool::new();
            let endpoint = recovered_worker_config("historical-caller-deadline", 8);
            let mut permit = pool.owned_recovery_admission(&endpoint).await.unwrap();
            let transport = pool.endpoint_transports.get(&endpoint);
            let blocked = transport.state.lock().await;
            let attempted = AtomicBool::new(false);
            let executed = AtomicBool::new(false);
            let allowance = Duration::from_secs(2);
            let deadline = tokio::time::Instant::now() + allowance;
            let operation = permit.run_with_probe_before(
                async {
                    executed.store(true, Ordering::SeqCst);
                    7
                },
                async {
                    attempted.store(true, Ordering::SeqCst);
                    true
                },
                Some(deadline),
            );
            tokio::pin!(operation);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(operation.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            tokio::time::advance(allowance + lateness).await;
            drop(blocked);
            assert!(operation.await.is_none());
            assert!(!attempted.load(Ordering::SeqCst));
            assert!(!executed.load(Ordering::SeqCst));
            let state = transport.state.lock().await;
            assert!(state.next_probe.is_none());
            assert!(state.positive_evidence.is_none());
            assert_eq!(state.failures, 0);
            drop(state);
            let mut fresh = pool.owned_recovery_admission(&endpoint).await.unwrap();
            assert_eq!(
                fresh.run_with_probe(async { 9 }, async { true }).await,
                Some(9)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn historical_recovery_deadline_stops_a_ready_pending_operation() {
        for lateness in [Duration::ZERO, Duration::from_millis(1)] {
            let pool = WorkerPool::new();
            let endpoint = recovered_worker_config("historical-pending-operation", 8);
            let mut permit = pool.owned_recovery_admission(&endpoint).await.unwrap();
            let (release, pending) = tokio::sync::oneshot::channel::<()>();
            let started = AtomicBool::new(false);
            let executed = AtomicBool::new(false);
            let allowance = Duration::from_secs(2);
            let operation = permit.run_with_probe_before(
                async {
                    started.store(true, Ordering::SeqCst);
                    let _ = pending.await;
                    executed.store(true, Ordering::SeqCst);
                    7
                },
                async { true },
                Some(tokio::time::Instant::now() + allowance),
            );
            tokio::pin!(operation);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(operation.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            assert!(started.load(Ordering::SeqCst));
            tokio::time::advance(allowance + lateness).await;
            release.send(()).unwrap();
            assert!(operation.await.is_none());
            assert!(!executed.load(Ordering::SeqCst));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn historical_probe_publication_cannot_refresh_after_queued_state_lock_expires() {
        for connected in [false, true] {
            for lateness in [Duration::ZERO, Duration::from_millis(1)] {
                let transport = EndpointTransport::new();
                let network = transport.revision_guard();
                let blocked = transport.state.lock().await;
                let circuit = CircuitBreakerConfig::default();
                let budget = Duration::from_secs(2);
                let publication = transport.record_probe_result_until(
                    &network,
                    connected,
                    Duration::from_secs(30),
                    &circuit,
                    tokio::time::Instant::now() + budget,
                );
                tokio::pin!(publication);
                std::future::poll_fn(|cx| {
                    assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                tokio::time::advance(budget + lateness).await;
                drop(blocked);
                assert!(publication.await.is_none());
                let state = transport.state.lock().await;
                assert!(state.positive_evidence.is_none());
                assert_eq!(state.failures, 0);
                assert!(!state.down);
                assert!(network.is_current());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn historical_probe_publication_preserves_the_observed_proof_age() {
        let transport = EndpointTransport::new();
        let network = transport.revision_guard();
        let circuit = CircuitBreakerConfig::default();
        let mut blocked = transport.state.lock().await;
        blocked.down = true;
        blocked.failures = 3;
        let observed_at = tokio::time::Instant::now();
        let publication = transport.record_probe_result_until(
            &network,
            true,
            Duration::from_secs(30),
            &circuit,
            observed_at + Duration::from_secs(120),
        );
        tokio::pin!(publication);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::advance(Duration::from_secs(20)).await;
        drop(blocked);
        assert_eq!(publication.await, Some((true, false)));
        let state = transport.state.lock().await;
        let proof = state.positive_evidence.unwrap();
        assert_eq!(proof.started_at, observed_at);
        assert_eq!(proof.remaining(), Duration::from_secs(10));
        assert_eq!(state.failures, 0);
        assert!(state.connected);
        assert!(!state.down);
        assert_eq!(
            state.next_probe.unwrap().remaining(),
            Duration::from_secs(10),
            "the next probe retains the observation's original due time"
        );
        drop(state);
        tokio::time::advance(Duration::from_secs(10)).await;
        let state = transport.state.lock().await;
        assert!(state.positive_evidence.unwrap().remaining().is_zero());
        assert!(state.next_probe.unwrap().remaining().is_zero());
        drop(state);
        assert!(transport.historical_recovery_eligible().await);
        assert!(network.is_current());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_historical_proof_is_refused_even_with_caller_budget_remaining() {
        for delay in [Duration::from_secs(30), Duration::from_secs(31)] {
            let transport = EndpointTransport::new();
            let network = transport.revision_guard();
            let circuit = CircuitBreakerConfig::default();
            let mut blocked = transport.state.lock().await;
            blocked.down = true;
            blocked.failures = 3;
            blocked.next_probe = Some(TransportProbeDeadline::new(Duration::from_secs(120)));
            let observed_at = tokio::time::Instant::now();
            let publication = transport.record_probe_result_until(
                &network,
                true,
                Duration::from_secs(30),
                &circuit,
                observed_at + Duration::from_secs(120),
            );
            tokio::pin!(publication);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            tokio::time::advance(delay).await;
            drop(blocked);
            assert!(publication.await.is_none());
            let state = transport.state.lock().await;
            assert_eq!(state.failures, 3);
            assert!(state.down);
            assert!(!state.connected);
            assert!(state.positive_evidence.is_none());
            assert_eq!(
                state.next_probe.unwrap().remaining(),
                Duration::from_secs(120) - delay
            );
            assert!(network.is_current());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn historical_endpoint_probe_threshold_and_scans_share_one_clock() {
        let circuit = historical_transport_policy();
        let heartbeat = Duration::from_secs(30);
        let pool = WorkerPool::new().with_recovery_transport_policy(
            circuit.clone(),
            heartbeat,
            Duration::from_secs(10),
        );
        let endpoint = recovered_worker_config("historical-threshold", 16);
        let attempts = AtomicUsize::new(0);

        for failure in 1..=5 {
            // Repeated speculative scans and abandoned permits consume no
            // probe and do not push the shared deadline into the future.
            for _ in 0..16 {
                assert!(pool.owned_recovery_admission(&endpoint).await.is_some());
            }
            let mut admitted = pool.owned_recovery_admission(&endpoint).await.unwrap();
            assert!(
                admitted
                    .run_with_probe(
                        async { panic!("a failed preflight cannot poll owned recovery") },
                        async {
                            attempts.fetch_add(1, Ordering::SeqCst);
                            false
                        },
                    )
                    .await
                    .is_none()
            );
            assert_eq!(attempts.load(Ordering::SeqCst), failure);
            let delay = if failure < 3 {
                heartbeat
            } else {
                Duration::from_secs(900)
            };
            for _ in 0..16 {
                assert!(pool.owned_recovery_admission(&endpoint).await.is_none());
            }
            tokio::time::advance(delay - Duration::from_secs(1)).await;
            assert!(pool.owned_recovery_admission(&endpoint).await.is_none());
            tokio::time::advance(Duration::from_secs(1)).await;
        }

        // An unrelated lookup after the outage deadline has expired must not
        // prune this down endpoint and reset its consecutive-failure history.
        assert!(
            pool.owned_recovery_admission(&recovered_worker_config("other", 4))
                .await
                .is_some()
        );
        let state = pool.endpoint_transports.get(&endpoint);
        assert_eq!(state.state.lock().await.failures, 5);
        assert!(state.state.lock().await.down);

        let mut recovered = pool.owned_recovery_admission(&endpoint).await.unwrap();
        assert_eq!(
            recovered.run_with_probe(async { 7 }, async { true }).await,
            Some(7)
        );
        // Positive evidence is shared, so several owners can finish at the
        // producer cadence rather than one owner per heartbeat interval.
        for owner in 0..16 {
            let mut admitted = pool.owned_recovery_admission(&endpoint).await.unwrap();
            assert_eq!(
                admitted
                    .run_with_probe(async { owner }, async {
                        panic!("fresh evidence should be reused")
                    },)
                    .await,
                Some(owner)
            );
        }
        assert_eq!(state.state.lock().await.failures, 0);
        assert!(!state.state.lock().await.down);
        tokio::time::advance(heartbeat).await;
        let mut stale = pool.owned_recovery_admission(&endpoint).await.unwrap();
        assert!(
            stale
                .run_with_probe(
                    async { panic!("expired positive evidence cannot bypass a failed probe") },
                    async { false },
                )
                .await
                .is_none()
        );
        assert_eq!(state.state.lock().await.failures, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn historical_endpoint_cancelled_probe_keeps_deadline_and_shared_flight() {
        let heartbeat = Duration::from_secs(30);
        let pool = WorkerPool::new().with_recovery_transport_policy(
            historical_transport_policy(),
            heartbeat,
            Duration::from_secs(10),
        );
        let endpoint = recovered_worker_config("historical-cancelled-probe", 4);
        let mut first = pool.owned_recovery_admission(&endpoint).await.unwrap();
        let mut queued = pool.owned_recovery_admission(&endpoint).await.unwrap();
        let attempts = AtomicUsize::new(0);
        {
            let pending = first.run_with_probe(
                async { panic!("unfinished preflight cannot poll the recovery") },
                async {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    std::future::pending().await
                },
            );
            tokio::pin!(pending);
            std::future::poll_fn(|context| {
                assert!(std::future::Future::poll(pending.as_mut(), context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            assert!(pool.owned_recovery_admission(&endpoint).await.is_none());
            assert!(
                queued
                    .run_with_probe(async { panic!("competing recovery was polled") }, async {
                        panic!("competing preflight was polled")
                    },)
                    .await
                    .is_none()
            );

            // Reintroducing A cannot create a second health-probe mutex.
            pool.add_worker(endpoint.clone()).await;
            let worker = pool.get(&endpoint.id).await.unwrap();
            assert!(
                worker
                    .health_probe_permit(heartbeat, &historical_transport_policy())
                    .await
                    .is_none()
            );
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        pool.remove_worker(&endpoint.id).await;
        assert!(pool.owned_recovery_admission(&endpoint).await.is_none());
        tokio::time::advance(heartbeat - Duration::from_secs(1)).await;
        assert!(pool.owned_recovery_admission(&endpoint).await.is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(pool.owned_recovery_admission(&endpoint).await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn historical_endpoint_probe_release_wakes_reintroduced_health_without_resetting_deadline()
     {
        let heartbeat = Duration::from_secs(30);
        let circuit = historical_transport_policy();
        for down in [false, true] {
            for completed in [false, true] {
                let pool = WorkerPool::new()
                    .with_connection_monitoring()
                    .with_recovery_transport_policy(
                        circuit.clone(),
                        heartbeat,
                        Duration::from_secs(10),
                    );
                let endpoint = recovered_worker_config("historical-probe-return", 8);
                if down {
                    for _ in 0..circuit.failure_threshold {
                        pool.record_owned_recovery_transport_result(&endpoint, false)
                            .await;
                    }
                    tokio::time::advance(Duration::from_secs(900)).await;
                }
                let mut admitted = pool.owned_recovery_admission(&endpoint).await.unwrap();
                let mut changes;
                let worker;
                {
                    let (complete, result) = tokio::sync::oneshot::channel();
                    let pending =
                        admitted.run_with_probe(async { 7 }, async { result.await.unwrap() });
                    tokio::pin!(pending);
                    std::future::poll_fn(|context| {
                        assert!(std::future::Future::poll(pending.as_mut(), context).is_pending());
                        std::task::Poll::Ready(())
                    })
                    .await;

                    // Health sees the new current A, but its shared flight is
                    // busy and the monitor may choose the 900-second fallback.
                    pool.add_worker(endpoint.clone()).await;
                    pool.restore_recovered_slots(&endpoint.id, 3).await.unwrap();
                    worker = pool.get(&endpoint.id).await.unwrap();
                    assert!(worker.next_health_probe_in().await.is_none());
                    changes = pool.subscribe_endpoint_changes();
                    tokio::time::advance(Duration::from_secs(5)).await;
                    assert!(!changes.has_changed().unwrap());
                    if completed {
                        complete.send(true).unwrap();
                        assert_eq!(pending.await, Some(7));
                    }
                    // Otherwise dropping the actual probe future exercises
                    // the same release path as administrative cancellation.
                }
                assert!(
                    changes.has_changed().unwrap(),
                    "probe completion/cancellation must wake current health"
                );
                changes.changed().await.unwrap();
                let remaining = if down && completed {
                    heartbeat
                } else if down {
                    Duration::from_secs(895)
                } else {
                    Duration::from_secs(25)
                };
                assert_eq!(worker.next_health_probe_in().await, Some(remaining));
                assert!(!worker.background_network_allowed().await);
                assert_eq!(worker.used_slots(), 3);
                tokio::time::advance(remaining).await;
                assert!(
                    worker
                        .health_probe_permit(heartbeat, &circuit)
                        .await
                        .is_some()
                );
                assert_eq!(worker.used_slots(), 3);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn historical_endpoint_operation_lane_leaves_health_free_and_revocable() {
        let heartbeat = Duration::from_secs(30);
        let circuit = CircuitBreakerConfig {
            failure_threshold: 1,
            ..historical_transport_policy()
        };
        let pool = WorkerPool::new()
            .with_connection_monitoring()
            .with_recovery_transport_policy(circuit.clone(), heartbeat, Duration::from_secs(10));
        let endpoint = recovered_worker_config("historical-active-recovery", 8);
        pool.record_owned_recovery_transport_result(&endpoint, true)
            .await;
        let mut first = pool.owned_recovery_admission(&endpoint).await.unwrap();
        let mut queued = pool.owned_recovery_admission(&endpoint).await.unwrap();
        let pending = first.run_with_probe(std::future::pending::<()>(), async {
            panic!("recent positive evidence should need no probe")
        });
        tokio::pin!(pending);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(pending.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(
            queued
                .run_with_probe(
                    async { panic!("lease and cancellation must not overlap this endpoint") },
                    async { panic!("a competing operation cannot launch a probe") },
                )
                .await
                .is_none()
        );

        pool.add_worker(endpoint.clone()).await;
        pool.restore_recovered_slots(&endpoint.id, 3).await.unwrap();
        let current = pool.get(&endpoint.id).await.unwrap();
        let probe = current
            .health_probe_permit(heartbeat, &circuit)
            .await
            .expect("owned work must not hold the health probe lane");
        assert_eq!(
            current
                .record_health_transport_result(&probe, false, heartbeat, &circuit)
                .await,
            Some((false, true))
        );
        assert!(
            pending.await.is_none(),
            "current health revokes historical recovery"
        );
        assert_eq!(current.used_slots(), 3);
        assert!(pool.owned_recovery_admission(&endpoint).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn historical_endpoint_failure_revokes_reintroduced_background_without_rejoining_it() {
        let heartbeat = Duration::from_secs(30);
        let circuit = CircuitBreakerConfig {
            failure_threshold: 1,
            ..historical_transport_policy()
        };
        let pool = WorkerPool::new()
            .with_connection_monitoring()
            .with_recovery_transport_policy(circuit.clone(), heartbeat, Duration::from_secs(10));
        let endpoint = recovered_worker_config("historical-background", 8);
        pool.add_worker(endpoint.clone()).await;
        let worker = pool.get(&endpoint.id).await.unwrap();
        worker
            .record_transport_result(true, heartbeat, &circuit)
            .await;
        assert!(worker.reserve_slots(3).await);
        let mut background = worker.background_probe().await.unwrap();
        let pending = background.run(std::future::pending::<()>());
        tokio::pin!(pending);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(pending.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;

        // This is the same governor publication a historical probe performs
        // if A returns to inventory while its SSH command is in flight.
        pool.record_owned_recovery_transport_result(&endpoint, false)
            .await;
        assert!(pending.await.is_none());
        assert!(!worker.background_network_allowed().await);
        assert!(!worker.reserve_slots(1).await);
        assert!(pool.healthy_workers().await.is_empty());
        pool.record_owned_recovery_transport_result(&endpoint, true)
            .await;
        assert!(
            !worker.background_network_allowed().await,
            "a historical echo is not current scheduling health"
        );
        assert!(!worker.reserve_slots(1).await);
        assert_eq!(worker.used_slots(), 3);
        worker
            .record_transport_result(true, heartbeat, &circuit)
            .await;
        assert!(worker.background_network_allowed().await);
        assert_eq!(worker.used_slots(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn historical_endpoint_late_publication_cannot_overwrite_enable_reset() {
        let transport = Arc::new(EndpointTransport::new());
        let network = transport.revision_guard();
        let circuit = historical_transport_policy();
        let state = transport.state.lock().await;
        let reset = transport.reset();
        tokio::pin!(reset);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(reset.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let publication =
            transport.record_probe_result(&network, true, Duration::from_secs(30), &circuit);
        tokio::pin!(publication);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(publication.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(state);
        reset.await;
        assert!(
            publication.await.is_none(),
            "the queued pre-enable result has lost its epoch"
        );
        let state = transport.state.lock().await;
        assert!(!state.connected);
        assert!(state.positive_evidence.is_none());
        assert!(state.next_probe.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn historical_endpoint_enable_and_late_health_preserve_other_endpoint_clock() {
        let heartbeat = Duration::from_secs(30);
        let circuit = CircuitBreakerConfig {
            failure_threshold: 1,
            ..historical_transport_policy()
        };
        let pool = WorkerPool::new().with_recovery_transport_policy(
            circuit.clone(),
            heartbeat,
            Duration::from_secs(10),
        );
        let original = recovered_worker_config("historical-enable", 8);
        pool.add_worker(original.clone()).await;
        let worker = pool.get(&original.id).await.unwrap();
        assert!(worker.reserve_slots(3).await);
        let old_probe = worker
            .health_probe_permit(heartbeat, &circuit)
            .await
            .unwrap();
        worker
            .record_transport_result(false, heartbeat, &circuit)
            .await;
        let mut replacement = original.clone();
        replacement.host = "replacement.example".into();
        pool.add_worker(replacement).await;
        worker.enable().await;
        assert!(
            worker
                .record_health_transport_result(&old_probe, true, heartbeat, &circuit)
                .await
                .is_none()
        );
        assert!(!worker.background_network_allowed().await);
        assert!(pool.owned_recovery_admission(&original).await.is_none());
        assert_eq!(worker.used_slots(), 3);
        drop(old_probe);
        tokio::time::advance(Duration::from_secs(899)).await;
        pool.add_worker(original.clone()).await;
        assert!(worker.transport_is_down().await);
        assert_eq!(
            worker.next_health_probe_in().await,
            Some(Duration::from_secs(1))
        );
        assert!(pool.owned_recovery_admission(&original).await.is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            worker
                .health_probe_permit(heartbeat, &circuit)
                .await
                .is_some()
        );
        assert_eq!(worker.used_slots(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn historical_endpoint_startup_unknown_current_waits_for_health_evidence() {
        let pool = WorkerPool::new().with_connection_monitoring();
        let endpoint = recovered_worker_config("historical-startup", 4);
        pool.add_worker(endpoint.clone()).await;
        pool.restore_recovered_slots(&endpoint.id, 3).await.unwrap();
        let worker = pool.get(&endpoint.id).await.unwrap();
        assert!(pool.owned_recovery_admission(&endpoint).await.is_none());
        let circuit = CircuitBreakerConfig::default();
        let probe = worker
            .health_probe_permit(Duration::from_secs(30), &circuit)
            .await
            .unwrap();
        assert!(pool.owned_recovery_admission(&endpoint).await.is_none());
        worker
            .record_health_transport_result(&probe, true, Duration::from_secs(30), &circuit)
            .await
            .unwrap();
        let mut owned = pool.owned_recovery_admission(&endpoint).await.unwrap();
        assert_eq!(
            owned
                .run_with_probe(async { 7 }, async {
                    panic!("current health already proved transport")
                })
                .await,
            Some(7)
        );
        assert_eq!(worker.used_slots(), 3);
    }

    const OUTAGE_HEARTBEAT: Duration = Duration::from_secs(30);

    fn outage_circuit() -> CircuitBreakerConfig {
        CircuitBreakerConfig {
            failure_threshold: 1,
            ..Default::default()
        }
    }

    async fn outage_pool<const N: usize>(names: [&str; N]) -> [Arc<WorkerState>; N] {
        let pool = WorkerPool::new();
        for name in names {
            pool.add_worker(recovered_worker_config(name, 4)).await;
        }
        let mut workers = Vec::new();
        for name in names {
            workers.push(pool.get(&WorkerId::new(name)).await.unwrap());
        }
        workers.try_into().unwrap()
    }

    /// Publish a health probe that is due, as the monitor does. Returns how
    /// many other endpoints it made due.
    async fn publish_due_probe(worker: &WorkerState, connected: bool) -> usize {
        let permit = start_due_probe(worker).await;
        publish_probe(worker, &permit, connected).await
    }

    async fn start_due_probe(worker: &WorkerState) -> HealthProbePermit {
        worker
            .health_probe_permit(OUTAGE_HEARTBEAT, &outage_circuit())
            .await
            .expect("the probe must be due")
    }

    async fn publish_probe(
        worker: &WorkerState,
        permit: &HealthProbePermit,
        connected: bool,
    ) -> usize {
        worker
            .record_health_transport_result(permit, connected, OUTAGE_HEARTBEAT, &outage_circuit())
            .await
            .unwrap();
        worker.grant_early_probes_after_recovery(permit).await
    }

    async fn make_probe_due(worker: &WorkerState) {
        worker.transport().state.lock().await.next_probe = None;
    }

    #[tokio::test(start_paused = true)]
    async fn early_probe_is_granted_once_and_only_to_endpoints_lost_together() {
        let interval = outage_circuit().recovery_probe_interval();
        let [earlier, first, second, third, later] =
            outage_pool(["earlier", "first", "second", "third", "later"]).await;

        assert_eq!(publish_due_probe(&earlier, false).await, 0);
        tokio::time::advance(SHARED_OUTAGE_WINDOW + Duration::from_secs(1)).await;
        assert_eq!(publish_due_probe(&first, false).await, 0);
        assert_eq!(publish_due_probe(&second, false).await, 0);
        tokio::time::advance(SHARED_OUTAGE_WINDOW).await;
        assert_eq!(publish_due_probe(&third, false).await, 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(publish_due_probe(&later, false).await, 0);
        tokio::time::advance(Duration::from_secs(8)).await;

        make_probe_due(&first).await;
        assert_eq!(publish_due_probe(&first, true).await, 2);
        assert_eq!(second.next_health_probe_in().await, Some(Duration::ZERO));
        assert_eq!(third.next_health_probe_in().await, Some(Duration::ZERO));
        // Lost one second more than the window before and after `first`.
        assert_eq!(
            earlier.next_health_probe_in().await,
            Some(interval - Duration::from_secs(130))
        );
        assert_eq!(
            later.next_health_probe_in().await,
            Some(interval - Duration::from_secs(8))
        );

        // A host that is really offline goes back to the full interval, also
        // when another endpoint of the same outage connects after that.
        assert_eq!(publish_due_probe(&second, false).await, 0);
        assert_eq!(second.next_health_probe_in().await, Some(interval));
        assert_eq!(
            publish_due_probe(&third, true).await,
            1,
            "only `later` was lost within the window of `third` and had no early probe"
        );
        assert_eq!(second.next_health_probe_in().await, Some(interval));
        assert_eq!(later.next_health_probe_in().await, Some(Duration::ZERO));

        // An ordinary heartbeat is not a recovery.
        tokio::time::advance(OUTAGE_HEARTBEAT).await;
        assert_eq!(publish_due_probe(&first, true).await, 0);
        assert_eq!(
            second.next_health_probe_in().await,
            Some(interval - OUTAGE_HEARTBEAT)
        );

        // The next outage gets its own early probe.
        make_probe_due(&second).await;
        assert_eq!(publish_due_probe(&second, true).await, 0);
        tokio::time::advance(OUTAGE_HEARTBEAT).await;
        assert_eq!(publish_due_probe(&second, false).await, 0);
        assert_eq!(publish_due_probe(&first, false).await, 0);
        make_probe_due(&first).await;
        assert_eq!(publish_due_probe(&first, true).await, 1);
        assert_eq!(second.next_health_probe_in().await, Some(Duration::ZERO));
    }

    #[tokio::test(start_paused = true)]
    async fn simultaneous_recoveries_grant_one_early_probe_and_spare_a_running_one() {
        let circuit = outage_circuit();
        let [left, right, waiting, probing] =
            outage_pool(["left", "right", "waiting", "probing"]).await;
        for worker in [&left, &right, &waiting, &probing] {
            assert_eq!(publish_due_probe(worker, false).await, 0);
        }
        tokio::time::advance(Duration::from_secs(120)).await;
        make_probe_due(&probing).await;
        let running = start_due_probe(&probing).await;

        // Both probes run at the same time, so neither endpoint is idle when
        // the other one connects.
        make_probe_due(&left).await;
        make_probe_due(&right).await;
        let left_probe = start_due_probe(&left).await;
        let right_probe = start_due_probe(&right).await;
        let (from_left, from_right) = tokio::join!(
            publish_probe(&left, &left_probe, true),
            publish_probe(&right, &right_probe, true)
        );
        drop((left_probe, right_probe));
        assert_eq!(from_left + from_right, 1, "only `waiting` was available");
        assert_eq!(waiting.next_health_probe_in().await, Some(Duration::ZERO));

        // The probe that was running fails and sets its own next deadline. It
        // had no early probe yet, so the next recovery still gives it one.
        probing
            .record_health_transport_result(&running, false, OUTAGE_HEARTBEAT, &circuit)
            .await
            .unwrap();
        drop(running);
        assert_eq!(
            probing.next_health_probe_in().await,
            Some(circuit.recovery_probe_interval())
        );
        assert_eq!(publish_due_probe(&waiting, true).await, 1);
        assert_eq!(probing.next_health_probe_in().await, Some(Duration::ZERO));
    }

    #[tokio::test(start_paused = true)]
    async fn offline_worker_day_long_outage_has_one_bounded_probe_per_interval() {
        let worker = Arc::new(WorkerState::new(recovered_worker_config("offline", 4)));
        let config = CircuitBreakerConfig::default();
        let heartbeat = Duration::from_secs(30);
        let mut attempts = 0;
        for failure in 1..=config.failure_threshold {
            let permit = worker
                .health_probe_permit(heartbeat, &config)
                .await
                .unwrap();
            worker
                .record_transport_result(false, heartbeat, &config)
                .await;
            attempts += 1;
            assert!(!worker.background_network_allowed().await);
            assert!(!worker.reserve_slots(1).await);
            assert_eq!(
                worker.transport_is_down().await,
                failure == config.failure_threshold
            );
            drop(permit);
            if failure < config.failure_threshold {
                tokio::time::advance(heartbeat).await;
            }
        }

        // Run an entire virtual day, exercising the real deadline/admission
        // code. No shortened production interval or sleep timing tolerance.
        for _ in 0..288 {
            tokio::time::advance(Duration::from_secs(299)).await;
            assert!(
                worker
                    .health_probe_permit(heartbeat, &config)
                    .await
                    .is_none()
            );
            assert!(worker.background_probe().await.is_none());
            tokio::time::advance(Duration::from_secs(1)).await;
            let permit = worker
                .health_probe_permit(heartbeat, &config)
                .await
                .unwrap();
            assert!(permit.isolated);
            // Concurrent consumers cannot turn the due recovery into a fanout.
            let mut contenders = tokio::task::JoinSet::new();
            for _ in 0..32 {
                let worker = worker.clone();
                let config = config.clone();
                contenders.spawn(async move {
                    worker
                        .health_probe_permit(heartbeat, &config)
                        .await
                        .is_none()
                });
            }
            while let Some(result) = contenders.join_next().await {
                assert!(result.unwrap());
            }
            worker
                .record_transport_result(false, heartbeat, &config)
                .await;
            attempts += 1;
            drop(permit);
        }
        assert_eq!(attempts, 291, "3 initial failures + 288 five-minute probes");
        assert_eq!(worker.lifecycle().await.admin, AdminIntent::Active);
    }

    #[tokio::test(start_paused = true)]
    async fn offline_worker_long_circuit_cooldown_controls_recovery_and_first_success() {
        let worker = WorkerState::new(recovered_worker_config("vpn", 4));
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            open_cooldown_secs: 900,
            ..Default::default()
        };
        let heartbeat = Duration::from_secs(30);
        let initial = worker
            .health_probe_permit(heartbeat, &config)
            .await
            .unwrap();
        worker
            .record_transport_result(false, heartbeat, &config)
            .await;
        drop(initial);
        tokio::time::advance(Duration::from_secs(899)).await;
        assert!(
            worker
                .health_probe_permit(heartbeat, &config)
                .await
                .is_none()
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        let recovery = worker
            .health_probe_permit(heartbeat, &config)
            .await
            .unwrap();
        assert_eq!(
            worker
                .record_transport_result(true, heartbeat, &config)
                .await,
            (true, false)
        );
        assert!(worker.background_network_allowed().await);
        assert!(worker.reserve_slots(1).await);
        worker.release_slots(1).await;
        drop(recovery);
        tokio::time::advance(heartbeat).await;
        assert!(
            worker
                .health_probe_permit(heartbeat, &config)
                .await
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn settlement_probe_hint_preserves_endpoint_admin_and_health_authority() {
        for case in [
            "current", "restored", "retarget", "aba", "disabled", "draining", "removing",
            "retired", "expired",
        ] {
            let config = recovered_worker_config("settled-worker", 4);
            let worker = WorkerState::new(config.clone());
            assert!(worker.reserve_slots(2).await);
            let mut endpoint = worker.endpoint_snapshot().await;
            worker
                .enter_bypass(BypassFailureClass::ProcessObservation)
                .await;
            worker.open_circuit().await;
            worker
                .set_error("retained observation failure".into())
                .await;
            let circuit = CircuitBreakerConfig {
                failure_threshold: 1,
                open_cooldown_secs: 900,
                ..Default::default()
            };
            worker
                .record_transport_result(false, Duration::from_secs(30), &circuit)
                .await;
            match case {
                "restored" => {
                    endpoint =
                        serde_json::from_slice(&serde_json::to_vec(&endpoint).unwrap()).unwrap();
                    assert!(!endpoint.has_runtime_identity());
                }
                "retarget" | "aba" => {
                    let mut replacement = config.clone();
                    replacement.host = "replacement.invalid".into();
                    worker.update_config(replacement).await;
                    if case == "aba" {
                        worker.update_config(config).await;
                    }
                }
                "disabled" => worker.disable(Some("operator maintenance".into())).await,
                "draining" => worker.drain().await,
                "removing" => worker.drain_for_removal().await,
                "retired" => worker.retire_endpoint().await,
                _ => {}
            }
            let lifecycle = worker.lifecycle().await;
            let old_circuit = worker.circuit_stats().await;
            let old_error = worker.last_error().await;
            let old_due = worker.next_health_probe_in().await;
            let called = std::cell::Cell::new(false);
            let deadline = tokio::time::Instant::now()
                + if case == "expired" {
                    Duration::ZERO
                } else {
                    Duration::from_secs(1)
                };
            let requested = worker
                .request_probe_after_settlement(&endpoint, deadline, || {
                    called.set(true);
                    false
                })
                .await;
            let allowed = matches!(case, "current" | "restored");
            assert_eq!(requested, allowed, "{case}");
            assert_eq!(called.get(), allowed, "{case}");
            assert_eq!(worker.lifecycle().await, lifecycle, "{case}");
            let current_circuit = worker.circuit_stats().await;
            assert_eq!(current_circuit.state(), old_circuit.state(), "{case}");
            assert_eq!(
                current_circuit.opened_at(),
                old_circuit.opened_at(),
                "{case}"
            );
            assert_eq!(
                current_circuit.consecutive_failures(),
                old_circuit.consecutive_failures(),
                "{case}"
            );
            assert_eq!(
                current_circuit.consecutive_command_failures(),
                old_circuit.consecutive_command_failures(),
                "{case}"
            );
            assert_eq!(worker.last_error().await, old_error, "{case}");
            assert_eq!(worker.used_slots(), 2, "{case}");
            assert_eq!(
                worker.next_health_probe_in().await,
                if allowed {
                    Some(Duration::ZERO)
                } else {
                    old_due
                },
                "{case}",
            );
            assert!(
                !worker.reserve_slots(1).await,
                "a scheduling hint is not health: {case}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn settlement_probe_hint_preserves_health_singleflight_and_failure_backoff() {
        let worker = WorkerState::new(recovered_worker_config("settlement-singleflight", 4));
        let endpoint = worker.endpoint_snapshot().await;
        let circuit = CircuitBreakerConfig {
            failure_threshold: 1,
            open_cooldown_secs: 900,
            ..Default::default()
        };
        let heartbeat = Duration::from_secs(30);
        worker
            .record_transport_result(false, heartbeat, &circuit)
            .await;
        assert!(
            worker
                .request_probe_after_settlement(
                    &endpoint,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                    || false,
                )
                .await
        );
        let permit = worker
            .health_probe_permit(heartbeat, &circuit)
            .await
            .unwrap();
        assert!(permit.isolated);
        for _ in 0..3 {
            assert!(
                !worker
                    .request_probe_after_settlement(
                        &endpoint,
                        tokio::time::Instant::now() + Duration::from_secs(1),
                        || false,
                    )
                    .await
            );
            assert!(
                worker
                    .health_probe_permit(heartbeat, &circuit)
                    .await
                    .is_none()
            );
        }
        worker
            .record_health_transport_result(&permit, false, heartbeat, &circuit)
            .await
            .unwrap();
        drop(permit);
        assert_eq!(
            worker.next_health_probe_in().await,
            Some(Duration::from_secs(900))
        );
        assert!(
            worker
                .health_probe_permit(heartbeat, &circuit)
                .await
                .is_none()
        );
        tokio::time::advance(Duration::from_secs(900)).await;
        assert!(
            worker
                .health_probe_permit(heartbeat, &circuit)
                .await
                .is_some()
        );
        assert!(
            worker.transport_is_down().await,
            "retry admission supplies no positive evidence"
        );
    }

    #[tokio::test]
    async fn offline_worker_disable_revokes_inflight_permission_across_immediate_enable() {
        let worker = Arc::new(WorkerState::new(recovered_worker_config("disabled", 4)));
        let mut old = worker.background_probe().await.unwrap();
        worker.disable(Some("operator maintenance".into())).await;
        worker.enable().await;
        assert!(
            old.run(async { panic!("stale probe reached SSH") })
                .await
                .is_none()
        );
        assert!(
            old.run(async { 42 }).await.is_none(),
            "revocation remains permanent after observing it"
        );
        assert!(
            !worker.reserve_slots(1).await,
            "enable requests a probe; it does not prove reachability"
        );
        assert!(
            worker
                .health_probe_permit(Duration::from_secs(30), &CircuitBreakerConfig::default())
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn timed_disable_expiry_preserves_faults_slots_and_requires_new_health() {
        let (_directory, context, id) = timed_disable_fixture().await;
        let worker = context.pool.get(&id).await.unwrap();
        assert!(worker.reserve_slots(2).await);
        worker
            .record_failure(Some("retained disk failure".into()))
            .await;
        worker.open_circuit().await;
        let mut fault = rch_common::bypass_record::BypassRecord::new(
            id.to_string(),
            "original-host",
            "original-user",
            BypassFailureClass::DiskInodePressure,
            1,
        );
        fault.consecutive_failures = 7;
        fault.consecutive_passes = 5;
        fault.state = rch_common::bypass_record::BypassState::RecoveredPendingCanary;
        fault.disk_roots = vec!["/owned/build-root".into()];
        fault.details.insert("incident:test".into(), "keep".into());
        fault.auto_rejoin.required_consecutive_passes = 1;
        fault.auto_rejoin.canary_required = false;
        let bypass = context.bypass_store.as_ref().unwrap();
        bypass.lock().await.upsert(fault).unwrap();
        let response =
            handle_worker_disable(&context, &id, Some("maintenance".into()), true, Some(1)).await;
        assert_eq!(response.status, "ok", "{response:?}");
        assert_eq!(response.new_status.as_deref(), Some("draining"));
        let deadline = response.expires_unix_ms.unwrap();
        assert_eq!(
            context
                .pool
                .expire_admin_disables(bypass, deadline - 1)
                .await,
            0
        );
        assert_eq!(
            context.pool.expire_admin_disables(bypass, deadline).await,
            1
        );
        let record = bypass.lock().await.get(id.as_str()).cloned().unwrap();
        assert_eq!(record.failure_class, BypassFailureClass::DiskInodePressure);
        assert_eq!(record.consecutive_failures, 7);
        assert_eq!(record.consecutive_passes, 0);
        assert_eq!(record.disk_roots, ["/owned/build-root"]);
        assert_eq!(
            record.details.get("incident:test").map(String::as_str),
            Some("keep")
        );
        assert_eq!(record.auto_rejoin.required_consecutive_passes, 2);
        assert!(record.auto_rejoin.canary_required);
        assert_eq!(worker.lifecycle().await.admin, AdminIntent::Active);
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        assert_eq!(worker.circuit_state().await, Some(CircuitState::Open));
        assert_eq!(
            worker.last_error().await.as_deref(),
            Some("retained disk failure")
        );
        assert_eq!(worker.used_slots(), 2);
        assert!(!worker.reserve_slots(1).await);
        assert!(worker.background_probe().await.is_none());
        worker
            .record_transport_result(
                true,
                Duration::from_secs(30),
                &CircuitBreakerConfig::default(),
            )
            .await;
        worker.apply_health_status(WorkerStatus::Healthy).await;
        assert!(worker.background_probe().await.is_some());
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        assert!(
            !worker.reserve_slots(1).await,
            "connection success is not a canary"
        );
    }

    async fn timed_disable_fixture() -> (tempfile::TempDir, DaemonContext, WorkerId) {
        let directory = tempfile::tempdir().unwrap();
        let administrative = Arc::new(Mutex::new(
            AdminDisableStore::try_load(directory.path().join("admin.json")).unwrap(),
        ));
        let bypass = Arc::new(Mutex::new(
            rch_common::bypass_record::BypassRecordStore::with_path(
                directory.path().join("bypass.json"),
            ),
        ));
        let pool = WorkerPool::new().with_admin_disable_store(administrative.clone());
        pool.attach_bypass_store(bypass.clone());
        let config = recovered_worker_config("timed-worker", 4);
        let id = config.id.clone();
        pool.add_worker(config).await;
        let mut context = crate::test_daemon_context(pool);
        context.admin_disable_store = Some(administrative);
        context.bypass_store = Some(bypass);
        (directory, context, id)
    }

    #[tokio::test]
    async fn timed_disable_invalid_duration_and_missing_durability_do_not_change_worker() {
        let (_directory, mut context, id) = timed_disable_fixture().await;
        for duration in [0, u64::MAX, u64::MAX / 1000 + 1] {
            let response = handle_worker_disable(&context, &id, None, false, Some(duration)).await;
            assert_eq!(response.status, "error");
            assert_eq!(response.expires_unix_ms, None);
            assert!(
                context
                    .admin_disable_store
                    .as_ref()
                    .unwrap()
                    .lock()
                    .await
                    .get(id.as_str())
                    .is_none()
            );
            assert!(!context.pool.get(&id).await.unwrap().is_disabled().await);
        }
        context.bypass_store = None;
        let response = handle_worker_disable(&context, &id, None, false, Some(1)).await;
        assert_eq!(response.status, "error");
        assert!(!context.pool.get(&id).await.unwrap().is_disabled().await);
    }

    #[tokio::test]
    async fn timed_disable_restart_and_readdition_restore_quarantine_before_visibility() {
        let (directory, context, id) = timed_disable_fixture().await;
        let response = handle_worker_disable(&context, &id, None, false, Some(1)).await;
        let deadline = response.expires_unix_ms.unwrap();
        let administrative = Arc::new(Mutex::new(
            AdminDisableStore::try_load(directory.path().join("admin.json")).unwrap(),
        ));
        let bypass = Arc::new(Mutex::new(
            rch_common::bypass_record::BypassRecordStore::load(
                directory.path().join("bypass.json"),
            ),
        ));
        let restarted = WorkerPool::new().with_admin_disable_store(administrative.clone());
        restarted.attach_bypass_store(bypass.clone());
        restarted
            .add_worker(recovered_worker_config(id.as_str(), 4))
            .await;
        assert!(restarted.get(&id).await.unwrap().is_disabled().await);
        assert_eq!(restarted.expire_admin_disables(&bypass, deadline).await, 1);
        assert!(administrative.lock().await.get(id.as_str()).is_none());
        assert!(restarted.remove_worker(&id).await);
        let mut replacement = recovered_worker_config(id.as_str(), 4);
        replacement.host = "replacement-host".into();
        restarted.add_worker(replacement.clone()).await;
        let worker = restarted.get(&id).await.unwrap();
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        assert!(!worker.reserve_slots(1).await);
        let restored = bypass.lock().await.get(id.as_str()).cloned().unwrap();
        assert_eq!(restored.host, replacement.host);
        assert_eq!(restored.consecutive_passes, 0);
        assert!(restored.auto_rejoin.canary_required);
        assert!(
            rch_common::bypass_record::BypassRecordStore::load(
                directory.path().join("bypass.json")
            )
            .contains(id.as_str())
        );
    }

    #[tokio::test]
    async fn timed_disable_removal_before_deadline_allows_only_historical_recovery() {
        let (_directory, context, id) = timed_disable_fixture().await;
        let response = handle_worker_disable(&context, &id, None, false, Some(1)).await;
        let deadline = response.expires_unix_ms.unwrap();
        assert!(context.pool.remove_worker(&id).await);
        let admin = context.admin_disable_store.as_ref().unwrap();
        assert!(
            admin
                .lock()
                .await
                .automatic_network_permit(id.as_str())
                .is_none()
        );
        let bypass = context.bypass_store.as_ref().unwrap();
        assert_eq!(
            context.pool.expire_admin_disables(bypass, deadline).await,
            1
        );
        assert!(context.pool.get(&id).await.is_none());
        assert!(
            admin
                .lock()
                .await
                .automatic_network_permit(id.as_str())
                .is_some()
        );
        assert!(bypass.lock().await.contains(id.as_str()));
        context
            .pool
            .add_worker(recovered_worker_config(id.as_str(), 4))
            .await;
        let worker = context.pool.get(&id).await.unwrap();
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        assert!(!worker.reserve_slots(1).await);
    }

    #[tokio::test]
    async fn timed_disable_expiry_does_not_restore_inventory_removed_during_drain() {
        let (_directory, context, id) = timed_disable_fixture().await;
        let worker = context.pool.get(&id).await.unwrap();
        assert!(worker.reserve_slots(2).await);
        let response = handle_worker_disable(&context, &id, None, true, Some(1)).await;
        worker.drain_for_removal().await;
        let bypass = context.bypass_store.as_ref().unwrap();
        assert_eq!(
            context
                .pool
                .expire_admin_disables(bypass, response.expires_unix_ms.unwrap())
                .await,
            1
        );
        assert_eq!(worker.lifecycle().await.admin, AdminIntent::Draining);
        assert!(worker.remove_after_drain_pending().await);
        assert_eq!(worker.used_slots(), 2);
        assert!(!worker.reserve_slots(1).await);
    }

    #[tokio::test]
    async fn timed_disable_admission_failure_keeps_permanent_intent_without_a_timer() {
        let (directory, context, id) = timed_disable_fixture().await;
        std::fs::create_dir(directory.path().join("bypass.json")).unwrap();
        let response =
            handle_worker_disable(&context, &id, Some("maintenance".into()), false, Some(1)).await;
        assert_eq!(response.status, "error");
        assert_eq!(response.expires_unix_ms, None);
        assert!(context.pool.get(&id).await.unwrap().is_disabled().await);
        let administrative = context.admin_disable_store.as_ref().unwrap();
        let record = administrative
            .lock()
            .await
            .effective_disable(id.as_str())
            .unwrap();
        assert_eq!(record.expires_unix_ms, None);
        assert_eq!(
            AdminDisableStore::try_load(directory.path().join("admin.json"))
                .unwrap()
                .get(id.as_str()),
            Some(&record)
        );
        assert_eq!(
            context
                .pool
                .expire_admin_disables(context.bypass_store.as_ref().unwrap(), u64::MAX)
                .await,
            0
        );
    }

    #[tokio::test]
    async fn timed_disable_expiry_retains_admin_refusal_when_either_durable_write_fails() {
        for blocked in ["admin.json", "bypass.json"] {
            let (directory, context, id) = timed_disable_fixture().await;
            let worker = context.pool.get(&id).await.unwrap();
            assert!(worker.reserve_slots(2).await);
            let response = handle_worker_disable(&context, &id, None, false, Some(1)).await;
            let deadline = response.expires_unix_ms.unwrap();
            let path = directory.path().join(blocked);
            let saved = directory.path().join("saved-document");
            std::fs::rename(&path, &saved).unwrap();
            std::fs::create_dir(&path).unwrap();
            let bypass = context.bypass_store.as_ref().unwrap();
            for _ in 0..2 {
                assert_eq!(
                    context.pool.expire_admin_disables(bypass, deadline).await,
                    0,
                    "{blocked}"
                );
                assert!(worker.is_disabled().await, "{blocked}");
                assert_eq!(worker.used_slots(), 2);
                let mut admin = context.admin_disable_store.as_ref().unwrap().lock().await;
                assert!(admin.get(id.as_str()).is_some());
                assert!(admin.automatic_network_permit(id.as_str()).is_none());
            }
            std::fs::rename(&path, directory.path().join("retained-obstruction")).unwrap();
            std::fs::rename(&saved, &path).unwrap();
            assert_eq!(
                context.pool.expire_admin_disables(bypass, deadline).await,
                1
            );
            assert_eq!(
                worker.eligibility().await,
                EligibilityState::TemporaryBypass
            );
            assert_eq!(worker.used_slots(), 2);
        }
    }

    #[tokio::test]
    async fn timed_disable_failed_newer_intent_and_manual_overrides_cannot_expire_old_timer() {
        for replacement in ["permanent", "later", "enable", "failed-permanent"] {
            let (directory, context, id) = timed_disable_fixture().await;
            let old = handle_worker_disable(&context, &id, None, false, Some(1)).await;
            let deadline = old.expires_unix_ms.unwrap();
            if replacement == "enable" {
                assert_eq!(handle_worker_enable(&context, &id).await.status, "ok");
            } else {
                if replacement == "failed-permanent" {
                    let path = directory.path().join("admin.json");
                    std::fs::rename(&path, directory.path().join("saved-admin")).unwrap();
                    std::fs::create_dir(path).unwrap();
                }
                let updated = handle_worker_disable(
                    &context,
                    &id,
                    Some(replacement.into()),
                    false,
                    (replacement == "later").then_some(60),
                )
                .await;
                assert_eq!(
                    updated.status,
                    if replacement == "failed-permanent" {
                        "error"
                    } else {
                        "ok"
                    }
                );
            }
            let bypass = context.bypass_store.as_ref().unwrap();
            assert_eq!(
                context.pool.expire_admin_disables(bypass, deadline).await,
                0,
                "{replacement}"
            );
            let mut admin = context.admin_disable_store.as_ref().unwrap().lock().await;
            if replacement == "enable" {
                assert!(admin.effective_disable(id.as_str()).is_none());
                assert!(bypass.lock().await.get(id.as_str()).is_none());
            } else {
                let effective = admin.effective_disable(id.as_str()).unwrap();
                assert_eq!(effective.reason.as_deref(), Some(replacement));
                assert!(admin.automatic_network_permit(id.as_str()).is_none());
                assert!(context.pool.get(&id).await.unwrap().is_disabled().await);
            }
        }
    }

    #[tokio::test]
    async fn timed_disable_expiry_skips_busy_publication_without_retiring_intent() {
        async fn expire_while_held<T>(
            held: T,
            pool: &WorkerPool,
            bypass: &Mutex<rch_common::bypass_record::BypassRecordStore>,
            deadline: u64,
        ) -> usize {
            let expiry = pool.expire_admin_disables(bypass, deadline);
            tokio::pin!(expiry);
            let expired =
                std::future::poll_fn(|cx| match std::future::Future::poll(expiry.as_mut(), cx) {
                    std::task::Poll::Ready(expired) => std::task::Poll::Ready(expired),
                    std::task::Poll::Pending => {
                        panic!("a busy expiry must not queue the recovery scan")
                    }
                })
                .await;
            drop(held);
            expired
        }

        for busy in ["administrative", "config", "network", "reason"] {
            let (directory, context, id) = timed_disable_fixture().await;
            let worker = context.pool.get(&id).await.unwrap();
            assert!(worker.reserve_slots(2).await);
            let response =
                handle_worker_disable(&context, &id, Some("maintenance".into()), false, Some(1))
                    .await;
            assert_eq!(response.status, "ok", "{response:?}");
            let deadline = response.expires_unix_ms.unwrap();
            let administrative = context.admin_disable_store.as_ref().unwrap();
            let bypass = context.bypass_store.as_ref().unwrap();
            let old_admin = administrative.lock().await.get(id.as_str()).cloned();
            let old_bypass = bypass.lock().await.get(id.as_str()).cloned();
            let old_lifecycle = worker.lifecycle().await;
            let old_reason = worker.disabled_reason.read().await.clone();
            let old_admin_bytes = std::fs::read(directory.path().join("admin.json")).unwrap();
            let old_bypass_bytes = std::fs::read(directory.path().join("bypass.json")).unwrap();
            let network = worker.network_revision_guard();

            let expired = match busy {
                "administrative" => {
                    expire_while_held(administrative.lock().await, &context.pool, bypass, deadline)
                        .await
                }
                "config" => {
                    expire_while_held(worker.config.write().await, &context.pool, bypass, deadline)
                        .await
                }
                "network" => {
                    expire_while_held(
                        worker.network_transition.lock().await,
                        &context.pool,
                        bypass,
                        deadline,
                    )
                    .await
                }
                "reason" => {
                    expire_while_held(
                        worker.disabled_reason.write().await,
                        &context.pool,
                        bypass,
                        deadline,
                    )
                    .await
                }
                _ => unreachable!(),
            };
            assert_eq!(expired, 0, "{busy}");
            assert_eq!(
                administrative.lock().await.get(id.as_str()),
                old_admin.as_ref(),
                "{busy}"
            );
            assert_eq!(
                bypass.lock().await.get(id.as_str()),
                old_bypass.as_ref(),
                "{busy}"
            );
            assert_eq!(worker.lifecycle().await, old_lifecycle, "{busy}");
            assert_eq!(*worker.disabled_reason.read().await, old_reason, "{busy}");
            assert_eq!(
                std::fs::read(directory.path().join("admin.json")).unwrap(),
                old_admin_bytes,
                "{busy}"
            );
            assert_eq!(
                std::fs::read(directory.path().join("bypass.json")).unwrap(),
                old_bypass_bytes,
                "{busy}"
            );
            assert!(
                network.is_current(),
                "a skipped expiry must not revoke admission: {busy}"
            );
            assert_eq!(worker.used_slots(), 2, "{busy}");

            assert_eq!(
                context.pool.expire_admin_disables(bypass, deadline).await,
                1,
                "{busy}"
            );
            assert!(
                administrative.lock().await.get(id.as_str()).is_none(),
                "{busy}"
            );
            assert!(bypass.lock().await.get(id.as_str()).is_some(), "{busy}");
            assert_eq!(
                worker.lifecycle().await.admin,
                AdminIntent::Active,
                "{busy}"
            );
            assert_eq!(
                worker.eligibility().await,
                EligibilityState::TemporaryBypass,
                "{busy}"
            );
            assert_eq!(worker.used_slots(), 2, "{busy}");
            assert!(
                !worker.reserve_slots(1).await,
                "expiry requires fresh recovery: {busy}"
            );
        }
    }

    #[tokio::test]
    async fn timed_disable_expiry_racing_redisable_keeps_the_newest_permanent_intent() {
        let (_directory, context, id) = timed_disable_fixture().await;
        let response = handle_worker_disable(&context, &id, None, false, Some(1)).await;
        let deadline = response.expires_unix_ms.unwrap();
        let worker = context.pool.get(&id).await.unwrap();
        let publication = worker.network_transition.lock().await;
        let bypass = context.bypass_store.as_ref().unwrap();
        assert_eq!(
            context.pool.expire_admin_disables(bypass, deadline).await,
            0
        );
        let newer =
            handle_worker_disable(&context, &id, Some("remain offline".into()), false, None);
        tokio::pin!(newer);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(newer.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(publication);
        assert_eq!(newer.await.status, "ok");
        assert_eq!(
            context.pool.expire_admin_disables(bypass, deadline).await,
            0
        );
        assert!(worker.is_disabled().await);
        let mut administrative = context.admin_disable_store.as_ref().unwrap().lock().await;
        let record = administrative.effective_disable(id.as_str()).unwrap();
        assert_eq!(record.reason.as_deref(), Some("remain offline"));
        assert_eq!(record.expires_unix_ms, None);
        assert!(
            administrative
                .automatic_network_permit(id.as_str())
                .is_none()
        );
    }

    #[tokio::test]
    async fn offline_worker_disable_persists_through_inventory_removal_and_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let mut store = AdminDisableStore::try_load(&path).unwrap();
        store
            .upsert(rch_common::bypass_record::AdminDisableRecord {
                worker_id: "sleeping".into(),
                reason: Some("operator".into()),
                disabled_unix_ms: 123,
                expires_unix_ms: None,
            })
            .unwrap();
        let store = Arc::new(Mutex::new(store));
        let pool = WorkerPool::new()
            .with_connection_monitoring()
            .with_admin_disable_store(store);
        pool.add_worker(recovered_worker_config("sleeping", 4))
            .await;
        let worker = pool.get(&WorkerId::new("sleeping")).await.unwrap();
        assert!(worker.is_disabled().await);
        pool.remove_worker(&WorkerId::new("sleeping")).await;
        pool.add_worker(recovered_worker_config("sleeping", 4))
            .await;
        let worker = pool.get(&WorkerId::new("sleeping")).await.unwrap();
        assert!(worker.is_disabled().await);
        assert!(worker.background_probe().await.is_none());
        assert!(
            worker
                .health_probe_permit(Duration::from_secs(30), &CircuitBreakerConfig::default())
                .await
                .is_none()
        );
        let restarted = WorkerPool::new()
            .with_connection_monitoring()
            .with_admin_disable_store(Arc::new(Mutex::new(
                AdminDisableStore::try_load(path).unwrap(),
            )));
        restarted
            .add_worker(recovered_worker_config("sleeping", 4))
            .await;
        assert!(
            restarted
                .get(&WorkerId::new("sleeping"))
                .await
                .unwrap()
                .is_disabled()
                .await
        );
    }

    #[tokio::test]
    async fn offline_worker_enable_racing_replacement_changes_current_incarnation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let store = Arc::new(Mutex::new(AdminDisableStore::try_load(&path).unwrap()));
        let pool = WorkerPool::new()
            .with_connection_monitoring()
            .with_admin_disable_store(store.clone());
        let config = recovered_worker_config("replaced", 4);
        let id = config.id.clone();
        pool.add_worker(config.clone()).await;
        let original = pool.get(&id).await.unwrap();
        let mut context = crate::test_daemon_context(pool.clone());
        context.admin_disable_store = Some(store);
        assert_eq!(
            handle_worker_disable(&context, &id, Some("operator".into()), false, None)
                .await
                .status,
            "ok"
        );

        // Suspend the real API handler while reading the old incarnation's
        // status. Previously it had already resolved an Arc, but had not yet
        // acquired the durable intent lock, so reload could replace that Arc.
        let lifecycle = original.lifecycle.write().await;
        let enable = handle_worker_enable(&context, &id);
        tokio::pin!(enable);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(enable.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;

        let replacement = async {
            assert!(pool.remove_worker(&id).await);
            pool.add_worker(config.clone()).await;
        };
        tokio::pin!(replacement);
        let replaced_early = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(replacement.as_mut(), cx).is_ready())
        })
        .await;

        drop(lifecycle);
        let response = tokio::time::timeout(Duration::from_secs(1), enable)
            .await
            .expect("enable must complete after its status read is released");
        assert_eq!(response.status, "ok");
        if !replaced_early {
            tokio::time::timeout(Duration::from_secs(1), replacement)
                .await
                .expect("replacement must complete after administrative publication");
        }

        let current = pool.get(&id).await.unwrap();
        assert!(!Arc::ptr_eq(&original, &current));
        assert!(original.is_endpoint_retired());
        assert!(
            !current.is_disabled().await,
            "successful enable must affect the current worker, not only a retired Arc"
        );
        assert!(!current.background_network_allowed().await);
        assert!(
            current
                .health_probe_permit(Duration::from_secs(30), &CircuitBreakerConfig::default())
                .await
                .is_some(),
            "the replacement may now prove connectivity and automatically resume"
        );
        assert!(
            AdminDisableStore::try_load(&path)
                .unwrap()
                .get(id.as_str())
                .is_none()
        );

        let restarted = WorkerPool::new()
            .with_connection_monitoring()
            .with_admin_disable_store(Arc::new(Mutex::new(
                AdminDisableStore::try_load(path).unwrap(),
            )));
        restarted.add_worker(config.clone()).await;
        assert!(!restarted.get(&id).await.unwrap().is_disabled().await);
    }

    #[tokio::test]
    async fn offline_worker_disable_racing_replacement_remains_durable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let store = Arc::new(Mutex::new(AdminDisableStore::try_load(&path).unwrap()));
        let pool = WorkerPool::new()
            .with_connection_monitoring()
            .with_admin_disable_store(store.clone());
        let config = recovered_worker_config("replaced", 4);
        let id = config.id.clone();
        pool.add_worker(config.clone()).await;
        let original = pool.get(&id).await.unwrap();
        original
            .record_transport_result(
                true,
                Duration::from_secs(30),
                &CircuitBreakerConfig::default(),
            )
            .await;
        let mut old_probe = original.background_probe().await.unwrap();
        let mut context = crate::test_daemon_context(pool.clone());
        context.admin_disable_store = Some(store);

        // Keep disable pending at the real transport publication boundary while
        // a remove/re-add tries to publish a replacement for the same worker ID.
        let transition = original.network_transition.lock().await;
        let disable = handle_worker_disable(&context, &id, Some("operator".into()), false, None);
        tokio::pin!(disable);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(disable.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let replacement = async {
            assert!(pool.remove_worker(&id).await);
            pool.add_worker(config.clone()).await;
        };
        tokio::pin!(replacement);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(replacement.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(transition);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), disable)
                .await
                .expect("disable must complete after transport publication is released")
                .status,
            "ok"
        );
        tokio::time::timeout(Duration::from_secs(1), replacement)
            .await
            .expect("replacement must complete after disable publishes its intent");

        let current = pool.get(&id).await.unwrap();
        assert!(!Arc::ptr_eq(&original, &current));
        assert!(current.is_disabled().await);
        assert!(!current.background_network_allowed().await);
        assert!(
            current
                .health_probe_permit(Duration::from_secs(30), &CircuitBreakerConfig::default())
                .await
                .is_none()
        );
        assert!(
            old_probe
                .run(async { panic!("a replaced and disabled probe must never dial") })
                .await
                .is_none()
        );
        let restarted = WorkerPool::new()
            .with_connection_monitoring()
            .with_admin_disable_store(Arc::new(Mutex::new(
                AdminDisableStore::try_load(path).unwrap(),
            )));
        restarted.add_worker(config.clone()).await;
        assert!(restarted.get(&id).await.unwrap().is_disabled().await);
    }

    #[tokio::test]
    async fn offline_worker_failed_durable_enable_never_changes_live_intent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let mut store = AdminDisableStore::try_load(&path).unwrap();
        store
            .upsert(rch_common::bypass_record::AdminDisableRecord {
                worker_id: "disabled".into(),
                reason: Some("operator".into()),
                disabled_unix_ms: 123,
                expires_unix_ms: None,
            })
            .unwrap();
        let pool = WorkerPool::new();
        pool.add_worker(recovered_worker_config("disabled", 4))
            .await;
        let worker = pool.get(&WorkerId::new("disabled")).await.unwrap();
        worker.disable(Some("operator".into())).await;
        let store = Arc::new(Mutex::new(store));
        let mut context = crate::test_daemon_context(pool);
        context.admin_disable_store = Some(store.clone());
        std::fs::rename(&path, directory.path().join("saved-admin.json")).unwrap();
        std::fs::create_dir(&path).unwrap();
        for _ in 0..2 {
            let response = handle_worker_enable(&context, &WorkerId::new("disabled")).await;
            assert_eq!(response.status, "error");
            assert!(worker.is_disabled().await);
            assert!(worker.background_probe().await.is_none());
            assert!(store.lock().await.get("disabled").is_some());
        }
        assert!(
            AdminDisableStore::try_load(path).is_err(),
            "restart must refuse unreadable intent"
        );
    }

    async fn removed_worker_administration_fixture(
        disabled: bool,
    ) -> (tempfile::TempDir, DaemonContext, WorkerConfig, u64, u64) {
        use crate::history::BuildHistory;

        let directory = tempfile::tempdir().unwrap();
        let history_path = directory.path().join("history.jsonl");
        let admin_path = directory.path().join("admin.json");
        let config = recovered_worker_config("historical-worker", 8);
        let original = WorkerState::new(config.clone());
        let history = BuildHistory::new(10).with_persistence(history_path.clone());
        let wrapper = rch_common::job_identity::JobIdentity::new_local().local_wrapper_id;
        let build = history
            .try_start_active_build_with_waiter(
                "historical-project".into(),
                config.id.to_string(),
                "cargo check".into(),
                0,
                Some(wrapper.clone()),
                3,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(original.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        history
            .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                build_id: build.id,
                worker_id: config.id.clone(),
                hook_pid: None,
                local_wrapper_id: Some(wrapper),
                remote_pgid_file: Some("/owned/historical-build.pgid".into()),
                room_held: false,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: Some(1),
                progress_percent: None,
            })
            .unwrap();
        let peer = history.start_active_build(
            "unrelated-project".into(),
            "peer".into(),
            "cargo test".into(),
            0,
            2,
            rch_common::BuildLocation::Remote,
        );
        if disabled {
            AdminDisableStore::with_path(&admin_path)
                .upsert(rch_common::bypass_record::AdminDisableRecord {
                    worker_id: config.id.to_string(),
                    reason: Some("intentional maintenance".into()),
                    disabled_unix_ms: 1,
                    expires_unix_ms: None,
                })
                .unwrap();
        }
        drop(history);
        let store = Arc::new(Mutex::new(AdminDisableStore::try_load(admin_path).unwrap()));
        let pool = WorkerPool::new()
            .with_connection_monitoring()
            .with_admin_disable_store(store.clone());
        pool.add_worker(recovered_worker_config("peer", 8)).await;
        let mut context = crate::test_daemon_context(pool.clone());
        context.admin_disable_store = Some(store);
        context.history = Arc::new(BuildHistory::load_from_file(&history_path, 10).unwrap());
        for active in context.history.active_builds() {
            pool.restore_recovered_slots(&WorkerId::new(&active.worker_id), active.slots)
                .await
                .unwrap();
        }
        assert!(pool.get(&config.id).await.is_none());
        assert_eq!(pool.recovered_absent_slots.read().await[&config.id], 3);
        (directory, context, config, build.id, peer.id)
    }

    #[tokio::test]
    async fn timed_disable_can_expire_an_absent_historical_worker_without_releasing_ownership() {
        let (directory, mut context, config, build, peer) =
            removed_worker_administration_fixture(false).await;
        let bypass = Arc::new(Mutex::new(
            rch_common::bypass_record::BypassRecordStore::with_path(
                directory.path().join("timed-bypass.json"),
            ),
        ));
        context.bypass_store = Some(bypass.clone());
        let response = handle_worker_disable(
            &context,
            &config.id,
            Some("historical maintenance".into()),
            false,
            Some(1),
        )
        .await;
        assert_eq!(response.status, "ok", "{response:?}");
        let deadline = response.expires_unix_ms.unwrap();
        assert_eq!(response.active_slots, Some(3));
        assert_eq!(
            context.pool.expire_admin_disables(&bypass, deadline).await,
            1
        );
        assert!(context.pool.get(&config.id).await.is_none());
        assert_eq!(
            context.pool.recovered_absent_slots.read().await[&config.id],
            3
        );
        assert!(context.history.active_build(build).is_some());
        assert!(context.history.active_build(peer).is_some());
        assert!(
            context
                .admin_disable_store
                .as_ref()
                .unwrap()
                .lock()
                .await
                .automatic_network_permit(config.id.as_str())
                .is_some()
        );
        context.pool.add_worker(config.clone()).await;
        let worker = context.pool.get(&config.id).await.unwrap();
        assert_eq!(worker.used_slots(), 3);
        assert_eq!(
            worker.eligibility().await,
            EligibilityState::TemporaryBypass
        );
        assert!(!worker.reserve_slots(1).await);
    }

    #[tokio::test]
    async fn offline_worker_removed_restart_can_disable_historical_recovery() {
        for drain in [false, true] {
            let (directory, context, config, build, peer) =
                removed_worker_administration_fixture(false).await;
            let store = context.admin_disable_store.as_ref().unwrap();
            let mut admitted = store
                .lock()
                .await
                .automatic_network_permit(config.id.as_str())
                .unwrap();
            let response = handle_worker_disable(
                &context,
                &config.id,
                Some("stop historical recovery".into()),
                drain,
                None,
            )
            .await;
            assert_eq!(response.status, "ok", "{response:?}");
            assert_eq!(response.new_status.as_deref(), Some("disabled"));
            assert_eq!(response.active_slots, Some(3));
            assert!(
                admitted
                    .run(async { panic!("disabled historical recovery was polled") })
                    .await
                    .is_none()
            );
            assert!(context.pool.get(&config.id).await.is_none());
            assert_eq!(
                context.pool.recovered_absent_slots.read().await[&config.id],
                3
            );
            let cancelled = context
                .cancellation
                .cancel_build(
                    &context,
                    build,
                    crate::cancellation::CancelReason::StuckDetector,
                    true,
                )
                .await;
            assert_eq!(cancelled.status, "deferred");
            assert_eq!(cancelled.slots_released, 0);
            assert!(context.history.active_build(build).is_some());
            assert!(context.history.active_build(peer).is_some());
            assert_eq!(
                context
                    .pool
                    .get(&WorkerId::new("peer"))
                    .await
                    .unwrap()
                    .used_slots(),
                2
            );

            let restarted = Arc::new(Mutex::new(
                AdminDisableStore::try_load(directory.path().join("admin.json")).unwrap(),
            ));
            assert!(
                restarted
                    .lock()
                    .await
                    .automatic_network_permit(config.id.as_str())
                    .is_none()
            );
            let pool = WorkerPool::new().with_admin_disable_store(restarted);
            pool.restore_recovered_slots(&config.id, 3).await.unwrap();
            pool.add_worker(config.clone()).await;
            let returned = pool.get(&config.id).await.unwrap();
            assert!(returned.is_disabled().await);
            assert_eq!(returned.used_slots(), 3);
            assert!(
                returned
                    .health_probe_permit(Duration::from_secs(30), &CircuitBreakerConfig::default())
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn offline_worker_removed_restart_can_enable_historical_recovery() {
        let (directory, context, config, build, peer) =
            removed_worker_administration_fixture(true).await;
        let store = context.admin_disable_store.as_ref().unwrap();
        assert!(
            store
                .lock()
                .await
                .automatic_network_permit(config.id.as_str())
                .is_none()
        );
        let response = handle_worker_enable(&context, &config.id).await;
        assert_eq!(response.status, "ok", "{response:?}");
        assert_eq!(response.active_slots, Some(3));
        assert!(context.pool.get(&config.id).await.is_none());
        assert_eq!(
            context.pool.recovered_absent_slots.read().await[&config.id],
            3
        );
        let mut admitted = store
            .lock()
            .await
            .automatic_network_permit(config.id.as_str())
            .unwrap();
        assert_eq!(admitted.run(async { 7 }).await, Some(7));
        assert!(
            AdminDisableStore::try_load(directory.path().join("admin.json"))
                .unwrap()
                .get(config.id.as_str())
                .is_none()
        );
        let original = context.history.active_build(build).unwrap();
        assert_eq!(original.worker_endpoint.unwrap().config.host, config.host);
        assert!(context.history.active_build(peer).is_some());
        assert_eq!(
            context
                .pool
                .get(&WorkerId::new("peer"))
                .await
                .unwrap()
                .used_slots(),
            2
        );
        context.pool.add_worker(config.clone()).await;
        let returned = context.pool.get(&config.id).await.unwrap();
        assert!(!returned.is_disabled().await);
        assert_eq!(returned.used_slots(), 3);
        assert!(!returned.background_network_allowed().await);
        assert!(
            returned
                .health_probe_permit(Duration::from_secs(30), &CircuitBreakerConfig::default())
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn offline_worker_absent_admin_failure_retains_suspension_until_durable_enable() {
        let (directory, context, config, build, peer) =
            removed_worker_administration_fixture(false).await;
        let path = directory.path().join("admin.json");
        let store = context.admin_disable_store.as_ref().unwrap();
        let mut old_permit = store
            .lock()
            .await
            .automatic_network_permit(config.id.as_str())
            .unwrap();
        std::fs::create_dir(&path).unwrap();
        let disabled = handle_worker_disable(
            &context,
            &config.id,
            Some("maintenance".into()),
            false,
            None,
        )
        .await;
        assert_eq!(disabled.status, "error");
        assert_eq!(disabled.new_status.as_deref(), Some("disabled"));
        assert!(
            disabled
                .message
                .unwrap()
                .contains("durable state could not be saved")
        );
        assert!(store.lock().await.get(config.id.as_str()).is_none());
        assert!(
            store
                .lock()
                .await
                .automatic_network_permit(config.id.as_str())
                .is_none()
        );
        for _ in 0..2 {
            let enabled = handle_worker_enable(&context, &config.id).await;
            assert_eq!(enabled.status, "error");
            assert!(
                enabled
                    .message
                    .unwrap()
                    .contains("Could not clear durable disable")
            );
            assert!(
                store
                    .lock()
                    .await
                    .automatic_network_permit(config.id.as_str())
                    .is_none()
            );
        }
        std::fs::rename(&path, directory.path().join("blocked-admin-path")).unwrap();
        assert_eq!(
            handle_worker_enable(&context, &config.id).await.status,
            "ok"
        );
        assert!(
            store
                .lock()
                .await
                .automatic_network_permit(config.id.as_str())
                .is_some()
        );
        assert!(
            old_permit
                .run(async { panic!("an old permission survived disable/enable") })
                .await
                .is_none()
        );
        assert!(
            AdminDisableStore::try_load(&path)
                .unwrap()
                .get(config.id.as_str())
                .is_none()
        );
        assert!(context.pool.get(&config.id).await.is_none());
        assert_eq!(
            context.pool.recovered_absent_slots.read().await[&config.id],
            3
        );
        assert!(context.history.active_build(build).is_some());
        assert!(context.history.active_build(peer).is_some());
    }

    #[tokio::test]
    async fn offline_worker_absent_administration_rejects_unknown_but_accepts_retained_intent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let mut persisted = AdminDisableStore::with_path(&path);
        persisted
            .upsert(rch_common::bypass_record::AdminDisableRecord {
                worker_id: "remembered".into(),
                reason: Some("hardware maintenance".into()),
                disabled_unix_ms: 1,
                expires_unix_ms: None,
            })
            .unwrap();
        drop(persisted);
        let store = Arc::new(Mutex::new(AdminDisableStore::try_load(&path).unwrap()));
        let pool = WorkerPool::new().with_admin_disable_store(store.clone());
        let mut context = crate::test_daemon_context(pool.clone());
        context.admin_disable_store = Some(store.clone());
        let before = std::fs::read(&path).unwrap();
        let unknown = WorkerId::new("never-configured-or-owned");
        assert_eq!(
            handle_worker_disable(&context, &unknown, None, false, None)
                .await
                .status,
            "error"
        );
        assert_eq!(
            handle_worker_enable(&context, &unknown).await.status,
            "error"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(
            store
                .lock()
                .await
                .effective_disable(unknown.as_str())
                .is_none()
        );
        let known = WorkerId::new("remembered");
        let refreshed =
            handle_worker_disable(&context, &known, Some("still offline".into()), true, None).await;
        assert_eq!(refreshed.status, "ok");
        assert_eq!(refreshed.active_slots, Some(0));
        assert_eq!(
            store
                .lock()
                .await
                .get(known.as_str())
                .unwrap()
                .reason
                .as_deref(),
            Some("still offline")
        );
        let enabled = handle_worker_enable(&context, &known).await;
        assert_eq!(enabled.status, "ok");
        assert_eq!(enabled.active_slots, Some(0));
        assert!(pool.is_empty());
        assert!(AdminDisableStore::try_load(&path).unwrap().all().is_empty());
    }

    #[tokio::test]
    async fn pinned_only_removed_before_first_build_can_be_enabled_or_disabled() {
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let path = directory.path().join("admin.json");
        let mut persisted = AdminDisableStore::with_path(&path);
        persisted.set_pinned_only("clear", true).unwrap();
        persisted.set_pinned_only("replace", true).unwrap();
        let store = Arc::new(Mutex::new(AdminDisableStore::try_load(&path).unwrap()));
        let pool = WorkerPool::new().with_admin_disable_store(store.clone());
        let mut context = crate::test_daemon_context(pool.clone());
        context.admin_disable_store = Some(store);
        let enabled = handle_worker_enable(&context, &WorkerId::new("clear")).await;
        assert_eq!(enabled.status, "ok");
        let after_enable = AdminDisableStore::try_load(&path).unwrap();
        assert!(!after_enable.pinned_only("clear"));
        assert!(after_enable.pinned_only("replace"));
        let disabled =
            handle_worker_disable(&context, &WorkerId::new("replace"), None, false, None).await;
        assert_eq!(disabled.status, "ok");
        let after_disable = AdminDisableStore::try_load(&path).unwrap();
        assert!(!after_disable.pinned_only("replace"));
        assert!(after_disable.effective_disable("replace").is_some());
        assert!(pool.is_empty());
        let file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(file["schema_version"], 1);
    }

    #[tokio::test]
    async fn offline_worker_historical_administration_serializes_reintroduction() {
        for enabling in [false, true] {
            let (_directory, context, config, build, peer) =
                removed_worker_administration_fixture(enabling).await;
            let store = context.admin_disable_store.as_ref().unwrap();
            let durable = store.lock().await;
            let transition = async {
                if enabling {
                    handle_worker_enable(&context, &config.id).await
                } else {
                    handle_worker_disable(
                        &context,
                        &config.id,
                        Some("operator".into()),
                        false,
                        None,
                    )
                    .await
                }
            };
            tokio::pin!(transition);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(transition.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            let replacement = WorkerConfig {
                host: "replacement.example.invalid".into(),
                ..config.clone()
            };
            let addition = context.pool.add_worker(replacement.clone());
            tokio::pin!(addition);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(addition.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            drop(durable);
            let (response, ()) = tokio::time::timeout(Duration::from_secs(1), async {
                tokio::join!(transition, addition)
            })
            .await
            .expect("historical administration and registration must complete");
            assert_eq!(response.status, "ok");
            let current = context.pool.get(&config.id).await.unwrap();
            assert_eq!(current.is_disabled().await, !enabling);
            assert_eq!(current.config.read().await.host, replacement.host);
            assert_eq!(current.used_slots(), 3);
            assert!(context.pool.recovered_absent_slots.read().await.is_empty());
            assert_eq!(
                context
                    .history
                    .active_build(build)
                    .unwrap()
                    .worker_endpoint
                    .unwrap()
                    .config
                    .host,
                config.host
            );
            assert!(context.history.active_build(peer).is_some());
            assert_eq!(
                context
                    .pool
                    .get(&WorkerId::new("peer"))
                    .await
                    .unwrap()
                    .used_slots(),
                2
            );
        }
    }

    #[tokio::test]
    async fn offline_worker_failed_durable_disable_stops_live_network_but_reports_error() {
        let directory = tempfile::tempdir().unwrap();
        let pool = WorkerPool::new();
        pool.add_worker(recovered_worker_config("disabled", 4))
            .await;
        let worker = pool.get(&WorkerId::new("disabled")).await.unwrap();
        let mut old_probe = worker.background_probe().await.unwrap();
        let mut context = crate::test_daemon_context(pool);
        // A directory cannot be atomically replaced with the state document.
        context.admin_disable_store = Some(Arc::new(Mutex::new(AdminDisableStore::with_path(
            directory.path(),
        ))));
        let response = handle_worker_disable(
            &context,
            &WorkerId::new("disabled"),
            Some("operator".into()),
            false,
            None,
        )
        .await;
        assert_eq!(response.status, "error");
        assert_eq!(response.new_status.as_deref(), Some("disabled"));
        assert!(worker.is_disabled().await);
        assert!(
            old_probe
                .run(async { panic!("disabled operation dialed") })
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn offline_worker_failed_disable_survives_inventory_replacement_in_this_daemon() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let store = Arc::new(Mutex::new(AdminDisableStore::with_path(&path)));
        let pool = WorkerPool::new()
            .with_connection_monitoring()
            .with_admin_disable_store(store.clone());
        let config = recovered_worker_config("failed-save", 4);
        let id = config.id.clone();
        pool.add_worker(config.clone()).await;
        let original = pool.get(&id).await.unwrap();
        let mut context = crate::test_daemon_context(pool.clone());
        context.admin_disable_store = Some(store.clone());
        std::fs::create_dir(&path).unwrap();
        let response = handle_worker_disable(
            &context,
            &id,
            Some("operator: powered off".into()),
            false,
            None,
        )
        .await;
        assert_eq!(
            response.status, "error",
            "failed save must remain visible to the operator"
        );
        assert!(store.lock().await.get(id.as_str()).is_none());
        assert!(original.is_disabled().await);
        assert!(pool.remove_worker(&id).await);
        pool.add_worker(config.clone()).await;
        let replacement = pool.get(&id).await.unwrap();
        assert!(!Arc::ptr_eq(&original, &replacement));
        assert!(replacement.is_disabled().await);
        assert_eq!(
            replacement.disabled_reason().await.as_deref(),
            Some("operator: powered off")
        );
        assert!(replacement.background_probe().await.is_none());
        assert!(
            replacement
                .health_probe_permit(Duration::from_secs(30), &CircuitBreakerConfig::default())
                .await
                .is_none()
        );
        assert!(
            store
                .lock()
                .await
                .automatic_network_permit(id.as_str())
                .is_none()
        );

        // This was deliberately not a successful durable disable. After the
        // obstruction is moved away, restart sees the unchanged empty disk
        // state; retaining live intent must not invent a persistence guarantee.
        std::fs::rename(&path, directory.path().join("obstruction")).unwrap();
        let restarted = WorkerPool::new()
            .with_connection_monitoring()
            .with_admin_disable_store(Arc::new(Mutex::new(
                AdminDisableStore::try_load(&path).unwrap(),
            )));
        restarted.add_worker(config).await;
        let after_restart = restarted.get(&id).await.unwrap();
        assert!(!after_restart.is_disabled().await);
        assert!(
            after_restart
                .health_probe_permit(Duration::from_secs(30), &CircuitBreakerConfig::default())
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_freshly_added_worker_gets_no_slots_until_its_disk_is_measured() {
        // Daemon startup: every worker is re-added with unknown disk. Without
        // the hold, a 12 GB-free worker took its full ceiling and one source
        // sync filled it (2026-10-16).
        let selection = rch_common::SelectionConfig {
            min_free_gb: Some(10.0),
            disk_gb_per_slot: 5.0,
            ..Default::default()
        };
        let pool = WorkerPool::with_selection_config(&selection)
            .with_unmeasured_capacity_hold(std::time::Duration::from_secs(120));
        pool.add_worker(recovered_worker_config("unmeasured", 3))
            .await;
        let worker = pool.get(&WorkerId::new("unmeasured")).await.unwrap();
        assert_eq!(worker.effective_total_slots().await, 0);
        assert_eq!(worker.available_slots().await, 0);
        assert!(!worker.reserve_slots(1).await);
        // Startup re-adoption of durable ownership is not an admission.
        worker.restore_slots(1).unwrap();
        assert_eq!(worker.used_slots(), 1);

        // The first sample ends the hold and the normal disk math applies:
        // floor((22 - 10) / 5) = 2 of 3.
        worker
            .set_pressure_assessment(PressureAssessment {
                state: crate::disk_pressure::PressureState::Warning,
                telemetry_fresh: true,
                disk_free_gb: Some(22.0),
                ..Default::default()
            })
            .await;
        assert_eq!(worker.effective_total_slots().await, 2);
        assert!(worker.reserve_slots(1).await);

        // A worker whose telemetry never arrives regains the configured
        // ceiling once the hold lapses (the previous behaviour).
        pool.add_worker(recovered_worker_config("never-measured", 3))
            .await;
        let silent = pool.get(&WorkerId::new("never-measured")).await.unwrap();
        assert_eq!(silent.effective_total_slots().await, 0);
        silent.hold_until_capacity_measured(std::time::Duration::ZERO);
        assert_eq!(silent.effective_total_slots().await, 3);

        // Pools built without a hold (tests, embedded use) are unchanged.
        let plain = WorkerPool::with_selection_config(&selection);
        plain.add_worker(recovered_worker_config("plain", 3)).await;
        let plain = plain.get(&WorkerId::new("plain")).await.unwrap();
        assert_eq!(plain.effective_total_slots().await, 3);
    }

    #[tokio::test]
    async fn other_dispatchers_cpu_slots_make_a_worker_busy_until_they_finish() {
        let worker = WorkerState::new(recovered_worker_config("shared", 8));
        // Disk alone allows all eight slots.
        let report = |cpu: Option<(u32, u64)>| WorkerCapabilities {
            build_disk_free_gb: Some(200.0),
            build_disk_total_gb: Some(400.0),
            build_cpu_reservation_v1: cpu.map(|(capacity_slots, reserved_slots)| {
                rch_common::types::BuildCpuReservation {
                    capacity_slots,
                    reserved_slots,
                }
            }),
            ..Default::default()
        };
        let slots = async || {
            (
                worker.effective_total_slots().await,
                worker.available_slots().await,
            )
        };

        // Ten CPU slots, five held by others: three of this daemon's eight
        // would be refused after their upload.
        assert_eq!(worker.last_slots_elsewhere().await, None);
        worker.set_capabilities(report(Some((10, 5)))).await;
        assert_eq!(slots().await, (8, 5));
        assert_eq!(worker.last_slots_elsewhere().await, Some(5));
        let endpoint = worker.endpoint_snapshot().await;
        let request = execution_request(RequiredRuntime::None);
        let requirements = ExecutionRequirements::new(&request);
        let admit = async |count| {
            worker
                .reserve_slots_for_endpoint(count, &endpoint, &requirements)
                .await
                .is_some()
        };
        assert!(!worker.reserve_slots(6).await);
        assert!(!admit(6).await);
        assert!(admit(4).await);
        assert_eq!(slots().await, (8, 1));

        // Once this daemon's four slots appear in the report they are not
        // charged twice.
        worker.set_capabilities(report(Some((10, 9)))).await;
        assert_eq!(slots().await, (8, 1));
        assert_eq!(worker.last_slots_elsewhere().await, Some(5));
        // A build that ends during the probe was still in its report.
        let context = worker.capability_probe_context().await;
        worker.release_slots(4).await;
        assert!(
            worker
                .publish_capabilities(context, report(Some((10, 9))))
                .await
        );
        assert_eq!(slots().await, (8, 5));

        // Others can fill the worker, even past its capacity. It is busy, not
        // too small, so a request may wait for it.
        worker.set_capabilities(report(Some((10, 12)))).await;
        assert_eq!(slots().await, (8, 0));
        assert!(!worker.reserve_slots(1).await);
        worker.set_capabilities(report(Some((10, 0)))).await;
        assert_eq!(slots().await, (8, 8));

        // The worker's capacity itself is a lasting limit.
        worker.set_capabilities(report(Some((6, 0)))).await;
        assert_eq!(slots().await, (6, 6));

        // No report, an expired one, or one a later event superseded: the
        // daemon's own view.
        worker.set_capabilities(report(None)).await;
        assert_eq!(slots().await, (8, 8));
        assert_eq!(worker.last_slots_elsewhere().await, None);
        let mut expired = worker.capability_probe_context().await;
        expired.started_at = Instant::now() - Duration::from_secs(91);
        assert!(
            worker
                .publish_capabilities(expired, report(Some((10, 10))))
                .await
        );
        assert_eq!(slots().await, (8, 8));
        worker.set_capabilities(report(Some((10, 10)))).await;
        assert_eq!(slots().await, (8, 0));
        assert!(
            worker
                .invalidate_disk_capacity_for_endpoint(&endpoint)
                .await
        );
        assert_eq!(slots().await, (8, 8));
        // The status keeps the last count: a client asks right after a refusal
        // whether the worker reports one at all (bd-is4t8).
        assert_eq!(worker.last_slots_elsewhere().await, Some(10));
    }

    /// bd-ljbuy: a report names the pools of all builds, not whose they are,
    /// and it is a moment old when it arrives.
    #[tokio::test]
    async fn a_reported_target_pool_is_somebody_elses_unless_this_daemon_built_in_it() {
        use rch_common::pooled_target_key::{overlay_build_identity, overlay_pool_digits};
        let pool = WorkerPool::new();
        pool.add_worker(recovered_worker_config("shared", 8)).await;
        let worker = pool.get(&WorkerId::new("shared")).await.unwrap();
        let history = Arc::new(crate::history::BuildHistory::new(10));
        pool.set_build_history(Arc::clone(&history));
        let dev = overlay_pool_digits("dev");
        let report = || WorkerCapabilities {
            build_disk_free_gb: Some(200.0),
            build_disk_total_gb: Some(400.0),
            build_overlay_pools_v1: vec![dev.clone()],
            ..Default::default()
        };
        let elsewhere = async || worker.overlay_pool_used_elsewhere(&dev).await;
        let publish = async |context| assert!(worker.publish_capabilities(context, report()).await);
        let start = |on: &str| {
            let identity = overlay_build_identity("app", Some("dev"), &blake3::hash(b"job"));
            let build = history.start_active_build(
                identity,
                on.into(),
                "cargo test".into(),
                1,
                2,
                rch_common::BuildLocation::Remote,
            );
            build.id
        };
        let end = |build| {
            history
                .finish_active_build(build, 0, Some(5), None, None)
                .expect("the build was active");
        };

        assert!(!elsewhere().await, "no report yet");
        publish(worker.capability_probe_context().await).await;
        assert!(elsewhere().await);
        let other = overlay_pool_digits("release");
        assert!(!worker.overlay_pool_used_elsewhere(&other).await);

        // Our build ran when the probe started, and is over when it arrives.
        let build = start("shared");
        let context = worker.capability_probe_context().await;
        end(build);
        publish(context).await;
        assert!(!elsewhere().await);
        // Our build began after the probe did.
        let context = worker.capability_probe_context().await;
        let build = start("shared");
        publish(context).await;
        end(build);
        assert!(!elsewhere().await);
        // Our build of the pool on another worker explains nothing here.
        let build = start("another");
        publish(worker.capability_probe_context().await).await;
        assert!(elsewhere().await);
        end(build);

        // An old report says nothing about now.
        let mut expired = worker.capability_probe_context().await;
        expired.started_at = Instant::now() - Duration::from_secs(91);
        publish(expired).await;
        assert!(!elsewhere().await);
    }

    /// bd-zuqsa: orders of refusals and reports that the selection test in
    /// api.rs does not cover.
    #[tokio::test]
    async fn a_disk_hold_weighs_each_refusal_against_the_next_ledger_report() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let minutes = |count: u64| Duration::from_secs(count * 60);
        // Every refused build asked for 20 GiB above a 10 GiB floor, so 75 GiB
        // free has room beside 1 reserved GiB, but not beside 46.
        let ledger = |reserved_gib: u64| WorkerCapabilities {
            build_disk_free_gb: Some(75.0),
            build_disk_total_gb: Some(900.0),
            build_disk_reservations_v1: vec![rch_common::types::BuildDiskReservation {
                free_bytes: 75 * GIB,
                reserved_bytes: reserved_gib * GIB,
                floor_bytes: 10 * GIB,
                written_bytes: 0,
            }],
            ..Default::default()
        };
        let held_gib = |worker: &WorkerState| {
            let generation = worker
                .endpoint_incarnation
                .generation
                .load(Ordering::Acquire);
            worker
                .foreign_disk_hold
                .lock()
                .unwrap()
                .filter(|held| held.charged(Instant::now(), generation))
                .map_or(0, |held| held.withheld_gib)
        };
        let refused = async |worker: &WorkerState, withheld_gib: u64, placed_at: Instant| {
            let endpoint = worker.endpoint_snapshot().await;
            let placement = RefusedDiskPlacement {
                growth_gib: 20,
                floor_gib: 10,
                disk: None,
                placed_at,
            };
            assert!(
                worker
                    .hold_foreign_disk_reservations(&endpoint, withheld_gib, placement)
                    .await
            );
            held_gib(worker)
        };
        let reported = async |worker: &WorkerState, reserved_gib: u64| {
            worker.set_capabilities(ledger(reserved_gib)).await;
            held_gib(worker)
        };
        let refused_once = async || {
            let worker = WorkerState::new(recovered_worker_config("held-worker", 8));
            assert_eq!(refused(&worker, 46, Instant::now()).await, 46);
            assert_eq!(reported(&worker, 1).await, 0);
            worker
        };
        let refused_twice = async || {
            let worker = refused_once().await;
            assert_eq!(refused(&worker, 46, Instant::now()).await, 46);
            assert_eq!(reported(&worker, 1).await, 46);
            worker
        };

        // A probe that was already running says nothing about the refusal.
        let worker = WorkerState::new(recovered_worker_config("held-worker", 8));
        let running = worker.capability_probe_context().await;
        assert_eq!(refused(&worker, 46, Instant::now()).await, 46);
        assert!(worker.publish_capabilities(running, ledger(1)).await);
        assert_eq!(held_gib(&worker), 46);
        assert_eq!(reported(&worker, 1).await, 0);

        // A hold that outlasts reports still ends once the ledger explains a
        // later refusal.
        let worker = refused_twice().await;
        assert_eq!(refused(&worker, 50, Instant::now()).await, 50);
        assert_eq!(reported(&worker, 46).await, 0);

        // Such a hold is renewed by a smaller shortfall too, at its own size.
        let worker = refused_twice().await;
        worker.age_foreign_disk_hold(minutes(6));
        assert_eq!(refused(&worker, 30, Instant::now()).await, 46);
        worker.age_foreign_disk_hold(minutes(6));
        assert_eq!(reported(&worker, 1).await, 46);

        // The second refusal counts even if a build placed before the first
        // report is refused right after it, whichever shortfall is larger.
        for (shortfall_gib, held_after) in [(30, 46), (60, 60)] {
            let before_report = Instant::now();
            let worker = refused_once().await;
            assert_eq!(refused(&worker, 46, Instant::now()).await, 46);
            assert_eq!(
                refused(&worker, shortfall_gib, before_report).await,
                held_after
            );
            assert_eq!(reported(&worker, 1).await, held_after);
        }

        // Unexplained refusals more than 10 minutes apart do not add up, and
        // the later one starts a new count.
        let worker = refused_once().await;
        worker.age_foreign_disk_hold(minutes(11));
        assert_eq!(refused(&worker, 46, Instant::now()).await, 46);
        assert_eq!(reported(&worker, 1).await, 0);
        assert_eq!(refused(&worker, 46, Instant::now()).await, 46);
        assert_eq!(reported(&worker, 1).await, 46);
    }

    /// bd-m4cd8: a refusal under the staging share says nothing about the
    /// projects disk of the same worker, nor the other way round.
    #[tokio::test]
    async fn a_disk_hold_keeps_builds_off_the_refused_disk_only() {
        use crate::disk_pressure::DiskHeadroomAdmission;
        use rch_common::types::{BuildCpuReservation, SeparateStagingDisk, StagingDiskProbe};
        let (projects, staging) = (Some(BuildDisk::Projects), Some(BuildDisk::Staging));
        let mut config = recovered_worker_config("two-disks", 8);
        config.remote_base = Some("/mnt/share/rch".into());
        let report = |told_apart: bool| WorkerCapabilities {
            build_disk_free_gb: Some(75.0),
            build_disk_total_gb: Some(900.0),
            staging_disk: Some(StagingDiskProbe {
                root: "/mnt/share/rch".into(),
                free_gb: Some(75.0),
                total_gb: Some(900.0),
            }),
            separate_staging_disk_v1: told_apart.then(SeparateStagingDisk::default),
            // Shows that the worker's ledger was read.
            build_cpu_reservation_v1: Some(BuildCpuReservation {
                capacity_slots: 8,
                reserved_slots: 0,
            }),
            ..Default::default()
        };
        // Whether 20 GiB above a floor of 10 fit on each disk, and on both.
        let fits = async |worker: &WorkerState| {
            let sample = worker.admission_disk_capacity().await.unwrap();
            [projects, staging, None].map(|disk| {
                let build = DiskHeadroomAdmission {
                    requested_gib: 20,
                    floor_gib: 10,
                    capacity: Some(sample.clone().on(disk)),
                    warm_policy: None,
                };
                build.check("two-disks", 0).is_ok()
            })
        };
        let refuse = async |worker: &WorkerState, disk, withheld_gib| {
            let endpoint = worker.endpoint_snapshot().await;
            let refused = RefusedDiskPlacement {
                growth_gib: 20,
                floor_gib: 10,
                disk,
                placed_at: Instant::now(),
            };
            assert!(
                worker
                    .hold_foreign_disk_reservations(&endpoint, withheld_gib, refused)
                    .await
            );
        };
        for (told_apart, disk, after) in [
            (true, projects, [false, true, false]),
            (true, staging, [true, false, false]),
            (true, None, [false; 3]),
            (false, None, [false; 3]),
        ] {
            let worker = WorkerState::new(config.clone());
            worker.set_capabilities(report(told_apart)).await;
            assert_eq!(fits(&worker).await, [true; 3]);
            refuse(&worker, disk, 46).await;
            assert_eq!(fits(&worker).await, after, "{told_apart} {disk:?}");
            worker.set_capabilities(report(told_apart)).await;
            assert_eq!(fits(&worker).await, [true; 3], "the ledger has room");
        }

        // The larger of two guesses stays only if both are about one disk.
        let worker = WorkerState::new(config);
        worker.set_capabilities(report(true)).await;
        refuse(&worker, projects, 60).await;
        refuse(&worker, projects, 46).await;
        let held = || worker.foreign_disk_hold.lock().unwrap().unwrap();
        assert_eq!((held().withheld_gib, held().refused.disk), (60, projects));
        refuse(&worker, staging, 46).await;
        assert_eq!((held().withheld_gib, held().refused.disk), (46, staging));
        assert_eq!(fits(&worker).await, [true, false, false]);
    }

    #[tokio::test]
    async fn declared_disk_budget_observation_is_live_and_invalidated_by_capability_updates() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};
        let worker = WorkerState::new(recovered_worker_config("disk-worker", 8));
        assert!(worker.disk_capacity_observation().await.is_none());
        worker
            .set_capabilities(WorkerCapabilities {
                build_disk_free_gb: Some(80.0),
                build_disk_total_gb: Some(100.0),
                ..Default::default()
            })
            .await;
        let first = DiskHeadroomAdmission {
            requested_gib: 64,
            floor_gib: 0,
            warm_policy: None,
            capacity: worker.disk_capacity_observation().await,
        };
        assert!(first.check("disk-worker", 0).is_ok());
        // A CPU/pressure cycle cannot manufacture or refresh disk evidence.
        worker
            .set_pressure_assessment(PressureAssessment {
                state: crate::disk_pressure::PressureState::Healthy,
                telemetry_fresh: true,
                build_disk_free_gb: Some(1_000.0),
                ..Default::default()
            })
            .await;
        assert!(first.check("disk-worker", 17).is_err());
        worker
            .set_capabilities(WorkerCapabilities {
                build_disk_free_gb: Some(51.0),
                build_disk_total_gb: Some(100.0),
                ..Default::default()
            })
            .await;
        assert_eq!(
            first.check("disk-worker", 0),
            Err(DiskHeadroomRejection::Stale)
        );
        let second = DiskHeadroomAdmission {
            requested_gib: 64,
            floor_gib: 0,
            warm_policy: None,
            capacity: worker.disk_capacity_observation().await,
        };
        assert!(matches!(
            second.check("disk-worker", 0),
            Err(DiskHeadroomRejection::Insufficient { .. })
        ));
        worker.set_capabilities(WorkerCapabilities::default()).await;
        assert!(worker.disk_capacity_observation().await.is_none());
        assert_eq!(
            second.check("disk-worker", 0),
            Err(DiskHeadroomRejection::Stale)
        );
        worker
            .set_pressure_assessment(PressureAssessment {
                telemetry_fresh: true,
                ..Default::default()
            })
            .await;
        assert!(worker.disk_capacity_observation().await.is_none());
        worker
            .set_capabilities(WorkerCapabilities {
                build_disk_free_gb: Some(80.0),
                build_disk_total_gb: Some(100.0),
                ..Default::default()
            })
            .await;
        let before_reload = DiskHeadroomAdmission {
            requested_gib: 64,
            floor_gib: 0,
            warm_policy: None,
            capacity: worker.disk_capacity_observation().await,
        };
        let mut config = recovered_worker_config("disk-worker", 8);
        config.host = "different-host".into();
        worker.update_config(config).await;
        assert_eq!(
            before_reload.check("disk-worker", 0),
            Err(DiskHeadroomRejection::Stale)
        );
        assert!(
            WorkerState::new(recovered_worker_config("disk-worker", 8))
                .disk_capacity_observation()
                .await
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn capability_publication_requires_time_remaining_after_all_destination_locks() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};

        for scale in [1.0, 2.0, 10.0] {
            let policy = rch_common::timing::TimingScale::try_from(scale).unwrap();
            let allowance = policy.duration(Duration::from_secs(2));
            for elapsed in [
                allowance - Duration::from_millis(1),
                allowance,
                allowance + Duration::from_millis(1),
            ] {
                let worker = WorkerState::new(recovered_worker_config("disk-deadline", 8));
                let capabilities = |free| WorkerCapabilities {
                    build_disk_free_gb: Some(free),
                    build_disk_total_gb: Some(100.0),
                    ..Default::default()
                };
                worker.set_capabilities(capabilities(51.0)).await;
                worker
                    .record_toolchain_preflight("stable".into(), true, None)
                    .await;
                let old_budget = DiskHeadroomAdmission {
                    requested_gib: 64,
                    floor_gib: 0,
                    warm_policy: None,
                    capacity: worker.disk_capacity_observation().await,
                };
                let context = worker
                    .capability_probe_context()
                    .await
                    .with_deadline(tokio::time::Instant::now() + allowance);
                // Queue at the last destination lock. Neither capabilities,
                // disk generation nor capacity may change before this lock.
                let disk_guard = worker.disk_capacity_observation.write().await;
                let mut publication =
                    Box::pin(worker.publish_capabilities(context, capabilities(90.0)));
                std::future::poll_fn(|cx| {
                    assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                tokio::time::advance(elapsed).await;
                drop(disk_guard);
                let accepted = publication.await;
                assert_eq!(accepted, elapsed < allowance, "scale={scale}");
                assert_eq!(
                    worker.toolchain_preflight_status("stable").await.is_none(),
                    accepted,
                    "only an accepted publication may revoke execution evidence"
                );
                if accepted {
                    assert_eq!(
                        old_budget.check("disk-deadline", 0),
                        Err(DiskHeadroomRejection::Stale)
                    );
                    assert_eq!(worker.capabilities().await.build_disk_free_gb, Some(90.0));
                } else {
                    assert!(
                        matches!(
                            old_budget.check("disk-deadline", 0),
                            Err(DiskHeadroomRejection::Insufficient { .. })
                        ),
                        "expiry must retain the previous complete capacity observation"
                    );
                    assert_eq!(worker.capabilities().await.build_disk_free_gb, Some(51.0));
                }
                let current_budget = DiskHeadroomAdmission {
                    requested_gib: 64,
                    floor_gib: 0,
                    warm_policy: None,
                    capacity: worker.disk_capacity_observation().await,
                };
                assert_eq!(
                    current_budget.check("disk-deadline", 0).is_ok(),
                    accepted,
                    "an expired generous observation must never fund new admission"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_capability_publication_preserves_old_evidence_and_allows_recovery() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};

        let worker = WorkerState::new(recovered_worker_config("disk-cancelled", 8));
        let capabilities = |free| WorkerCapabilities {
            build_disk_free_gb: Some(free),
            build_disk_total_gb: Some(100.0),
            ..Default::default()
        };
        worker.set_capabilities(capabilities(51.0)).await;
        worker
            .record_toolchain_preflight("stable".into(), false, Some("old failure".into()))
            .await;
        let old_preflight = worker.toolchain_preflight_status("stable").await.unwrap();
        let old_budget = DiskHeadroomAdmission {
            requested_gib: 64,
            floor_gib: 0,
            warm_policy: None,
            capacity: worker.disk_capacity_observation().await,
        };
        let context = worker
            .capability_probe_context()
            .await
            .with_deadline(tokio::time::Instant::now() + Duration::from_secs(20));
        let disk_guard = worker.disk_capacity_observation.write().await;
        let mut publication = Box::pin(worker.publish_capabilities(context, capabilities(90.0)));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        // Drop the owned future itself, while its final lock is still queued.
        drop(publication);
        drop(disk_guard);
        assert!(matches!(
            old_budget.check("disk-cancelled", 0),
            Err(DiskHeadroomRejection::Insufficient { .. })
        ));
        assert_eq!(worker.capabilities().await.build_disk_free_gb, Some(51.0));
        assert_eq!(
            worker.toolchain_preflight_status("stable").await,
            Some(old_preflight),
            "cancellation cannot partially invalidate preflight evidence"
        );

        let fresh_context = worker
            .capability_probe_context()
            .await
            .with_deadline(tokio::time::Instant::now() + Duration::from_secs(1));
        assert!(
            worker
                .publish_capabilities(fresh_context, capabilities(90.0))
                .await
        );
        assert_eq!(
            old_budget.check("disk-cancelled", 0),
            Err(DiskHeadroomRejection::Stale),
            "only the later complete publication may revoke the old token"
        );
        assert!(
            DiskHeadroomAdmission {
                requested_gib: 64,
                floor_gib: 0,
                warm_policy: None,
                capacity: worker.disk_capacity_observation().await,
            }
            .check("disk-cancelled", 0)
            .is_ok()
        );
    }

    #[tokio::test]
    async fn declared_disk_budget_probe_cannot_publish_after_retarget_or_newer_probe() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};
        let worker = WorkerState::new(recovered_worker_config("disk-worker", 8));
        let old_endpoint = worker.capability_probe_context().await;
        let mut new_config = recovered_worker_config("disk-worker", 8);
        new_config.host = "new-host".into();
        worker.update_config(new_config).await;
        let caps = |free| WorkerCapabilities {
            build_disk_free_gb: Some(free),
            build_disk_total_gb: Some(100.0),
            ..Default::default()
        };
        assert!(!worker.publish_capabilities(old_endpoint, caps(90.0)).await);
        assert!(worker.disk_capacity_observation().await.is_none());
        assert!(worker.capabilities().await.build_disk_free_gb.is_none());
        let superseded = worker.capability_probe_context().await;
        let current = worker.capability_probe_context().await;
        assert!(worker.publish_capabilities(current, caps(51.0)).await);
        assert!(!worker.publish_capabilities(superseded, caps(90.0)).await);
        assert_eq!(worker.capabilities().await.build_disk_free_gb, Some(51.0));
        let mut delayed = worker.capability_probe_context().await;
        delayed.started_at = Instant::now() - Duration::from_secs(91);
        assert!(worker.publish_capabilities(delayed, caps(90.0)).await);
        assert_eq!(
            DiskHeadroomAdmission {
                requested_gib: 64,
                floor_gib: 0,
                warm_policy: None,
                capacity: worker.disk_capacity_observation().await,
            }
            .check("disk-worker", 0),
            Err(DiskHeadroomRejection::Stale),
            "probe duration is part of age"
        );
    }

    #[tokio::test]
    async fn fresh_pressure_does_not_fund_stale_large_disk_capacity() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};
        let worker = WorkerState::new(test_config("stale-large-disk"));
        let caps = WorkerCapabilities {
            disk_free_gb: Some(30.0),
            disk_total_gb: Some(900.0),
            build_disk_free_gb: Some(30.0),
            build_disk_total_gb: Some(900.0),
            ..Default::default()
        };
        let mut delayed = worker.capability_probe_context().await;
        delayed.started_at = Instant::now() - Duration::from_secs(91);
        assert!(worker.publish_capabilities(delayed, caps.clone()).await);
        let mut cpu_refresh = worker.pressure_assessment().await;
        cpu_refresh.telemetry_age_secs = Some(0);
        cpu_refresh.telemetry_fresh = true;
        cpu_refresh.disk_io_util_pct = Some(0.0);
        cpu_refresh.memory_pressure = Some(10.0);
        cpu_refresh.evaluated_at_unix_ms = current_unix_ms();
        worker.set_pressure_assessment(cpu_refresh).await;
        assert_eq!(
            worker.pressure_assessment().await.state,
            PressureState::Warning
        );
        let mut budget = DiskHeadroomAdmission {
            requested_gib: 20,
            floor_gib: 10,
            warm_policy: None,
            capacity: worker.disk_capacity_observation().await,
        };
        assert_eq!(
            budget.check("stale-large-disk", 0),
            Err(DiskHeadroomRejection::Stale)
        );

        worker.set_capabilities(caps).await;
        assert_eq!(
            budget.check("stale-large-disk", 0),
            Err(DiskHeadroomRejection::Stale)
        );
        budget.capacity = worker.disk_capacity_observation().await;
        assert!(budget.check("stale-large-disk", 0).is_ok());
        assert!(matches!(
            budget.check("stale-large-disk", 1),
            Err(DiskHeadroomRejection::Insufficient { .. })
        ));
    }

    #[tokio::test]
    async fn absent_reservations_are_invisible_until_reintroduced_with_usage() {
        let pool = WorkerPool::new();
        let id = WorkerId::new("returning");
        assert!(!pool.restore_recovered_slots(&id, 2).await.unwrap());
        assert!(!pool.restore_recovered_slots(&id, 3).await.unwrap());
        assert!(pool.is_empty());
        assert!(pool.get(&id).await.is_none());
        assert!(pool.all_workers().await.is_empty());
        assert!(pool.healthy_workers().await.is_empty());

        pool.add_worker(recovered_worker_config(id.as_str(), 8))
            .await;
        let worker = pool.get(&id).await.unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(worker.used_slots(), 5);
        assert_eq!(worker.available_slots().await, 3);
        assert!(!worker.reserve_slots(4).await);
        assert!(worker.reserve_slots(3).await);
        assert_eq!(worker.used_slots(), 8);
        assert!(pool.recovered_absent_slots.read().await.is_empty());
    }

    #[tokio::test]
    async fn completion_before_reintroduction_releases_only_remaining_ownership() {
        for released in [2, 5] {
            let pool = WorkerPool::new();
            let id = WorkerId::new("returning");
            pool.restore_recovered_slots(&id, 5).await.unwrap();
            pool.clone().release_slots(&id, released).await;
            assert!(pool.is_empty());
            pool.add_worker(recovered_worker_config(id.as_str(), 8))
                .await;
            let worker = pool.get(&id).await.unwrap();
            assert_eq!(worker.used_slots(), 5 - released);
            assert_eq!(worker.available_slots().await, 3 + released);
        }
    }

    #[tokio::test]
    async fn restored_usage_can_exceed_new_capacity_and_is_not_applied_twice() {
        let pool = WorkerPool::new();
        let id = WorkerId::new("smaller");
        pool.restore_recovered_slots(&id, 6).await.unwrap();
        pool.add_worker(recovered_worker_config(id.as_str(), 2))
            .await;
        let worker = pool.get(&id).await.unwrap();
        assert_eq!(worker.used_slots(), 6);
        assert_eq!(worker.available_slots().await, 0);
        assert!(!worker.reserve_slots(1).await);

        pool.add_worker(recovered_worker_config(id.as_str(), 8))
            .await;
        assert!(Arc::ptr_eq(&worker, &pool.get(&id).await.unwrap()));
        assert_eq!(worker.used_slots(), 6);
        pool.release_slots(&id, 4).await;
        assert_eq!(worker.used_slots(), 2);
        assert_eq!(worker.available_slots().await, 6);
        pool.add_worker(recovered_worker_config(id.as_str(), 8))
            .await;
        assert_eq!(worker.used_slots(), 2);
    }

    #[tokio::test]
    async fn configured_and_absent_workers_share_checked_reconstruction() {
        for configured in [false, true] {
            let pool = WorkerPool::new();
            let id = WorkerId::new("overflow");
            if configured {
                pool.add_worker(recovered_worker_config(id.as_str(), 8))
                    .await;
            }
            assert_eq!(
                pool.restore_recovered_slots(&id, u32::MAX).await.unwrap(),
                configured
            );
            assert!(pool.restore_recovered_slots(&id, 1).await.is_err());
            if !configured {
                pool.add_worker(recovered_worker_config(id.as_str(), 8))
                    .await;
            }
            let worker = pool.get(&id).await.unwrap();
            assert_eq!(worker.used_slots(), u32::MAX);
            assert_eq!(worker.available_slots().await, 0);
            pool.release_slots(&id, u32::MAX).await;
            assert_eq!(worker.used_slots(), 0);
            assert_eq!(worker.available_slots().await, 8);
        }
    }

    #[tokio::test]
    async fn missing_release_and_zero_reconstruction_cannot_create_inventory() {
        let pool = WorkerPool::new();
        let id = WorkerId::new("unknown");
        pool.release_slots(&id, 7).await;
        assert!(!pool.restore_recovered_slots(&id, 0).await.unwrap());
        assert!(pool.recovered_absent_slots.read().await.is_empty());
        assert!(pool.is_empty());
        pool.add_worker(recovered_worker_config(id.as_str(), 8))
            .await;
        assert_eq!(pool.get(&id).await.unwrap().used_slots(), 0);
    }

    #[tokio::test]
    async fn cancelled_reintroduction_cannot_drop_unpublished_reservations() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        let pool = WorkerPool::new();
        let id = WorkerId::new("cancelled-reload");
        pool.restore_recovered_slots(&id, 5).await.unwrap();
        let held = pool.recovered_absent_slots.write().await;
        let mut adding = Box::pin(pool.add_worker(recovered_worker_config(id.as_str(), 8)));
        poll_fn(|cx| {
            assert!(adding.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        // The registry write lock is retained while the transfer waits. No
        // selector can observe the newly allocated state with zero usage.
        assert!(pool.workers.try_read().is_err());
        drop(adding);
        assert_eq!(held.get(&id), Some(&5));
        drop(held);
        assert!(pool.get(&id).await.is_none());
        pool.add_worker(recovered_worker_config(id.as_str(), 8))
            .await;
        assert_eq!(pool.get(&id).await.unwrap().used_slots(), 5);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn concurrent_reintroductions_and_completion_never_reset_or_duplicate_usage() {
        for iteration in 0..16 {
            let pool = WorkerPool::new();
            let id = WorkerId::new(format!("race-{iteration}"));
            pool.restore_recovered_slots(&id, 6).await.unwrap();
            let barrier = Arc::new(tokio::sync::Barrier::new(3));
            let mut tasks = Vec::new();
            for operation in 0..3 {
                let pool = pool.clone();
                let id = id.clone();
                let barrier = Arc::clone(&barrier);
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    if operation == 0 {
                        pool.release_slots(&id, 2).await;
                    } else {
                        pool.add_worker(recovered_worker_config(id.as_str(), 8))
                            .await;
                    }
                }));
            }
            for task in tasks {
                tokio::time::timeout(std::time::Duration::from_secs(5), task)
                    .await
                    .unwrap()
                    .unwrap();
            }
            let worker = pool.get(&id).await.unwrap();
            assert_eq!(pool.len(), 1);
            assert_eq!(worker.used_slots(), 4);
            assert_eq!(worker.available_slots().await, 4);
            assert!(pool.recovered_absent_slots.read().await.is_empty());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn durable_ownership_survives_absent_worker_and_real_configuration_reload() {
        let directory = tempfile::tempdir().unwrap();
        let history_path = directory.path().join("history.jsonl");
        let workers_path = directory.path().join("workers.toml");
        let history = crate::history::BuildHistory::new(10).with_persistence(history_path.clone());
        let build = history.start_active_build(
            "recovered-project".into(),
            "returning".into(),
            "cargo check".into(),
            std::process::id(),
            5,
            rch_common::BuildLocation::Remote,
        );
        drop(history);
        let recovered = crate::history::BuildHistory::load_from_file(&history_path, 10).unwrap();
        let pool = WorkerPool::new();
        for active in recovered.active_builds() {
            assert!(
                !pool
                    .restore_recovered_slots(&WorkerId::new(&active.worker_id), active.slots)
                    .await
                    .unwrap()
            );
        }
        std::fs::write(&workers_path, "workers = []\n").unwrap();
        crate::reload::reload_workers(&pool, Some(&workers_path), true)
            .await
            .unwrap();
        assert!(pool.is_empty());
        assert!(recovered.active_build(build.id).is_some());

        std::fs::write(
            &workers_path,
            "[[workers]]\nid = 'returning'\nhost = '127.0.0.1'\nuser = 'user'\nidentity_file = '~/.ssh/id_rsa'\ntotal_slots = 8\n",
        )
        .unwrap();
        let change = crate::reload::reload_workers(&pool, Some(&workers_path), true)
            .await
            .unwrap();
        assert_eq!(change.added, 1);
        let worker = pool.get(&WorkerId::new("returning")).await.unwrap();
        assert_eq!(worker.used_slots(), 5);
        assert_eq!(worker.available_slots().await, 3);
        assert!(!worker.reserve_slots(4).await);

        let completed = recovered
            .complete_durable(
                build.id,
                "returning",
                None,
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
            .unwrap();
        pool.release_slots(&WorkerId::new("returning"), completed.0.slots)
            .await;
        assert_eq!(worker.used_slots(), 0);
        assert_eq!(worker.available_slots().await, 8);
        assert!(recovered.active_build(build.id).is_none());
    }

    // =========================================================================
    // Worker lifecycle type model (bd-session-history-remediation-ocv9i.1.1)
    // =========================================================================

    /// Every concrete failure class, for exhaustive bypass-attribution tests.
    const ALL_FAILURE_CLASSES: &[BypassFailureClass] = BypassFailureClass::ALL;

    #[test]
    fn lifecycle_new_is_active_healthy_and_schedulable() {
        let lc = WorkerLifecycle::new();
        assert_eq!(lc.admin, AdminIntent::Active);
        assert_eq!(lc.eligibility, EligibilityState::Healthy);
        assert_eq!(lc.bypass_cause, None);
        assert!(lc.is_schedulable());
        assert!(!lc.is_canary_pending());
        // Default must match new().
        assert_eq!(WorkerLifecycle::default(), lc);
    }

    #[test]
    fn lifecycle_from_worker_status_maps_both_axes() {
        let cases = [
            (
                WorkerStatus::Healthy,
                AdminIntent::Active,
                EligibilityState::Healthy,
            ),
            (
                WorkerStatus::Degraded,
                AdminIntent::Active,
                EligibilityState::Degraded,
            ),
            (
                WorkerStatus::Unreachable,
                AdminIntent::Active,
                EligibilityState::Unreachable,
            ),
            (
                WorkerStatus::Draining,
                AdminIntent::Draining,
                EligibilityState::Healthy,
            ),
            (
                WorkerStatus::Drained,
                AdminIntent::Drained,
                EligibilityState::Healthy,
            ),
            (
                WorkerStatus::Disabled,
                AdminIntent::Disabled,
                EligibilityState::Healthy,
            ),
        ];
        for (status, admin, eligibility) in cases {
            let lc = WorkerLifecycle::from_worker_status(status);
            assert_eq!(lc.admin, admin, "admin axis for {status:?}");
            assert_eq!(
                lc.eligibility, eligibility,
                "eligibility axis for {status:?}"
            );
        }
    }

    #[test]
    fn lifecycle_legacy_status_collapses_two_axes() {
        // Admin intent dominates.
        let disabled = WorkerLifecycle {
            admin: AdminIntent::Disabled,
            eligibility: EligibilityState::Healthy,
            bypass_cause: None,
        };
        assert_eq!(disabled.legacy_status(), WorkerStatus::Disabled);
        // New transient states map to their closest legacy equivalent.
        let bypassed = WorkerLifecycle {
            admin: AdminIntent::Active,
            eligibility: EligibilityState::TemporaryBypass,
            bypass_cause: Some(BypassFailureClass::Ssh),
        };
        assert_eq!(bypassed.legacy_status(), WorkerStatus::Unreachable);
        let canary = WorkerLifecycle {
            admin: AdminIntent::Active,
            eligibility: EligibilityState::RecoveredPendingCanary,
            bypass_cause: None,
        };
        // Canary-pending must collapse to Unreachable (NOT Degraded), so the
        // legacy scheduler keeps it out of normal builds (one-canary-first).
        assert_eq!(canary.legacy_status(), WorkerStatus::Unreachable);
        // Round-trip the unambiguous health states.
        for status in [
            WorkerStatus::Healthy,
            WorkerStatus::Degraded,
            WorkerStatus::Disabled,
        ] {
            assert_eq!(
                WorkerLifecycle::from_worker_status(status).legacy_status(),
                status
            );
        }
    }

    #[test]
    fn lifecycle_is_schedulable_matrix() {
        // Active + Healthy/Degraded => schedulable.
        for elig in [EligibilityState::Healthy, EligibilityState::Degraded] {
            let lc = WorkerLifecycle {
                admin: AdminIntent::Active,
                eligibility: elig,
                bypass_cause: None,
            };
            assert!(lc.is_schedulable(), "Active+{elig:?} must schedule");
        }
        // Active + non-eligible => not schedulable.
        for elig in [
            EligibilityState::Unreachable,
            EligibilityState::TemporaryBypass,
            EligibilityState::RecoveredPendingCanary,
        ] {
            let lc = WorkerLifecycle {
                admin: AdminIntent::Active,
                eligibility: elig,
                bypass_cause: None,
            };
            assert!(!lc.is_schedulable(), "Active+{elig:?} must NOT schedule");
        }
        // Any non-Active admin intent => never schedulable, even when Healthy.
        for admin in [
            AdminIntent::Draining,
            AdminIntent::Drained,
            AdminIntent::Disabled,
        ] {
            let lc = WorkerLifecycle {
                admin,
                eligibility: EligibilityState::Healthy,
                bypass_cause: None,
            };
            assert!(!lc.is_schedulable(), "{admin:?}+Healthy must NOT schedule");
        }
    }

    #[test]
    fn lifecycle_enter_bypass_quarantines_for_every_failure_class_without_touching_admin() {
        for &cause in ALL_FAILURE_CLASSES {
            let mut lc = WorkerLifecycle::new();
            let admin_before = lc.admin;
            lc.enter_bypass(cause);
            assert_eq!(lc.eligibility, EligibilityState::TemporaryBypass);
            assert_eq!(lc.bypass_cause, Some(cause), "cause recorded for {cause:?}");
            // The cardinal invariant: transient failure never mutates desired
            // inventory.
            assert_eq!(lc.admin, admin_before, "admin axis must be untouched");
            assert!(!lc.is_schedulable());
        }
    }

    #[test]
    fn lifecycle_legal_recovery_path_healthy_again() {
        let mut lc = WorkerLifecycle::new();
        lc.enter_bypass(BypassFailureClass::DiskInodePressure);
        lc.recover_to_canary().expect("probe success -> canary");
        assert_eq!(lc.eligibility, EligibilityState::RecoveredPendingCanary);
        assert_eq!(lc.bypass_cause, None, "cause cleared on recovery");
        assert!(lc.is_canary_pending());
        assert!(
            !lc.is_schedulable(),
            "canary-pending is not normal scheduling"
        );
        lc.promote_from_canary().expect("canary success -> healthy");
        assert_eq!(lc.eligibility, EligibilityState::Healthy);
        assert!(lc.is_schedulable());
    }

    #[test]
    fn lifecycle_canary_relapse_via_enter_bypass_is_legal() {
        let mut lc = WorkerLifecycle::new();
        lc.enter_bypass(BypassFailureClass::Ssh);
        lc.recover_to_canary().unwrap();
        // Canary build fails -> relapse back to bypass with the new cause.
        lc.enter_bypass(BypassFailureClass::PathSync);
        assert_eq!(lc.eligibility, EligibilityState::TemporaryBypass);
        assert_eq!(lc.bypass_cause, Some(BypassFailureClass::PathSync));
    }

    #[test]
    fn lifecycle_illegal_recover_to_canary_from_non_bypass() {
        for elig in [
            EligibilityState::Healthy,
            EligibilityState::Degraded,
            EligibilityState::Unreachable,
            EligibilityState::RecoveredPendingCanary,
        ] {
            let mut lc = WorkerLifecycle {
                admin: AdminIntent::Active,
                eligibility: elig,
                bypass_cause: None,
            };
            let err = lc
                .recover_to_canary()
                .expect_err("recover_to_canary must be illegal from non-bypass");
            assert_eq!(err.from, elig);
            assert_eq!(err.to, EligibilityState::RecoveredPendingCanary);
            // State unchanged on illegal transition.
            assert_eq!(lc.eligibility, elig);
        }
    }

    #[test]
    fn lifecycle_illegal_promote_from_non_canary() {
        for elig in [
            EligibilityState::Healthy,
            EligibilityState::Degraded,
            EligibilityState::Unreachable,
            EligibilityState::TemporaryBypass,
        ] {
            let mut lc = WorkerLifecycle {
                admin: AdminIntent::Active,
                eligibility: elig,
                bypass_cause: None,
            };
            let err = lc
                .promote_from_canary()
                .expect_err("promote must be illegal from non-canary");
            assert_eq!(err.from, elig);
            assert_eq!(lc.eligibility, elig, "state unchanged on illegal promote");
        }
    }

    #[test]
    fn lifecycle_observe_health_never_clears_quarantine() {
        let mut lc = WorkerLifecycle::new();
        lc.enter_bypass(BypassFailureClass::StaleTelemetry);
        // A "healthy" heartbeat must NOT auto-clear a failure-class bypass.
        assert!(!lc.observe_health(EligibilityState::Healthy));
        assert_eq!(lc.eligibility, EligibilityState::TemporaryBypass);
        assert_eq!(lc.bypass_cause, Some(BypassFailureClass::StaleTelemetry));
        // Same protection while awaiting canary.
        lc.recover_to_canary().unwrap();
        assert!(!lc.observe_health(EligibilityState::Healthy));
        assert_eq!(lc.eligibility, EligibilityState::RecoveredPendingCanary);
    }

    #[test]
    fn lifecycle_observe_health_moves_among_plain_states() {
        let mut lc = WorkerLifecycle::new();
        assert!(lc.observe_health(EligibilityState::Degraded));
        assert_eq!(lc.eligibility, EligibilityState::Degraded);
        assert!(lc.observe_health(EligibilityState::Unreachable));
        assert_eq!(lc.eligibility, EligibilityState::Unreachable);
        assert!(lc.observe_health(EligibilityState::Healthy));
        assert_eq!(lc.eligibility, EligibilityState::Healthy);
        // Passing a non-health state is rejected without mutation.
        assert!(!lc.observe_health(EligibilityState::TemporaryBypass));
        assert_eq!(lc.eligibility, EligibilityState::Healthy);
    }

    #[test]
    fn lifecycle_operator_disabled_worker_never_auto_rejoins() {
        // A worker the operator disabled must stay out of service even if it
        // walks the full recovery path on the eligibility axis.
        let mut lc = WorkerLifecycle::new();
        lc.set_admin(AdminIntent::Disabled);
        lc.enter_bypass(BypassFailureClass::CircuitBreaker);
        lc.recover_to_canary().unwrap();
        lc.promote_from_canary().unwrap();
        assert_eq!(lc.eligibility, EligibilityState::Healthy);
        // Admin intent is the gate: still disabled => never schedulable.
        assert_eq!(lc.admin, AdminIntent::Disabled);
        assert!(!lc.is_schedulable());
        assert!(!lc.is_canary_pending());
    }

    #[test]
    fn lifecycle_admin_axis_is_invariant_across_eligibility_transitions() {
        for admin in [
            AdminIntent::Active,
            AdminIntent::Draining,
            AdminIntent::Drained,
            AdminIntent::Disabled,
        ] {
            let mut lc = WorkerLifecycle {
                admin,
                eligibility: EligibilityState::Healthy,
                bypass_cause: None,
            };
            lc.enter_bypass(BypassFailureClass::OsArchMismatch);
            lc.recover_to_canary().unwrap();
            lc.promote_from_canary().unwrap();
            lc.observe_health(EligibilityState::Degraded);
            assert_eq!(
                lc.admin, admin,
                "eligibility transitions must not move admin"
            );
        }
    }

    #[test]
    fn lifecycle_serde_round_trips_full_state() {
        let lc = WorkerLifecycle {
            admin: AdminIntent::Draining,
            eligibility: EligibilityState::TemporaryBypass,
            bypass_cause: Some(BypassFailureClass::ArtifactRetrieval),
        };
        let json = serde_json::to_string(&lc).expect("serialize");
        assert!(json.contains("temporary_bypass"));
        assert!(json.contains("artifact_retrieval"));
        let back: WorkerLifecycle = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, lc);
        // bypass_cause omitted when None.
        let healthy = WorkerLifecycle::new();
        let json = serde_json::to_string(&healthy).expect("serialize");
        assert!(!json.contains("bypass_cause"), "None cause must be omitted");
    }

    #[test]
    fn lifecycle_every_failure_class_serializes_to_distinct_snake_case_token() {
        let mut seen = std::collections::BTreeSet::new();
        for &cause in ALL_FAILURE_CLASSES {
            let token = serde_json::to_string(&cause).expect("serialize cause");
            assert!(seen.insert(token.clone()), "duplicate token {token}");
            // Round-trips.
            let back: BypassFailureClass = serde_json::from_str(&token).expect("deserialize cause");
            assert_eq!(back, cause);
        }
        assert_eq!(seen.len(), ALL_FAILURE_CLASSES.len());
    }

    #[test]
    fn test_duration_millis_i64_saturates() {
        assert_eq!(
            duration_millis_i64(Duration::from_millis(u64::MAX)),
            i64::MAX
        );
    }

    #[test]
    fn test_toolchain_preflight_freshness_saturates_extreme_ttl() {
        let status = ToolchainPreflightStatus {
            usable: true,
            reason: None,
            checked_at_unix_ms: 0,
        };

        assert!(status.is_fresh(Duration::from_millis(u64::MAX)));
    }

    #[test]
    fn toolchain_preflight_expired_or_future_success_cannot_authorize_execution() {
        for checked_at_unix_ms in [
            current_unix_ms() - duration_millis_i64(TOOLCHAIN_PREFLIGHT_TTL) - 1000,
            current_unix_ms() + 60_000,
            i64::MAX,
        ] {
            let status = ToolchainPreflightStatus {
                usable: true,
                reason: None,
                checked_at_unix_ms,
            };
            assert!(!status.is_fresh(TOOLCHAIN_PREFLIGHT_TTL));
        }
    }

    /// Only a probe that ran and failed says the toolchain is broken; an
    /// unreachable or timed-out worker must not be excluded for the full TTL.
    #[test]
    fn test_toolchain_preflight_transport_failures_expire_quickly() {
        let long = Duration::from_secs(600);
        let short = Duration::from_secs(60);
        let two_minutes_ago = current_unix_ms() - 120_000;
        let verdict = |usable: bool, reason: Option<&str>| ToolchainPreflightStatus {
            usable,
            reason: reason.map(str::to_string),
            checked_at_unix_ms: two_minutes_ago,
        };

        let broken = verdict(
            false,
            Some("toolchain_preflight_command_failed:1:no such toolchain"),
        );
        assert!(broken.is_definitive());
        assert!(broken.is_reusable(long, short));

        for reason in [
            "toolchain_preflight_connect_failed:timed out",
            "toolchain_preflight_transport_failed:255:Connection reset by peer",
            "toolchain_preflight_inconclusive:137:Killed",
            "toolchain_preflight_command_failed:255:Connection reset by peer",
            "toolchain_preflight_command_failed:137:Killed",
            "toolchain_preflight_command_failed:124:Timed out",
            "toolchain_preflight_command_failed:125:Wrapper failed",
            "toolchain_preflight_command_failed:-1:No exit status",
            "toolchain_preflight_command_failed:0:Invalid failure",
            "toolchain_preflight_command_failed:unavailable",
            "toolchain_preflight_command_failed_extra:1:Invalid reason",
        ] {
            let unreachable = verdict(false, Some(reason));
            assert!(!unreachable.is_definitive(), "{reason}");
            assert!(!unreachable.is_reusable(long, short), "{reason}");
        }

        for reason in [
            "toolchain_preflight_command_failed:101:Toolchain panicked",
            "toolchain_preflight_command_failed:126:Cannot execute",
            "toolchain_preflight_command_failed:127:Command not found",
        ] {
            let broken = verdict(false, Some(reason));
            assert!(broken.is_definitive(), "{reason}");
            assert!(broken.is_reusable(long, short), "{reason}");
        }

        let healthy = verdict(true, None);
        assert!(healthy.is_definitive());
        assert!(healthy.is_reusable(long, short));
    }

    /// Helper to create a test worker config with given id.
    fn test_config(id: &str) -> WorkerConfig {
        WorkerConfig {
            id: WorkerId::new(id),
            host: "localhost".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        }
    }

    #[test]
    fn staging_gc_base_prefers_worker_override_and_preserves_literal_path() {
        let _guard = rch_common::test_guard!();
        let mut config = test_config("gc-root");
        assert_eq!(
            staging_gc_base(&config, "/data/tmp/rch/").unwrap(),
            "/data/tmp/rch"
        );

        config.remote_base = Some("/Volumes/Build Disk/rch///".into());
        assert_eq!(
            staging_gc_base(&config, "/").unwrap(),
            "/Volumes/Build Disk/rch"
        );

        let literal = "/srv/$HOME/rch'cache";
        config.remote_base = Some(literal.into());
        assert_eq!(staging_gc_base(&config, "/data/tmp/rch").unwrap(), literal);
    }

    #[test]
    fn staging_gc_base_rejects_unsafe_override_and_fallback() {
        let _guard = rch_common::test_guard!();
        let mut config = test_config("gc-root");
        for root in [
            "",
            "/",
            "/tmp",
            "relative/rch",
            "~/rch",
            "/data/../rch",
            "/data/./rch",
            "/data//rch",
            "/data/rch\nother",
            "/data\\rch/cache",
        ] {
            config.remote_base = Some(root.into());
            assert!(
                staging_gc_base(&config, "/data/tmp/rch").is_err(),
                "unsafe worker root accepted: {root:?}"
            );
            config.remote_base = None;
            assert!(
                staging_gc_base(&config, root).is_err(),
                "unsafe fallback root accepted: {root:?}"
            );
        }
    }

    #[test]
    fn staging_gc_base_keeps_windows_collection_disabled() {
        let _guard = rch_common::test_guard!();
        let mut config = test_config("windows-gc-root");
        config.tags = vec!["os:WiNdOwS".into()];
        for remote_base in [None, Some("/srv/rch".to_string())] {
            config.remote_base = remote_base;
            let error = staging_gc_base(&config, "/data/tmp/rch").unwrap_err();
            assert!(error.to_string().contains("Windows collection"), "{error}");
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn test_refresh_worker_capabilities_marks_live_probe() {
        let _guard = rch_common::test_guard!();
        struct MockOverrideGuard;
        impl Drop for MockOverrideGuard {
            fn drop(&mut self) {
                rch_common::mock::clear_mock_overrides();
            }
        }

        rch_common::mock::set_mock_enabled_override(Some(true));
        let _mock_guard = MockOverrideGuard;
        let state = std::sync::Arc::new(WorkerState::new(test_config("test-worker")));

        let refresh = refresh_worker_capabilities_for_worker(std::sync::Arc::clone(&state)).await;

        assert!(refresh.attempted);
        assert!(refresh.live);
        assert_eq!(refresh.source, "live_probe");
        assert!(state.has_rust().await);
    }

    // ============== WorkerState Tests ==============

    #[tokio::test]
    async fn test_worker_state_new_defaults() {
        let state = WorkerState::new(test_config("test-worker"));

        // Check default values
        assert_eq!(state.status().await, WorkerStatus::Healthy);
        assert_eq!(state.available_slots().await, 8);
        assert_eq!(state.used_slots(), 0);
        assert_eq!(state.get_speed_score(), 50.0);
        assert!(state.last_latency_ms().is_none());
        assert!(state.last_error().await.is_none());
        assert!(!state.is_disabled().await);
        assert!(!state.is_draining().await);
        assert!(state.disabled_reason().await.is_none());
        assert!(state.disabled_at().is_none());
    }

    // =========================================================================
    // WS3.4: Unit tests for atomic field accessors (bd-1gyl)
    //
    // Verify that AtomicU64/AtomicI64 accessors for speed_score,
    // last_latency_ms, and disabled_at correctly roundtrip values including
    // edge cases (NaN, infinity, zero sentinels).
    // =========================================================================

    // --- speed_score (AtomicU64 via f64::to_bits/from_bits) ---

    #[test]
    fn test_speed_score_roundtrip_normal_values() {
        let state = WorkerState::new(test_config("test"));

        // Default should be 50.0
        assert_eq!(state.get_speed_score(), 50.0);

        // Set and get various normal values
        state.set_speed_score(0.0);
        assert_eq!(state.get_speed_score(), 0.0);

        state.set_speed_score(1.0);
        assert_eq!(state.get_speed_score(), 1.0);

        state.set_speed_score(100.0);
        assert_eq!(state.get_speed_score(), 100.0);

        state.set_speed_score(99.5);
        assert_eq!(state.get_speed_score(), 99.5);

        // Negative score (shouldn't happen in practice, but verify roundtrip)
        state.set_speed_score(-1.0);
        assert_eq!(state.get_speed_score(), -1.0);
    }

    #[test]
    fn test_speed_score_roundtrip_extremes() {
        let state = WorkerState::new(test_config("test"));

        // f64::MAX
        state.set_speed_score(f64::MAX);
        assert_eq!(state.get_speed_score(), f64::MAX);

        // f64::MIN (most negative)
        state.set_speed_score(f64::MIN);
        assert_eq!(state.get_speed_score(), f64::MIN);

        // f64::MIN_POSITIVE (smallest positive)
        state.set_speed_score(f64::MIN_POSITIVE);
        assert_eq!(state.get_speed_score(), f64::MIN_POSITIVE);

        // f64::EPSILON
        state.set_speed_score(f64::EPSILON);
        assert_eq!(state.get_speed_score(), f64::EPSILON);
    }

    #[test]
    fn test_speed_score_roundtrip_special_float_values() {
        let state = WorkerState::new(test_config("test"));

        // Positive infinity
        state.set_speed_score(f64::INFINITY);
        assert_eq!(state.get_speed_score(), f64::INFINITY);

        // Negative infinity
        state.set_speed_score(f64::NEG_INFINITY);
        assert_eq!(state.get_speed_score(), f64::NEG_INFINITY);

        // NaN roundtrips via to_bits/from_bits (NaN != NaN, so check bits)
        state.set_speed_score(f64::NAN);
        let retrieved = state.get_speed_score();
        assert!(
            retrieved.is_nan(),
            "NaN should roundtrip via to_bits/from_bits"
        );
        assert_eq!(
            f64::NAN.to_bits(),
            retrieved.to_bits(),
            "NaN bit pattern should be preserved"
        );

        // Negative zero
        state.set_speed_score(-0.0_f64);
        let retrieved = state.get_speed_score();
        assert_eq!(retrieved, 0.0); // -0.0 == 0.0 in f64
        // But bit pattern differs from +0.0
        assert_eq!((-0.0_f64).to_bits(), retrieved.to_bits());
    }

    // --- last_latency_ms (AtomicU64 with 0 as None sentinel) ---

    #[test]
    fn test_last_latency_ms_none_default() {
        let state = WorkerState::new(test_config("test"));
        assert_eq!(state.last_latency_ms(), None);
    }

    #[test]
    fn test_last_latency_ms_roundtrip() {
        let state = WorkerState::new(test_config("test"));

        // Set Some value
        state.set_last_latency_ms(Some(100));
        assert_eq!(state.last_latency_ms(), Some(100));

        // Update to different value
        state.set_last_latency_ms(Some(250));
        assert_eq!(state.last_latency_ms(), Some(250));

        // Large value
        state.set_last_latency_ms(Some(u64::MAX));
        assert_eq!(state.last_latency_ms(), Some(u64::MAX));

        // Set back to None
        state.set_last_latency_ms(None);
        assert_eq!(state.last_latency_ms(), None);
    }

    #[test]
    fn test_last_latency_ms_zero_sentinel_behavior() {
        let state = WorkerState::new(test_config("test"));

        // Some(0) maps to None because 0 is the sentinel value.
        // This is documented behavior: 0ms latency is not meaningful.
        state.set_last_latency_ms(Some(0));
        assert_eq!(
            state.last_latency_ms(),
            None,
            "Some(0) should map to None (0 is sentinel for None)"
        );

        // Some(1) should work fine
        state.set_last_latency_ms(Some(1));
        assert_eq!(state.last_latency_ms(), Some(1));
    }

    // --- disabled_at (AtomicI64 with 0 as None sentinel) ---

    #[test]
    fn test_disabled_at_none_default() {
        let state = WorkerState::new(test_config("test"));
        assert_eq!(state.disabled_at(), None);
    }

    #[tokio::test]
    async fn test_disabled_at_set_on_disable() {
        let state = WorkerState::new(test_config("test"));

        // Initially None
        assert!(state.disabled_at().is_none());

        // Disabling the worker should set disabled_at
        state.disable(Some("test reason".to_string())).await;
        let ts = state.disabled_at();
        assert!(ts.is_some(), "disabled_at should be set after disable()");
        assert!(ts.unwrap() > 0, "timestamp should be positive");
    }

    #[tokio::test]
    async fn test_disabled_at_cleared_on_enable() {
        let state = WorkerState::new(test_config("test"));

        // Disable then enable
        state.disable(Some("test".to_string())).await;
        assert!(state.disabled_at().is_some());

        state.enable().await;
        assert_eq!(
            state.disabled_at(),
            None,
            "disabled_at should be None after enable()"
        );
    }

    #[tokio::test]
    async fn test_record_health_check_drives_authoritative_circuit() {
        // The health monitor's ONLY circuit write path is record_health_check;
        // this is the circuit the scheduler reads via circuit_state(). Failures
        // must open it, and a healthy streak must recover it — all through the
        // shared apply_health_outcome engine.
        let state = WorkerState::new(test_config("test"));
        let cfg = CircuitBreakerConfig {
            failure_threshold: 3,
            success_threshold: 2,
            open_cooldown_secs: 0,
            ..Default::default()
        };

        // Starts Closed.
        assert_eq!(state.circuit_state().await, Some(CircuitState::Closed));

        // Three failures open the authoritative circuit.
        for _ in 0..3 {
            state.record_health_check(false, false, &cfg).await;
        }
        // With a 0s cooldown the engine immediately re-arms half-open after
        // opening; the point is the circuit is no longer Closed, so selection
        // sees it as non-healthy.
        assert_ne!(state.circuit_state().await, Some(CircuitState::Closed));

        // Two clean probes recover it to Closed.
        state.record_health_check(true, false, &cfg).await;
        let (_, new) = state.record_health_check(true, false, &cfg).await;
        assert_eq!(new, CircuitState::Closed);
        assert_eq!(state.circuit_state().await, Some(CircuitState::Closed));
    }

    #[tokio::test]
    async fn test_enable_resets_authoritative_circuit() {
        // enable() must REALLY reset the circuit the scheduler reads, not just
        // flip lifecycle status — otherwise a re-enabled worker stays
        // short-circuited out of selection.
        let state = WorkerState::new(test_config("test"));

        // Force the circuit Open, then record an error message.
        state.open_circuit().await;
        state.set_error("boom".to_string()).await;
        assert_eq!(state.circuit_state().await, Some(CircuitState::Open));

        // Operator re-enable must close the circuit and clear the error.
        state.enable().await;
        assert_eq!(
            state.circuit_state().await,
            Some(CircuitState::Closed),
            "enable() must reset the authoritative circuit to Closed"
        );
        assert_eq!(state.last_error().await, None);
    }

    // --- Concurrent access tests ---

    #[tokio::test]
    async fn test_speed_score_concurrent_updates() {
        let state = Arc::new(WorkerState::new(test_config("test")));
        let mut handles = vec![];

        // Spawn 10 tasks that each set a different speed score
        for i in 0..10u64 {
            let s = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                s.set_speed_score(i as f64 * 10.0);
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // The final value should be one of the set values (last-write-wins)
        let score = state.get_speed_score();
        assert!(
            (0.0..=90.0).contains(&score) && score % 10.0 == 0.0,
            "Final speed score {} should be one of the written values",
            score
        );
    }

    #[tokio::test]
    async fn test_latency_concurrent_updates() {
        let state = Arc::new(WorkerState::new(test_config("test")));
        let mut handles = vec![];

        // Spawn tasks that set latency and None concurrently
        for i in 0..10u64 {
            let s = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                if i % 2 == 0 {
                    s.set_last_latency_ms(Some(i * 100 + 1)); // Avoid 0
                } else {
                    s.set_last_latency_ms(None);
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // Result should be valid (either None or a reasonable value)
        let latency = state.last_latency_ms();
        match latency {
            None => {} // Valid
            Some(v) => assert!(v <= 901, "Latency {} out of expected range", v),
        }
    }

    #[tokio::test]
    async fn test_disabled_at_concurrent_disable_enable() {
        let state = Arc::new(WorkerState::new(test_config("test")));
        let mut handles = vec![];

        for i in 0..10u32 {
            let s = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                if i % 2 == 0 {
                    s.disable(Some(format!("reason {i}"))).await;
                } else {
                    s.enable().await;
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // State should be consistent: if disabled, disabled_at is Some; if not, None
        let is_disabled = state.is_disabled().await;
        let disabled_at = state.disabled_at();
        if is_disabled {
            assert!(
                disabled_at.is_some(),
                "disabled worker should have disabled_at set"
            );
        }
        // Note: disabled_at might not be None when !is_disabled due to race
        // between status and atomic checks, which is acceptable for diagnostic data
    }

    #[tokio::test]
    async fn test_slot_reservation() {
        let config = WorkerConfig {
            id: WorkerId::new("test"),
            host: "localhost".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        };

        let state = WorkerState::new(config);
        assert_eq!(state.available_slots().await, 8);

        assert!(state.reserve_slots(4).await);
        assert_eq!(state.available_slots().await, 4);

        assert!(state.reserve_slots(4).await);
        assert_eq!(state.available_slots().await, 0);

        assert!(!state.reserve_slots(1).await); // Should fail

        state.release_slots(4).await;
        assert_eq!(state.available_slots().await, 4);
    }

    #[tokio::test]
    async fn test_disk_slots_derate_at_floor_and_recover() {
        let state = WorkerState::new(test_config("disk-slots"));
        assert_eq!(state.effective_total_slots().await, 8);
        for (free_gb, expected) in [
            (100.0, 8),
            (80.0, 7),
            (40.0, 3),
            (20.0, 1),
            (19.9, 0),
            (10.0, 0),
            (0.0, 0),
            (-1.0, 0),
            (f64::MAX, 8),
        ] {
            state
                .set_pressure_assessment(PressureAssessment {
                    disk_free_gb: Some(free_gb),
                    ..Default::default()
                })
                .await;
            assert_eq!(
                state.effective_total_slots().await,
                expected,
                "free GiB={free_gb}"
            );
            assert_eq!(state.available_slots().await, expected);
            assert_eq!(state.config.read().await.total_slots, 8);
        }
        for unknown in [None, Some(f64::NAN), Some(f64::INFINITY)] {
            state
                .set_pressure_assessment(PressureAssessment {
                    disk_free_gb: unknown,
                    ..Default::default()
                })
                .await;
            assert_eq!(state.effective_total_slots().await, 8);
        }
    }

    #[tokio::test]
    async fn test_disk_slots_keep_active_reservations_when_capacity_shrinks() {
        let state = WorkerState::new(test_config("disk-shrink"));
        assert!(state.reserve_slots(6).await);
        state
            .set_pressure_assessment(PressureAssessment {
                disk_free_gb: Some(20.0),
                ..Default::default()
            })
            .await;
        assert_eq!(state.effective_total_slots().await, 1);
        assert_eq!(state.used_slots(), 6);
        assert_eq!(state.available_slots().await, 0);
        assert!(!state.reserve_slots(1).await);
        state.release_slots(2).await;
        assert_eq!(state.used_slots(), 4);
        assert_eq!(state.available_slots().await, 0);
        state
            .set_pressure_assessment(PressureAssessment {
                disk_free_gb: Some(70.0),
                ..Default::default()
            })
            .await;
        assert_eq!(state.available_slots().await, 2);
        state.release_slots(4).await;
        assert_eq!(state.available_slots().await, 6);
    }

    #[tokio::test]
    async fn test_disk_slots_budget_survives_worker_reload_and_addition() {
        let config = rch_common::SelectionConfig {
            min_free_gb: Some(5.0),
            disk_gb_per_slot: 2.5,
            ..Default::default()
        };
        let pool = WorkerPool::with_selection_config(&config);
        pool.add_worker(test_config("first")).await;
        let first = pool.get(&WorkerId::new("first")).await.unwrap();
        first
            .set_pressure_assessment(PressureAssessment {
                disk_free_gb: Some(12.5),
                ..Default::default()
            })
            .await;
        assert_eq!(first.effective_total_slots().await, 3);
        let mut reloaded = test_config("first");
        reloaded.total_slots = 2;
        pool.add_worker(reloaded).await;
        assert_eq!(first.effective_total_slots().await, 2);
        pool.add_worker(test_config("later")).await;
        let later = pool.get(&WorkerId::new("later")).await.unwrap();
        later
            .set_pressure_assessment(first.pressure_assessment().await)
            .await;
        assert_eq!(later.effective_total_slots().await, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_disk_slots_concurrent_reservations_respect_capacity() {
        let state = Arc::new(WorkerState::new(test_config("disk-race")));
        state
            .set_pressure_assessment(PressureAssessment {
                disk_free_gb: Some(40.0),
                ..Default::default()
            })
            .await;
        let barrier = Arc::new(tokio::sync::Barrier::new(16));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let worker = state.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                worker.reserve_slots(1).await
            }));
        }
        let mut reserved = 0;
        for task in tasks {
            reserved += u32::from(task.await.unwrap());
        }
        assert_eq!(reserved, 3);
        assert_eq!(state.used_slots(), 3);
        assert_eq!(state.available_slots().await, 0);
        state.release_slots(reserved).await;
        assert_eq!(state.available_slots().await, 3);
    }

    #[tokio::test]
    async fn test_slot_reservation_rejects_integer_overflow() {
        let mut config = test_config("slot-overflow");
        config.total_slots = u32::MAX;
        let state = WorkerState::new(config);
        assert!(state.reserve_slots(u32::MAX).await);
        assert!(!state.reserve_slots(1).await);
        assert_eq!(state.used_slots(), u32::MAX);
    }

    #[tokio::test]
    async fn test_zero_slot_reservation_is_rejected() {
        let state = WorkerState::new(test_config("test"));

        assert!(!state.reserve_slots(0).await);
        assert_eq!(state.used_slots(), 0);
        assert_eq!(state.available_slots().await, 8);
    }

    #[tokio::test]
    async fn test_slot_reservation_exact_boundary() {
        let state = WorkerState::new(test_config("test"));

        // Reserve exactly all slots
        assert!(state.reserve_slots(8).await);
        assert_eq!(state.available_slots().await, 0);
        assert_eq!(state.used_slots(), 8);

        // Trying to reserve even 0 more fails when full
        assert!(!state.reserve_slots(1).await);

        // Release all
        state.release_slots(8).await;
        assert_eq!(state.available_slots().await, 8);
    }

    #[tokio::test]
    async fn test_release_slots_more_than_used() {
        let state = WorkerState::new(test_config("test"));

        // Reserve 2 slots
        assert!(state.reserve_slots(2).await);
        assert_eq!(state.used_slots(), 2);

        // Release more than reserved - should saturate to 0
        state.release_slots(10).await;
        assert_eq!(state.used_slots(), 0);
        assert_eq!(state.available_slots().await, 8);
    }

    #[tokio::test]
    async fn test_status_transitions() {
        let state = WorkerState::new(test_config("test"));

        assert_eq!(state.status().await, WorkerStatus::Healthy);

        state.set_status(WorkerStatus::Degraded).await;
        assert_eq!(state.status().await, WorkerStatus::Degraded);

        state.set_status(WorkerStatus::Unreachable).await;
        assert_eq!(state.status().await, WorkerStatus::Unreachable);

        state.set_status(WorkerStatus::Healthy).await;
        assert_eq!(state.status().await, WorkerStatus::Healthy);
    }

    #[tokio::test]
    async fn test_reserve_slots_refuses_draining_worker() {
        // Regression: the selector's `healthy_workers()` filter runs *before*
        // `reserve_slots`, so an operator invoking `drain()` between the two
        // must still prevent the reservation. Previously reserve_slots only
        // compared used + count against total_slots and silently accepted on
        // drained workers — a build could land on a worker we had just asked
        // to stop accepting work, breaking the drain contract.
        let state = WorkerState::new(test_config("drain-race"));
        assert!(state.reserve_slots(1).await, "fresh worker should accept");
        state.release_slots(1).await;

        state.drain().await;
        assert!(
            !state.reserve_slots(1).await,
            "draining worker must refuse new reservations"
        );
        assert_eq!(state.used_slots(), 0);

        state.check_drain_complete().await;
        assert_eq!(state.status().await, WorkerStatus::Drained);
        assert!(
            !state.reserve_slots(1).await,
            "drained worker must refuse new reservations"
        );

        state.disable(Some("maintenance".to_string())).await;
        assert!(
            !state.reserve_slots(1).await,
            "disabled worker must refuse new reservations"
        );
    }

    #[tokio::test]
    async fn test_apply_health_status_updates_non_administrative_states() {
        let state = WorkerState::new(test_config("test"));

        assert_eq!(
            state.apply_health_status(WorkerStatus::Degraded).await,
            WorkerStatus::Degraded
        );
        assert_eq!(state.status().await, WorkerStatus::Degraded);

        assert_eq!(
            state.apply_health_status(WorkerStatus::Unreachable).await,
            WorkerStatus::Unreachable
        );
        assert_eq!(state.status().await, WorkerStatus::Unreachable);

        assert_eq!(
            state.apply_health_status(WorkerStatus::Healthy).await,
            WorkerStatus::Healthy
        );
        assert_eq!(state.status().await, WorkerStatus::Healthy);
    }

    #[tokio::test]
    async fn test_apply_health_status_preserves_administrative_states() {
        let state = WorkerState::new(test_config("test"));

        assert!(state.reserve_slots(1).await);
        state.drain().await;
        assert_eq!(
            state.apply_health_status(WorkerStatus::Healthy).await,
            WorkerStatus::Draining
        );
        assert_eq!(state.status().await, WorkerStatus::Draining);

        state.release_slots(1).await;
        assert_eq!(state.status().await, WorkerStatus::Drained);
        assert_eq!(
            state.apply_health_status(WorkerStatus::Healthy).await,
            WorkerStatus::Drained
        );
        assert_eq!(state.status().await, WorkerStatus::Drained);

        state.disable(Some("maintenance".to_string())).await;
        assert_eq!(
            state.apply_health_status(WorkerStatus::Healthy).await,
            WorkerStatus::Disabled
        );
        assert_eq!(state.status().await, WorkerStatus::Disabled);
    }

    #[tokio::test]
    async fn test_enter_bypass_excludes_from_scheduling() {
        // A worker quarantined into TemporaryBypass must look `Unreachable` to
        // every legacy consumer, report not-schedulable, and refuse new slot
        // reservations — all derived from the single lifecycle source of truth.
        let state = WorkerState::new(test_config("bypassed"));
        assert!(state.reserve_slots(1).await);
        state.release_slots(1).await;

        state.enter_bypass(BypassFailureClass::Ssh).await;

        assert_eq!(state.eligibility().await, EligibilityState::TemporaryBypass);
        assert_eq!(state.status().await, WorkerStatus::Unreachable);
        assert!(!state.lifecycle().await.is_schedulable());
        assert_eq!(
            state.lifecycle().await.bypass_cause,
            Some(BypassFailureClass::Ssh)
        );
        assert!(
            !state.reserve_slots(1).await,
            "a bypassed worker must refuse new reservations"
        );
    }

    #[tokio::test]
    async fn test_health_probe_never_clears_bypass() {
        // The cardinal safety invariant: lucky health observations routed
        // through the health monitor must NOT auto-rejoin a bypassed worker.
        // Only the recovery probe/canary loop may clear a quarantine.
        let state = WorkerState::new(test_config("flapper"));
        state
            .enter_bypass(BypassFailureClass::DiskInodePressure)
            .await;

        for _ in 0..5 {
            let effective = state.apply_health_status(WorkerStatus::Healthy).await;
            assert_eq!(effective, WorkerStatus::Unreachable);
            assert_eq!(state.eligibility().await, EligibilityState::TemporaryBypass);
        }
    }

    #[tokio::test]
    async fn test_recover_to_canary_then_promote() {
        // The full recovery path: bypass -> canary-pending -> healthy. The
        // canary-pending worker is still excluded from *normal* scheduling
        // (status reads Unreachable, reservations refused) while
        // is_canary_pending gates the single allowed canary build.
        let state = WorkerState::new(test_config("recoverer"));
        state.enter_bypass(BypassFailureClass::CircuitBreaker).await;

        state
            .recover_to_canary()
            .await
            .expect("bypass -> canary is legal");
        assert!(state.is_canary_pending().await);
        assert_eq!(
            state.eligibility().await,
            EligibilityState::RecoveredPendingCanary
        );
        assert_eq!(state.status().await, WorkerStatus::Unreachable);
        assert!(
            !state.reserve_slots(1).await,
            "canary-pending worker must not take normal builds"
        );

        state
            .promote_from_canary()
            .await
            .expect("canary-pending -> healthy is legal");
        assert_eq!(state.status().await, WorkerStatus::Healthy);
        assert!(state.lifecycle().await.is_schedulable());
        assert!(!state.is_canary_pending().await);
        assert!(state.reserve_slots(1).await, "rejoined worker accepts work");
    }

    #[tokio::test]
    async fn test_recover_to_canary_illegal_from_healthy() {
        // recover_to_canary is only legal from TemporaryBypass; a healthy worker
        // can never shortcut into the canary gate.
        let state = WorkerState::new(test_config("healthy"));
        let err = state.recover_to_canary().await.unwrap_err();
        assert_eq!(err.from, EligibilityState::Healthy);
        assert_eq!(err.to, EligibilityState::RecoveredPendingCanary);
    }

    #[tokio::test]
    async fn test_enable_clears_bypass() {
        // Operator re-enable is an authoritative override that clears a
        // quarantine (both axes back to Active + Healthy).
        let state = WorkerState::new(test_config("reenabled"));
        state
            .enter_bypass(BypassFailureClass::RuntimeToolchain)
            .await;
        assert_eq!(state.status().await, WorkerStatus::Unreachable);

        state.enable().await;
        assert_eq!(state.status().await, WorkerStatus::Healthy);
        assert!(state.lifecycle().await.is_schedulable());
        assert_eq!(state.lifecycle().await.bypass_cause, None);
    }

    #[tokio::test]
    async fn test_pool_healthy_workers_excludes_bypassed() {
        // The pool's healthy_workers() filter (the selector's candidate source)
        // must drop TemporaryBypass and RecoveredPendingCanary workers just like
        // an Unreachable one.
        let pool = WorkerPool::new();
        pool.add_worker(test_config("healthy")).await;
        pool.add_worker(test_config("bypassed")).await;
        pool.add_worker(test_config("canary")).await;

        pool.get(&WorkerId::new("bypassed"))
            .await
            .unwrap()
            .enter_bypass(BypassFailureClass::Ssh)
            .await;
        let canary = pool.get(&WorkerId::new("canary")).await.unwrap();
        canary.enter_bypass(BypassFailureClass::Ssh).await;
        canary.recover_to_canary().await.unwrap();

        let healthy = pool.healthy_workers().await;
        assert_eq!(healthy.len(), 1);
        assert_eq!(healthy[0].config.read().await.id, WorkerId::new("healthy"));
    }

    #[tokio::test]
    async fn test_disable_enable_cycle() {
        let state = WorkerState::new(test_config("test"));

        // Disable with reason
        state.disable(Some("Maintenance".to_string())).await;
        assert!(state.is_disabled().await);
        assert_eq!(state.status().await, WorkerStatus::Disabled);
        assert_eq!(
            state.disabled_reason().await,
            Some("Maintenance".to_string())
        );
        assert!(state.disabled_at().is_some());

        // Enable again
        state.enable().await;
        assert!(!state.is_disabled().await);
        assert_eq!(state.status().await, WorkerStatus::Healthy);
        assert!(state.disabled_reason().await.is_none());
        assert!(state.disabled_at().is_none());
    }

    #[tokio::test]
    async fn test_disable_without_reason() {
        let state = WorkerState::new(test_config("test"));

        state.disable(None).await;
        assert!(state.is_disabled().await);
        assert!(state.disabled_reason().await.is_none());
        assert!(state.disabled_at().is_some());
    }

    #[tokio::test]
    async fn test_drain_state() {
        let state = WorkerState::new(test_config("test"));

        assert!(state.reserve_slots(1).await);
        state.drain().await;
        assert!(state.is_draining().await);
        assert_eq!(state.status().await, WorkerStatus::Draining);
        assert!(!state.is_disabled().await);

        // Enable clears draining
        state.enable().await;
        assert!(!state.is_draining().await);
        assert_eq!(state.status().await, WorkerStatus::Healthy);
    }

    #[tokio::test]
    async fn test_drained_state() {
        let state = WorkerState::new(test_config("test"));

        // No slots are in use, so drain completes immediately.
        state.drain().await;
        assert!(!state.is_draining().await);
        assert!(state.is_drained().await);
        assert_eq!(state.status().await, WorkerStatus::Drained);

        // Enable clears drained
        state.enable().await;
        assert!(!state.is_drained().await);
        assert_eq!(state.status().await, WorkerStatus::Healthy);
    }

    #[tokio::test]
    async fn test_drain_complete_with_active_jobs() {
        let state = WorkerState::new(test_config("test"));

        // Reserve a slot to simulate an active job
        assert!(state.reserve_slots(1).await);
        assert_eq!(state.used_slots(), 1);

        state.drain().await;
        assert!(state.is_draining().await);

        // With active jobs, calling check_drain_complete() should NOT transition to Drained
        state.check_drain_complete().await;
        assert!(state.is_draining().await);
        assert!(!state.is_drained().await);

        // Release the slot (job completes) - this automatically calls check_drain_complete()
        state.release_slots(1).await;
        assert_eq!(state.used_slots(), 0);

        // Worker should now be Drained (automatic transition via release_slots)
        assert!(!state.is_draining().await);
        assert!(state.is_drained().await);
        assert_eq!(state.status().await, WorkerStatus::Drained);
    }

    #[tokio::test]
    async fn test_drain_then_disable_disables_after_active_jobs_finish() {
        let state = WorkerState::new(test_config("test"));

        assert!(state.reserve_slots(1).await);
        state
            .drain_then_disable(Some("maintenance".to_string()))
            .await;
        assert_eq!(state.status().await, WorkerStatus::Draining);
        assert!(state.disabled_reason().await.is_none());
        assert!(state.disabled_at().is_none());

        state.release_slots(1).await;

        assert_eq!(state.status().await, WorkerStatus::Disabled);
        assert_eq!(
            state.disabled_reason().await,
            Some("maintenance".to_string())
        );
        assert!(state.disabled_at().is_some());
        assert!(!state.remove_after_drain_pending().await);
    }

    #[tokio::test]
    async fn operator_disable_dominates_subsequent_drain_requests() {
        for drain_first in [false, true] {
            for removal in [false, true] {
                let state = WorkerState::new(test_config("disabled"));
                assert!(state.reserve_slots(3).await);
                if drain_first {
                    state.drain_then_disable(Some("maintenance".into())).await;
                } else {
                    state.disable(Some("maintenance".into())).await;
                }
                let status = state.status().await;
                if removal {
                    state.drain_for_removal().await;
                }
                state.drain().await;
                assert_eq!(state.status().await, status);
                assert!(state.background_probe().await.is_none());
                assert!(state.next_health_probe_in().await.is_none());
                assert!(
                    state
                        .health_probe_permit(
                            Duration::from_secs(30),
                            &CircuitBreakerConfig::default()
                        )
                        .await
                        .is_none(),
                    "drain_first={drain_first}, removal={removal}: disable must still forbid SSH"
                );
                assert!(!state.reserve_slots(1).await);
                assert_eq!(state.used_slots(), 3);
                assert_eq!(state.remove_after_drain_pending().await, removal);
                state.release_slots(3).await;
                assert!(state.is_disabled().await);
                assert_eq!(
                    state.disabled_reason().await.as_deref(),
                    Some("maintenance")
                );
                assert_eq!(state.remove_after_drain_pending().await, removal);
            }
        }
    }

    #[tokio::test]
    async fn removal_reintroduction_preserves_later_operator_intent() {
        for intent in ["drain", "disable", "disable-after-drain"] {
            let config = test_config("operator");
            let state = WorkerState::new(config.clone());
            assert!(state.reserve_slots(1).await);
            state.drain_for_removal().await;
            match intent {
                "disable" => state.disable(Some("maintenance".into())).await,
                "disable-after-drain" => {
                    state.drain_then_disable(Some("maintenance".into())).await;
                }
                _ => state.drain().await,
            }
            assert!(state.remove_after_drain_pending().await, "{intent}");
            let status = state.status().await;
            state.update_config(config).await;
            assert_eq!(state.status().await, status, "{intent}");
            assert!(!state.remove_after_drain_pending().await);
            assert_eq!(state.used_slots(), 1);
            state.release_slots(1).await;
            if intent == "drain" {
                assert!(state.is_drained().await);
            } else {
                assert!(state.is_disabled().await);
                assert_eq!(
                    state.disabled_reason().await.as_deref(),
                    Some("maintenance")
                );
            }
        }
    }

    #[tokio::test]
    async fn inventory_drain_keeps_owned_monitoring_and_restores_pools_on_return() {
        for enable_while_absent in [false, true] {
            let config = test_config("returning");
            let state = WorkerState::new(config.clone());
            let mut pools = Vec::new();
            for _ in 0..2 {
                let pool = Arc::new(rch_common::SshPool::new(rch_common::SshOptions {
                    connect_timeout: Duration::ZERO,
                    ..Default::default()
                }));
                state.attach_ssh_pool(pool.clone()).await;
                pools.push(pool);
            }
            assert!(state.reserve_slots(1).await);
            state.drain_for_removal().await;
            if enable_while_absent {
                state.enable().await;
            }
            assert!(state.is_draining().await);
            assert!(state.remove_after_drain_pending().await);
            assert_eq!(state.used_slots(), 1);
            assert!(!state.reserve_slots(1).await);
            assert!(state.background_probe().await.is_some());
            assert!(
                state
                    .health_probe_permit(Duration::from_secs(30), &CircuitBreakerConfig::default())
                    .await
                    .is_some(),
                "reachable draining builds still require normal monitoring"
            );
            state.release_slots(1).await;
            assert!(state.is_drained().await);
            for pool in &pools {
                let error = pool.get_or_connect(&config).await.err().unwrap();
                assert!(
                    format!("{error:#}").contains("disabled or its pool admission was revoked")
                );
            }

            // Config reappears after the last owner finishes but before prune.
            // The endpoint remains verified; both pools must match its resumed
            // admission instead of causing a false transport failure at health.
            state.update_config(config.clone()).await;
            assert!(!state.remove_after_drain_pending().await);
            assert!(state.lifecycle().await.is_schedulable());
            assert!(state.background_probe().await.is_some());
            for pool in pools {
                let error = pool.get_or_connect(&config).await.err().unwrap();
                assert!(
                    format!("{error:#}").contains("SSH connection timed out before spawn"),
                    "verified inventory return must restore pool admission without dialing: {error:#}"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_cached_projects() {
        let state = WorkerState::new(test_config("test"));

        assert!(!state.has_cached_project("project-a").await);

        state.add_cached_project("project-a".to_string()).await;
        assert!(state.has_cached_project("project-a").await);
        assert!(!state.has_cached_project("project-b").await);

        // Adding same project again should not duplicate
        state.add_cached_project("project-a".to_string()).await;
        let projects = state.cached_projects.read().await;
        assert_eq!(projects.len(), 1);
        drop(projects);

        state.add_cached_project("project-b".to_string()).await;
        assert!(state.has_cached_project("project-b").await);
        let projects = state.cached_projects.read().await;
        assert_eq!(projects.len(), 2);
    }

    #[tokio::test]
    async fn test_speed_score() {
        let state = WorkerState::new(test_config("test"));

        // Default is 50.0
        assert_eq!(state.get_speed_score(), 50.0);

        state.set_speed_score(85.5);
        assert_eq!(state.get_speed_score(), 85.5);

        state.set_speed_score(0.0);
        assert_eq!(state.get_speed_score(), 0.0);

        state.set_speed_score(100.0);
        assert_eq!(state.get_speed_score(), 100.0);
    }

    #[tokio::test]
    async fn test_latency_tracking() {
        let state = WorkerState::new(test_config("test"));

        assert!(state.last_latency_ms().is_none());

        state.set_last_latency_ms(Some(42));
        assert_eq!(state.last_latency_ms(), Some(42));

        state.set_last_latency_ms(Some(100));
        assert_eq!(state.last_latency_ms(), Some(100));

        state.set_last_latency_ms(None);
        assert!(state.last_latency_ms().is_none());
    }

    #[tokio::test]
    async fn storage_recovery_never_uses_posix_collection_for_windows_workers() {
        for (tag, supported) in [
            (None, true),
            (Some("os:linux"), true),
            (Some("os:darwin"), true),
            (Some("os:windows"), false),
            (Some("os:WiNdOwS"), false),
        ] {
            let mut config = test_config("storage-platform");
            config.tags = tag.into_iter().map(str::to_owned).collect();
            let worker = WorkerState::new(config);
            assert_eq!(
                worker.background_disk_recovery_allowed().await,
                supported,
                "healthy worker: {tag:?}"
            );
            // Storage pressure may permit otherwise excluded POSIX workers,
            // but it cannot make the MSYS process view authoritative.
            let endpoint = worker.endpoint_snapshot().await;
            let network = worker.background_probe().await.unwrap();
            assert!(
                worker
                    .record_registry_storage_pressure(
                        &endpoint,
                        &network,
                        Some(RegistryStoragePressure::NoSpace),
                    )
                    .await
            );
            worker.apply_health_status(WorkerStatus::Unreachable).await;
            assert_eq!(
                worker.background_disk_recovery_allowed().await,
                supported,
                "worker with confirmed pressure: {tag:?}"
            );
            assert!(worker.background_probe().await.is_some());
        }
    }

    #[tokio::test]
    async fn storage_recovery_requires_current_typed_pressure_for_nonhealthy_workers() {
        let worker = WorkerState::new(test_config("registry-pressure"));
        assert!(worker.background_disk_recovery_allowed().await);
        let endpoint = worker.endpoint_snapshot().await;
        let network = worker.background_probe().await.unwrap();
        for status in [WorkerStatus::Degraded, WorkerStatus::Unreachable] {
            worker.apply_health_status(status).await;
            assert!(!worker.background_disk_recovery_allowed().await);
            worker
                .set_error("RCH_SOURCE_REGISTRY_UNWRITABLE: no space left on device".into())
                .await;
            assert!(
                !worker.background_disk_recovery_allowed().await,
                "untyped diagnostic text cannot authorize recovery"
            );
            for pressure in [
                RegistryStoragePressure::InsufficientHeadroom,
                RegistryStoragePressure::NoSpace,
                RegistryStoragePressure::QuotaExhausted,
                RegistryStoragePressure::RecoveryPending,
            ] {
                assert!(
                    worker
                        .record_registry_storage_pressure(&endpoint, &network, Some(pressure))
                        .await
                );
                assert_eq!(worker.registry_storage_pressure().await, Some(pressure));
                assert!(worker.background_disk_recovery_allowed().await);
                assert_eq!(worker.status().await, status, "recovery is not admission");
                assert!(
                    worker
                        .record_registry_storage_pressure(&endpoint, &network, None)
                        .await
                );
                assert!(worker.registry_storage_pressure().await.is_none());
                assert!(!worker.background_disk_recovery_allowed().await);
            }
        }
    }

    #[tokio::test]
    async fn storage_recovery_respects_admin_quarantine_and_circuit_guards() {
        for denied in [
            "draining",
            "drained",
            "disabled",
            "bypass",
            "canary",
            "open",
            "half-open",
        ] {
            let worker = WorkerState::new(test_config(denied));
            let endpoint = worker.endpoint_snapshot().await;
            let network = worker.background_probe().await.unwrap();
            worker
                .record_registry_storage_pressure(
                    &endpoint,
                    &network,
                    Some(RegistryStoragePressure::NoSpace),
                )
                .await;
            worker.apply_health_status(WorkerStatus::Unreachable).await;
            assert!(worker.background_disk_recovery_allowed().await);
            match denied {
                "draining" => worker.set_status(WorkerStatus::Draining).await,
                "drained" => worker.set_status(WorkerStatus::Drained).await,
                "disabled" => worker.disable(Some("operator maintenance".into())).await,
                "bypass" => {
                    worker
                        .enter_bypass(BypassFailureClass::DiskInodePressure)
                        .await
                }
                "canary" => {
                    worker
                        .enter_bypass(BypassFailureClass::DiskInodePressure)
                        .await;
                    worker.recover_to_canary().await.unwrap();
                }
                "open" => worker.open_circuit().await,
                "half-open" => worker.half_open_circuit().await,
                _ => unreachable!(),
            }
            let lifecycle = worker.lifecycle().await;
            let circuit = worker.circuit_state().await;
            assert!(!worker.background_disk_recovery_allowed().await, "{denied}");
            assert_eq!(worker.lifecycle().await, lifecycle);
            assert_eq!(worker.circuit_state().await, circuit);
        }
    }

    #[tokio::test]
    async fn storage_recovery_rejects_stale_endpoint_and_network_generations() {
        let config = test_config("registry-generations");
        let worker = WorkerState::new(config.clone());
        let original_endpoint = worker.endpoint_snapshot().await;
        let original_network = worker.background_probe().await.unwrap();
        worker
            .record_registry_storage_pressure(
                &original_endpoint,
                &original_network,
                Some(RegistryStoragePressure::NoSpace),
            )
            .await;
        worker.apply_health_status(WorkerStatus::Unreachable).await;
        assert!(worker.background_disk_recovery_allowed().await);
        let mut replacement = config.clone();
        replacement.host = "replacement.example".into();
        worker.update_config(replacement).await;
        worker.update_config(config).await;
        assert!(worker.registry_storage_pressure().await.is_none());
        assert!(!worker.background_disk_recovery_allowed().await);
        worker
            .record_transport_result(
                true,
                Duration::from_secs(30),
                &CircuitBreakerConfig::default(),
            )
            .await;
        assert!(!worker.background_disk_recovery_allowed().await);
        let current_network = worker.background_probe().await.unwrap();
        assert!(
            !worker
                .record_registry_storage_pressure(
                    &original_endpoint,
                    &current_network,
                    Some(RegistryStoragePressure::NoSpace),
                )
                .await,
            "an A-B-A endpoint change must not reuse old storage evidence"
        );
        let current_endpoint = worker.endpoint_snapshot().await;
        assert!(
            !worker
                .record_registry_storage_pressure(
                    &current_endpoint,
                    &original_network,
                    Some(RegistryStoragePressure::NoSpace),
                )
                .await
        );
        assert!(
            worker
                .record_registry_storage_pressure(
                    &current_endpoint,
                    &current_network,
                    Some(RegistryStoragePressure::NoSpace),
                )
                .await
        );
        assert!(worker.background_disk_recovery_allowed().await);
        worker.retire_endpoint().await;
        assert!(worker.registry_storage_pressure().await.is_none());
        assert!(!worker.background_disk_recovery_allowed().await);
    }

    #[tokio::test]
    async fn storage_recovery_does_not_survive_transport_failure_and_reconnect() {
        let worker = WorkerState::new(test_config("registry-outage"));
        let endpoint = worker.endpoint_snapshot().await;
        let network = worker.background_probe().await.unwrap();
        worker
            .record_registry_storage_pressure(
                &endpoint,
                &network,
                Some(RegistryStoragePressure::QuotaExhausted),
            )
            .await;
        worker.apply_health_status(WorkerStatus::Unreachable).await;
        assert!(worker.background_disk_recovery_allowed().await);
        let config = CircuitBreakerConfig::default();
        worker
            .record_transport_result(false, Duration::from_secs(30), &config)
            .await;
        assert!(worker.registry_storage_pressure().await.is_none());
        assert!(!worker.background_disk_recovery_allowed().await);
        worker
            .record_transport_result(true, Duration::from_secs(30), &config)
            .await;
        assert!(worker.background_network_allowed().await);
        assert!(worker.registry_storage_pressure().await.is_none());
        assert!(
            !worker.background_disk_recovery_allowed().await,
            "network recovery cannot refresh an old filesystem-pressure result"
        );
        assert!(
            !worker
                .record_registry_storage_pressure(
                    &endpoint,
                    &network,
                    Some(RegistryStoragePressure::QuotaExhausted),
                )
                .await
        );
    }

    #[tokio::test]
    async fn test_error_tracking() {
        let state = WorkerState::new(test_config("test"));

        assert!(state.last_error().await.is_none());

        state.set_error("Connection refused".to_string()).await;
        assert_eq!(
            state.last_error().await,
            Some("Connection refused".to_string())
        );

        // Recording failure with error message updates last_error
        state.record_failure(Some("Timeout".to_string())).await;
        assert_eq!(state.last_error().await, Some("Timeout".to_string()));

        // Recording failure without message keeps previous error
        state.record_failure(None).await;
        assert_eq!(state.last_error().await, Some("Timeout".to_string()));
    }

    #[tokio::test]
    async fn test_circuit_breaker_basic() {
        let state = WorkerState::new(test_config("test"));

        // Initial state is Closed
        assert_eq!(state.circuit_state().await, Some(CircuitState::Closed));

        // Record success
        state.record_success().await;
        assert_eq!(state.circuit_state().await, Some(CircuitState::Closed));

        // Open circuit
        state.open_circuit().await;
        assert_eq!(state.circuit_state().await, Some(CircuitState::Open));

        // Half-open
        state.half_open_circuit().await;
        assert_eq!(state.circuit_state().await, Some(CircuitState::HalfOpen));

        // Close circuit clears error
        state.set_error("Test error".to_string()).await;
        state.close_circuit().await;
        assert_eq!(state.circuit_state().await, Some(CircuitState::Closed));
        assert!(state.last_error().await.is_none());
    }

    #[tokio::test]
    async fn test_capabilities() {
        let state = WorkerState::new(test_config("test"));

        // Default capabilities: nothing installed
        assert!(!state.has_bun().await);
        assert!(!state.has_node().await);
        assert!(!state.has_rust().await);
        assert!(!state.has_nix().await);

        // Set capabilities with Rust
        let mut caps = WorkerCapabilities::new();
        caps.rustc_version = Some("1.87.0-nightly".to_string());
        caps.disk_free_gb = Some(4.0);
        caps.disk_total_gb = Some(120.0);
        state.set_capabilities(caps).await;

        assert!(state.has_rust().await);
        assert!(!state.has_bun().await);
        assert!(!state.has_node().await);
        let pressure = state.pressure_assessment().await;
        assert_eq!(
            pressure.state,
            crate::disk_pressure::PressureState::Critical
        );
        assert_eq!(
            pressure.reason_code,
            "disk_critical_without_fresh_telemetry"
        );

        // Set capabilities with all runtimes
        let mut caps = WorkerCapabilities::new();
        caps.rustc_version = Some("1.87.0".to_string());
        caps.bun_version = Some("1.2.0".to_string());
        caps.node_version = Some("22.0.0".to_string());
        state.set_capabilities(caps.clone()).await;

        assert!(state.has_rust().await);
        assert!(state.has_bun().await);
        assert!(state.has_node().await);

        // Verify capabilities retrieval
        let retrieved = state.capabilities().await;
        assert_eq!(retrieved.rustc_version, Some("1.87.0".to_string()));
        assert_eq!(retrieved.bun_version, Some("1.2.0".to_string()));
    }

    #[tokio::test]
    async fn test_capability_refresh_preserves_fresh_pressure_telemetry() {
        let state = WorkerState::new(test_config("test"));
        state
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                state: crate::disk_pressure::PressureState::Healthy,
                confidence: crate::disk_pressure::PressureConfidence::High,
                reason_code: "all_pressure_rules_within_threshold".to_string(),
                policy_rule: "fresh_telemetry".to_string(),
                disk_free_gb: Some(50.0),
                disk_total_gb: Some(100.0),
                disk_free_ratio: Some(0.5),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: Some(0.0),
                io_psi_full_avg60: None,
                memory_pressure: Some(10.0),
                telemetry_age_secs: Some(10),
                telemetry_received_at_unix_ms: None,
                pressure_mounts_v1: Default::default(),
                telemetry_fresh: true,
                evaluated_at_unix_ms: current_unix_ms(),
            })
            .await;

        let mut caps = WorkerCapabilities::new();
        caps.rustc_version = Some("1.87.0-nightly".to_string());
        caps.disk_free_gb = Some(90.0);
        caps.disk_total_gb = Some(120.0);
        state.set_capabilities(caps).await;

        let pressure = state.pressure_assessment().await;
        assert_eq!(pressure.state, crate::disk_pressure::PressureState::Healthy);
        assert_eq!(pressure.reason_code, "pressure_healthy");
        assert_eq!(pressure.policy_rule, "all_pressure_rules_within_threshold");
        assert_eq!(pressure.disk_free_gb, Some(90.0));
        assert_eq!(pressure.disk_total_gb, Some(120.0));
        assert_eq!(pressure.disk_free_ratio, Some(0.75));
        assert_eq!(pressure.disk_io_util_pct, Some(0.0));
        assert_eq!(pressure.memory_pressure, Some(10.0));
        assert!(pressure.telemetry_fresh);
        assert!(pressure.telemetry_age_secs.unwrap_or(u64::MAX) <= 11);
    }

    #[tokio::test]
    async fn test_capability_refresh_critical_disk_overrides_fresh_pressure() {
        let state = WorkerState::new(test_config("test"));
        state
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                state: crate::disk_pressure::PressureState::Healthy,
                confidence: crate::disk_pressure::PressureConfidence::High,
                reason_code: "all_pressure_rules_within_threshold".to_string(),
                policy_rule: "fresh_telemetry".to_string(),
                disk_free_gb: Some(50.0),
                disk_total_gb: Some(100.0),
                disk_free_ratio: Some(0.5),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: Some(0.0),
                io_psi_full_avg60: None,
                memory_pressure: Some(10.0),
                telemetry_age_secs: Some(10),
                telemetry_received_at_unix_ms: None,
                pressure_mounts_v1: Default::default(),
                telemetry_fresh: true,
                evaluated_at_unix_ms: current_unix_ms(),
            })
            .await;

        let mut caps = WorkerCapabilities::new();
        caps.rustc_version = Some("1.87.0-nightly".to_string());
        caps.disk_free_gb = Some(2.0);
        caps.disk_total_gb = Some(120.0);
        state.set_capabilities(caps).await;

        let pressure = state.pressure_assessment().await;
        assert_eq!(
            pressure.state,
            crate::disk_pressure::PressureState::Critical
        );
        assert_eq!(pressure.reason_code, "disk_free_below_critical_gb");
        assert_eq!(pressure.disk_free_gb, Some(2.0));
        assert!(pressure.telemetry_fresh);
        assert_eq!(pressure.disk_io_util_pct, Some(0.0));
        assert_eq!(pressure.memory_pressure, Some(10.0));
    }

    #[tokio::test]
    async fn capability_refresh_restores_large_disk_capacity_without_erasing_owners() {
        let worker = WorkerState::new(test_config("large-disk-recovery"));
        let caps = |free| WorkerCapabilities {
            disk_free_gb: Some(free),
            disk_total_gb: Some(900.0),
            build_disk_free_gb: Some(free),
            build_disk_total_gb: Some(900.0),
            ..Default::default()
        };
        worker.set_capabilities(caps(30.0)).await;
        assert!(worker.reserve_slots(1).await);

        let mut low = crate::disk_pressure::evaluate_pressure_policy(
            &caps(8.0),
            None,
            &DiskPressurePolicyConfig::default(),
        );
        low.telemetry_fresh = true;
        low.telemetry_age_secs = Some(5);
        low.disk_io_util_pct = Some(0.0);
        low.memory_pressure = Some(10.0);
        worker.set_pressure_assessment(low).await;
        assert_eq!(worker.available_slots().await, 0);
        assert_eq!(worker.used_slots(), 1);

        // Fresh CPU/IO evidence must not freeze the old disk Critical verdict
        // when a new capability probe demonstrates recovery above the cap.
        worker.set_capabilities(caps(30.0)).await;
        let recovered = worker.pressure_assessment().await;
        assert_eq!(recovered.state, PressureState::Warning);
        assert_eq!(recovered.reason_code, "disk_ratio_below_warning");
        assert!(recovered.telemetry_fresh);
        assert_eq!(recovered.memory_pressure, Some(10.0));
        assert!(recovered.telemetry_age_secs.unwrap() >= 5);
        assert_eq!(worker.effective_total_slots().await, 2);
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(worker.available_slots().await, 1);
        assert!(worker.reserve_slots(1).await);
        assert!(!worker.reserve_slots(1).await);
        worker.release_slots(2).await;
    }

    #[tokio::test]
    async fn capability_refresh_does_not_erase_fresh_memory_or_io_pressure() {
        for (free, total, io, memory, reason) in [
            (30.0, 900.0, 0.0, 98.0, "memory_pressure_critical"),
            (
                24.0,
                200.0,
                99.0,
                10.0,
                "disk_io_saturated_with_low_headroom",
            ),
        ] {
            let worker = WorkerState::new(test_config(reason));
            let mut previous = crate::disk_pressure::evaluate_pressure_policy(
                &WorkerCapabilities {
                    disk_free_gb: Some(2.0),
                    disk_total_gb: Some(total),
                    ..Default::default()
                },
                None,
                &DiskPressurePolicyConfig::default(),
            );
            previous.disk_io_util_pct = Some(io);
            previous.memory_pressure = Some(memory);
            previous.telemetry_age_secs = Some(5);
            previous.telemetry_fresh = true;
            worker.set_pressure_assessment(previous).await;
            worker
                .set_capabilities(WorkerCapabilities {
                    disk_free_gb: Some(free),
                    disk_total_gb: Some(total),
                    build_disk_free_gb: Some(free),
                    build_disk_total_gb: Some(total),
                    ..Default::default()
                })
                .await;
            let pressure = worker.pressure_assessment().await;
            assert_eq!(pressure.state, PressureState::Critical, "{reason}");
            assert_eq!(pressure.reason_code, reason);
            assert!(pressure.telemetry_fresh);
            assert_eq!(pressure.memory_pressure, Some(memory));
            assert_eq!(pressure.disk_io_util_pct, Some(io));
            assert!(worker.available_slots().await > 0);
            assert!(!worker.reserve_slots(1).await, "{reason}");
            assert_eq!(worker.used_slots(), 0);
        }
    }

    #[tokio::test]
    async fn capability_refresh_ages_previous_telemetry_instead_of_rejuvenating_it() {
        let worker = WorkerState::new(test_config("aged-pressure"));
        worker
            .set_pressure_assessment(PressureAssessment {
                state: PressureState::Critical,
                memory_pressure: Some(98.0),
                disk_io_util_pct: Some(0.0),
                telemetry_age_secs: Some(89),
                telemetry_fresh: true,
                evaluated_at_unix_ms: current_unix_ms() - 2_001,
                ..Default::default()
            })
            .await;
        let caps = WorkerCapabilities {
            disk_free_gb: Some(30.0),
            disk_total_gb: Some(900.0),
            build_disk_free_gb: Some(30.0),
            build_disk_total_gb: Some(900.0),
            ..Default::default()
        };
        for _ in 0..2 {
            worker.set_capabilities(caps.clone()).await;
            let pressure = worker.pressure_assessment().await;
            assert_eq!(pressure.state, PressureState::Warning);
            assert!(!pressure.telemetry_fresh);
            assert!(pressure.telemetry_age_secs.unwrap() >= 91);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_publication_waits_for_every_destination_before_committing() {
        for destination in ["circuit", "error", "lifecycle"] {
            for elapsed in [
                Duration::from_millis(19),
                Duration::from_millis(20),
                Duration::from_millis(21),
            ] {
                let worker = WorkerState::new(test_config("recovery-publication"));
                assert!(worker.reserve_slots(1).await);
                worker.enter_bypass(BypassFailureClass::Ssh).await;
                worker.open_circuit().await;
                worker.set_error("original failure".into()).await;
                let original = worker.lifecycle().await;
                let provenance = worker.network_revision_guard();
                let circuit = if destination == "circuit" {
                    Some(worker.circuit.write().await)
                } else {
                    None
                };
                let error = if destination == "error" {
                    Some(worker.last_error_msg.write().await)
                } else {
                    None
                };
                let lifecycle = if destination == "lifecycle" {
                    Some(worker.lifecycle.write().await)
                } else {
                    None
                };
                let committed = std::cell::Cell::new(false);
                let mut publication = Box::pin(worker.with_recovery_state_before(
                    tokio::time::Instant::now() + Duration::from_millis(20),
                    &provenance,
                    |lifecycle, circuit, error| {
                        committed.set(true);
                        lifecycle.recover_to_canary().unwrap();
                        lifecycle.promote_from_canary().unwrap();
                        circuit.close();
                        *error = None;
                    },
                ));
                std::future::poll_fn(|cx| {
                    assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                assert!(!committed.get());
                tokio::time::advance(elapsed).await;
                drop((circuit, error, lifecycle));
                let timely = elapsed < Duration::from_millis(20);
                assert_eq!(publication.await.is_some(), timely, "{destination}");
                assert_eq!(committed.get(), timely, "{destination}");
                assert_eq!(
                    worker.used_slots(),
                    1,
                    "recovery never retires a build owner"
                );
                if timely {
                    assert!(worker.lifecycle().await.is_schedulable());
                    assert_eq!(worker.circuit_stats().await.state(), CircuitState::Closed);
                    assert_eq!(worker.last_error().await, None);
                } else {
                    assert_eq!(worker.lifecycle().await, original);
                    assert_eq!(worker.circuit_stats().await.state(), CircuitState::Open);
                    assert_eq!(
                        worker.last_error().await.as_deref(),
                        Some("original failure")
                    );
                    assert!(
                        worker
                            .with_recovery_state_before(
                                tokio::time::Instant::now() + Duration::from_millis(20),
                                &provenance,
                                |lifecycle, circuit, error| {
                                    lifecycle.recover_to_canary().unwrap();
                                    lifecycle.promote_from_canary().unwrap();
                                    circuit.close();
                                    *error = None;
                                },
                            )
                            .await
                            .is_some()
                    );
                    assert!(worker.lifecycle().await.is_schedulable());
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_or_revoked_recovery_publication_retains_all_old_evidence() {
        for revoke in [false, true] {
            let worker = WorkerState::new(test_config("recovery-revoked"));
            worker.enter_bypass(BypassFailureClass::Ssh).await;
            worker.open_circuit().await;
            worker.set_error("retained failure".into()).await;
            let original = worker.lifecycle().await;
            let provenance = worker.network_revision_guard();
            let lifecycle = worker.lifecycle.write().await;
            let committed = std::cell::Cell::new(false);
            let mut publication = Box::pin(worker.with_recovery_state_before(
                tokio::time::Instant::now() + Duration::from_secs(1),
                &provenance,
                |_, _, _| committed.set(true),
            ));
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            if revoke {
                worker
                    .network_changes
                    .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
                drop(lifecycle);
                assert!(publication.await.is_none());
            } else {
                drop(publication);
                drop(lifecycle);
            }
            assert!(!committed.get());
            assert_eq!(worker.lifecycle().await, original);
            assert_eq!(worker.circuit_stats().await.state(), CircuitState::Open);
            assert_eq!(
                worker.last_error().await.as_deref(),
                Some("retained failure")
            );
        }
    }

    #[tokio::test]
    async fn coalesced_toolchain_registry_reclaims_completed_cancelled_and_panicked_owners() {
        let flights = ToolchainPreflightFlights::default();
        for index in 0..128 {
            let toolchain = format!("requested-toolchain-{index}");
            let ToolchainPreflightAdmission::Owner(mut owner) = flights.claim(&toolchain) else {
                panic!("an unused toolchain must have an owner");
            };
            let ToolchainPreflightAdmission::Waiting(mut waiter) = flights.claim(&toolchain) else {
                panic!("the second request must wait for the first observation");
            };
            assert!(*waiter.borrow());
            if index % 2 == 0 {
                assert_eq!(owner.run(async { index }).await, Some(index));
            }
            // The odd cases cancel before polling any remote work. Neither
            // those names nor successfully completed names remain registered.
            drop(owner);
            waiter.changed().await.unwrap();
            assert!(!*waiter.borrow());
            assert!(flights.owners.lock().unwrap().is_empty());
        }

        let ToolchainPreflightAdmission::Owner(owner) = flights.claim("panicked-toolchain") else {
            panic!("the panic fixture must own its probe");
        };
        let ToolchainPreflightAdmission::Waiting(mut waiter) = flights.claim("panicked-toolchain")
        else {
            panic!("the second panic-fixture request must wait");
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _owner = owner;
            panic!("probe owner panic fixture");
        }));
        assert!(result.is_err());
        waiter.changed().await.unwrap();
        assert!(!*waiter.borrow());
        assert!(flights.owners.lock().unwrap().is_empty());
        assert!(matches!(
            flights.claim("panicked-toolchain"),
            ToolchainPreflightAdmission::Owner(_)
        ));
        assert!(flights.owners.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn toolchain_cache_publication_does_not_refresh_evidence_after_waiting_past_deadline() {
        let worker = WorkerState::new(test_config("toolchain-cache-deadline"));
        worker
            .record_toolchain_preflight("stable".into(), false, Some("previous refusal".into()))
            .await;
        let original = worker.toolchain_preflight_status("stable").await.unwrap();
        let provenance = worker.network_revision_guard();
        let attempt = worker.begin_toolchain_preflight("stable").await;
        for usable in [false, true] {
            for lateness in [Duration::ZERO, Duration::from_millis(1)] {
                let guard = worker.toolchain_preflight.write().await;
                let budget = Duration::from_secs(2);
                let mut publication = Box::pin(worker.record_toolchain_preflight_before(
                    &attempt,
                    usable,
                    Some("late replacement".into()),
                    &provenance,
                    tokio::time::Instant::now() + budget,
                ));
                std::future::poll_fn(|cx| {
                    assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                tokio::time::advance(budget + lateness).await;
                drop(guard);
                assert!(!publication.await);
                let cached = worker.toolchain_preflight_status("stable").await.unwrap();
                assert!(!cached.usable);
                assert_eq!(cached.reason, original.reason);
                assert_eq!(cached.checked_at_unix_ms, original.checked_at_unix_ms);
            }
        }
        assert!(
            worker
                .record_toolchain_preflight_before(
                    &attempt,
                    true,
                    None,
                    &provenance,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                )
                .await
        );
        assert!(
            worker
                .toolchain_preflight_status("stable")
                .await
                .unwrap()
                .usable
        );
    }

    #[tokio::test]
    async fn queued_toolchain_cache_publication_rejects_revoked_original_permission() {
        for shared_transport in [false, true] {
            for usable in [false, true] {
                let worker = WorkerState::new(test_config("queued-preflight"));
                let provenance = worker.background_probe().await.unwrap();
                let attempt = worker.begin_toolchain_preflight("stable").await;
                let transition = worker.lock_network_publication(&provenance).await.unwrap();
                let cache = worker.toolchain_preflight.write().await;
                let mut publication = Box::pin(worker.record_toolchain_preflight_before(
                    &attempt,
                    usable,
                    (!usable).then(|| "toolchain_preflight_command_failed:1:old failure".into()),
                    &provenance,
                    tokio::time::Instant::now() + Duration::from_secs(30),
                ));
                std::future::poll_fn(|cx| {
                    assert!(std::future::Future::poll(publication.as_mut(), cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;

                let heartbeat = Duration::from_secs(30);
                let circuit = CircuitBreakerConfig::default();
                if shared_transport {
                    worker
                        .transport()
                        .record_result(false, heartbeat, &circuit)
                        .await;
                    assert_eq!(*provenance.changes.borrow(), provenance.revision);
                } else {
                    worker.require_connection_probe();
                }
                worker
                    .record_transport_result(true, heartbeat, &circuit)
                    .await;
                assert!(worker.background_network_allowed().await);
                assert!(!provenance.is_current());
                drop(cache);
                assert!(
                    !publication.await,
                    "shared={shared_transport}, usable={usable}: queued evidence retains its original epoch"
                );
                drop(transition);
                assert!(worker.toolchain_preflight.read().await.verdicts.is_empty());

                let fresh = worker.background_probe().await.unwrap();
                let attempt = worker.begin_toolchain_preflight("stable").await;
                assert!(
                    worker
                        .record_toolchain_preflight_before(
                            &attempt,
                            !usable,
                            usable.then(|| {
                                "toolchain_preflight_command_failed:1:fresh failure".into()
                            }),
                            &fresh,
                            tokio::time::Instant::now() + Duration::from_secs(1),
                        )
                        .await
                );
                assert_eq!(
                    worker
                        .toolchain_preflight_status("stable")
                        .await
                        .unwrap()
                        .usable,
                    !usable
                );
            }
        }
    }

    #[tokio::test]
    async fn test_toolchain_preflight_cache_records_fail_closed_reason() {
        let state = WorkerState::new(test_config("test"));

        state
            .record_toolchain_preflight(
                "nightly-2026-04-30".to_string(),
                false,
                Some("cargo binary not applicable".to_string()),
            )
            .await;

        let cached = state
            .toolchain_preflight_status("nightly-2026-04-30")
            .await
            .expect("toolchain preflight verdict should be cached");

        assert!(!cached.usable);
        assert_eq!(
            cached.reason.as_deref(),
            Some("cargo binary not applicable")
        );
        assert!(cached.is_fresh(Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn test_update_config() {
        let state = WorkerState::new(test_config("test"));

        {
            let config = state.config.read().await;
            assert_eq!(config.total_slots, 8);
            assert_eq!(config.priority, 100);
        }

        // Update config
        let mut new_config = test_config("test");
        new_config.total_slots = 16;
        new_config.priority = 200;
        state.update_config(new_config).await;

        let config = state.config.read().await;
        assert_eq!(config.total_slots, 16);
        assert_eq!(config.priority, 200);
    }

    #[tokio::test]
    async fn endpoint_retarget_invalidates_old_and_aba_probe_results() {
        let state = WorkerState::new(test_config("retarget"));
        let original = state.endpoint_snapshot().await;
        let mut replacement = original.config.clone();
        replacement.host = "replacement.host".to_string();
        assert!(state.update_config(replacement).await);
        assert!(state.lock_current_endpoint(&original).await.is_none());

        let intermediate = state.endpoint_snapshot().await;
        assert!(state.update_config(original.config.clone()).await);
        assert!(state.lock_current_endpoint(&original).await.is_none());
        assert!(state.lock_current_endpoint(&intermediate).await.is_none());
        let current = state.endpoint_snapshot().await;
        assert!(state.lock_current_endpoint(&current).await.is_some());

        let mut capacity_edit = current.config.clone();
        capacity_edit.total_slots += 1;
        capacity_edit.priority += 1;
        assert!(!state.update_config(capacity_edit).await);
        assert!(state.lock_current_endpoint(&current).await.is_some());
    }

    #[tokio::test]
    async fn endpoint_retarget_resets_observations_but_preserves_ownership_and_admin_intent() {
        for disabled in [false, true] {
            let state = WorkerState::new(test_config("retarget"));
            assert_eq!(state.probe_times(), Default::default());
            state.record_probe_time(100, true);
            state.record_probe_time(250, false);
            assert_eq!(state.probe_times().last_probe_unix_ms, Some(250));
            assert_eq!(state.probe_times().last_success_unix_ms, Some(100));
            assert!(state.reserve_slots(2).await);
            state
                .record_failure(Some("old host authentication stalled".into()))
                .await;
            state.set_last_latency_ms(Some(25_000));
            state
                .cached_projects
                .write()
                .await
                .push("old-project".into());
            state
                .record_toolchain_preflight("old-toolchain".into(), false, Some("old host".into()))
                .await;
            let mut capabilities = WorkerCapabilities::new();
            capabilities.rustc_version = Some("old-rustc".into());
            state.set_capabilities(capabilities).await;
            state.enter_bypass(BypassFailureClass::Ssh).await;
            if disabled {
                state.disable(Some("operator maintenance".into())).await;
            }
            let previous_admin = state.lifecycle().await.admin;
            let previous_reason = state.disabled_reason().await;
            let mut replacement = state.endpoint_snapshot().await.config;
            replacement.host = "new-lan-address".into();
            replacement.total_slots = 1;
            assert!(state.update_config(replacement).await);

            assert_eq!(state.used_slots(), 2, "old builds retain slot ownership");
            assert_eq!(state.available_slots().await, 0);
            assert_eq!(state.lifecycle().await.admin, previous_admin);
            assert_eq!(state.disabled_reason().await, previous_reason);
            assert_eq!(state.eligibility().await, EligibilityState::TemporaryBypass);
            assert_eq!(state.circuit_stats().await.consecutive_failures(), 0);
            assert!(state.last_error().await.is_none());
            assert!(state.last_latency_ms().is_none());
            assert_eq!(state.probe_times(), Default::default());
            assert!(state.cached_projects.read().await.is_empty());
            assert!(
                state
                    .toolchain_preflight_status("old-toolchain")
                    .await
                    .is_none()
            );
            assert!(state.capabilities().await.rustc_version.is_none());
            state.release_slots(2).await;
            assert_eq!(state.used_slots(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn named_tool_reload_wakes_idle_health_and_preserves_other_probe_deadlines() {
        let heartbeat = Duration::from_secs(600);
        let circuit = CircuitBreakerConfig {
            failure_threshold: 1,
            open_cooldown_secs: 900,
            ..Default::default()
        };
        for connected in [true, false] {
            for busy in [false, true] {
                let pool = WorkerPool::new().with_connection_monitoring();
                let mut config = test_config("tool-change");
                config.tools = vec![rch_common::types::WorkerToolProbe {
                    name: "clang".into(),
                    command: vec!["clang".into(), "--version".into()],
                }];
                pool.add_worker(config.clone()).await;
                let worker = pool.get(&config.id).await.unwrap();
                worker
                    .record_transport_result(true, heartbeat, &circuit)
                    .await;
                assert!(worker.reserve_slots(1).await);
                let permit = worker
                    .health_probe_permit(heartbeat, &circuit)
                    .await
                    .unwrap();
                worker
                    .record_transport_result(connected, heartbeat, &circuit)
                    .await;
                let in_flight = busy.then_some(permit);
                let transport = worker.transport();
                let before = transport.state.lock().await.next_probe.unwrap().remaining();
                let network = worker.network_revision_guard();
                let mut changes = pool.subscribe_endpoint_changes();

                config.tools[0].command[0] = "/opt/new/bin/clang".into();
                pool.add_worker(config.clone()).await;
                assert!(changes.has_changed().unwrap());
                changes.changed().await.unwrap();
                assert_eq!(worker.used_slots(), 1);
                assert_eq!(worker.transport_is_down().await, !connected);
                assert!(
                    network.is_current(),
                    "tool edits must not cancel active I/O"
                );
                assert_eq!(
                    transport
                        .state
                        .lock()
                        .await
                        .next_probe
                        .map_or(Duration::ZERO, TransportProbeDeadline::remaining),
                    if connected && !busy {
                        Duration::ZERO
                    } else {
                        before
                    },
                    "connected={connected}, busy={busy}",
                );
                if busy || !connected {
                    assert!(
                        worker
                            .health_probe_permit(heartbeat, &circuit)
                            .await
                            .is_none()
                    );
                } else {
                    assert!(
                        worker
                            .health_probe_permit(heartbeat, &circuit)
                            .await
                            .is_some()
                    );
                }
                pool.add_worker(config.clone()).await;
                assert!(
                    !changes.has_changed().unwrap(),
                    "unchanged tools need no wake"
                );
                drop(in_flight);
                worker.release_slots(1).await;
            }
        }
    }

    #[tokio::test]
    async fn endpoint_changes_notify_all_monitors_without_losing_busy_subscribers() {
        let pool = WorkerPool::new();
        let mut config = test_config("watched");
        pool.add_worker(config.clone()).await;
        let mut health = pool.subscribe_endpoint_changes();
        let mut recovery = pool.subscribe_endpoint_changes();
        config.priority += 1;
        pool.add_worker(config.clone()).await;
        assert!(!health.has_changed().unwrap());
        config.identity_file = "/new/key".into();
        pool.add_worker(config).await;
        assert!(health.has_changed().unwrap());
        assert!(recovery.has_changed().unwrap());
        health.changed().await.unwrap();
        recovery.changed().await.unwrap();
        assert_eq!(*health.borrow_and_update(), *recovery.borrow_and_update());
    }

    #[tokio::test(start_paused = true)]
    async fn inventory_resume_wakes_health_without_resetting_recovery_deadline() {
        let heartbeat = Duration::from_secs(30);
        let circuit = CircuitBreakerConfig {
            failure_threshold: 1,
            open_cooldown_secs: 900,
            ..Default::default()
        };
        for connected in [true, false] {
            let pool = WorkerPool::new().with_connection_monitoring();
            let config = test_config("returning");
            pool.add_worker(config.clone()).await;
            let worker = pool.get(&config.id).await.unwrap();
            worker
                .record_transport_result(true, heartbeat, &circuit)
                .await;
            assert!(worker.reserve_slots(1).await);
            let initial = worker
                .health_probe_permit(heartbeat, &circuit)
                .await
                .unwrap();
            worker
                .record_transport_result(connected, heartbeat, &circuit)
                .await;
            drop(initial);

            worker.drain_for_removal().await;
            worker.release_slots(1).await;
            assert!(worker.is_drained().await);
            assert!(worker.next_health_probe_in().await.is_none());
            let mut changes = pool.subscribe_endpoint_changes();
            tokio::time::advance(heartbeat).await;

            // With its sole worker drained, the monitor may be asleep for the
            // 900s fallback. Returning identical inventory must wake it even
            // though the connection endpoint and its existing clock are intact.
            pool.add_worker(config.clone()).await;
            assert!(
                changes.has_changed().unwrap(),
                "inventory resume must wake health"
            );
            changes.changed().await.unwrap();
            assert!(Arc::ptr_eq(&worker, &pool.get(&config.id).await.unwrap()));
            assert_eq!(worker.transport_is_down().await, !connected);
            assert_eq!(
                worker.next_health_probe_in().await,
                Some(if connected {
                    Duration::ZERO
                } else {
                    Duration::from_secs(870)
                })
            );
            pool.add_worker(config.clone()).await;
            assert!(
                !changes.has_changed().unwrap(),
                "unchanged active inventory needs no wake"
            );

            if connected {
                let due = worker
                    .health_probe_permit(heartbeat, &circuit)
                    .await
                    .unwrap();
                assert!(
                    !due.isolated,
                    "the verified healthy endpoint is immediately due"
                );
            } else {
                assert!(
                    worker
                        .health_probe_permit(heartbeat, &circuit)
                        .await
                        .is_none()
                );
                tokio::time::advance(Duration::from_secs(869)).await;
                assert_eq!(
                    worker.next_health_probe_in().await,
                    Some(Duration::from_secs(1))
                );
                assert!(
                    worker
                        .health_probe_permit(heartbeat, &circuit)
                        .await
                        .is_none()
                );
                tokio::time::advance(Duration::from_secs(1)).await;
                let due = worker
                    .health_probe_permit(heartbeat, &circuit)
                    .await
                    .unwrap();
                assert!(
                    due.isolated,
                    "outage recovery still waits the full 900 seconds"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_update_config_cancels_pending_removal_drain() {
        let state = WorkerState::new(test_config("test"));

        assert!(state.reserve_slots(1).await);
        state.drain_for_removal().await;
        assert_eq!(state.status().await, WorkerStatus::Draining);
        assert!(state.remove_after_drain_pending().await);

        let mut new_config = test_config("test");
        new_config.priority = 250;
        state.update_config(new_config).await;

        assert_eq!(state.status().await, WorkerStatus::Healthy);
        assert!(!state.remove_after_drain_pending().await);
        state.release_slots(1).await;
        assert_eq!(state.status().await, WorkerStatus::Healthy);
    }

    // ============== WorkerPool Tests ==============

    #[tokio::test]
    async fn test_pool_new_empty() {
        let pool = WorkerPool::new();
        assert!(pool.is_empty());
        assert_eq!(pool.len(), 0);
    }

    #[tokio::test]
    async fn test_pool_add_and_get() {
        let pool = WorkerPool::new();

        pool.add_worker(test_config("worker-1")).await;
        assert_eq!(pool.len(), 1);
        assert!(!pool.is_empty());

        let worker = pool.get(&WorkerId::new("worker-1")).await;
        assert!(worker.is_some());
        let worker = worker.unwrap();
        assert_eq!(worker.config.read().await.total_slots, 8);

        // Non-existent worker
        assert!(pool.get(&WorkerId::new("worker-2")).await.is_none());
    }

    #[tokio::test]
    async fn test_pool_add_duplicate_updates() {
        let pool = WorkerPool::new();

        pool.add_worker(test_config("worker-1")).await;
        assert_eq!(pool.len(), 1);

        // Adding same id again updates config, doesn't add new worker
        let mut updated_config = test_config("worker-1");
        updated_config.total_slots = 16;
        pool.add_worker(updated_config).await;

        assert_eq!(pool.len(), 1);

        let worker = pool.get(&WorkerId::new("worker-1")).await.unwrap();
        assert_eq!(worker.config.read().await.total_slots, 16);
    }

    #[tokio::test]
    async fn test_pool_remove_worker() {
        let pool = WorkerPool::new();

        pool.add_worker(test_config("worker-1")).await;
        pool.add_worker(test_config("worker-2")).await;
        assert_eq!(pool.len(), 2);

        // Remove existing
        assert!(pool.remove_worker(&WorkerId::new("worker-1")).await);
        assert_eq!(pool.len(), 1);
        assert!(pool.get(&WorkerId::new("worker-1")).await.is_none());
        assert!(pool.get(&WorkerId::new("worker-2")).await.is_some());

        // Remove non-existent
        assert!(!pool.remove_worker(&WorkerId::new("worker-1")).await);
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test]
    async fn test_pool_all_workers() {
        let pool = WorkerPool::new();

        pool.add_worker(test_config("worker-1")).await;
        pool.add_worker(test_config("worker-2")).await;

        // Disable one
        pool.get(&WorkerId::new("worker-1"))
            .await
            .unwrap()
            .disable(None)
            .await;

        let all = pool.all_workers().await;
        assert_eq!(all.len(), 2);
    }

    #[tokio::test]
    async fn test_pool_healthy_workers() {
        let pool = WorkerPool::new();

        pool.add_worker(test_config("healthy")).await;
        pool.add_worker(test_config("degraded")).await;
        pool.add_worker(test_config("unreachable")).await;
        pool.add_worker(test_config("disabled")).await;
        pool.add_worker(test_config("draining")).await;

        // Set statuses
        pool.get(&WorkerId::new("degraded"))
            .await
            .unwrap()
            .set_status(WorkerStatus::Degraded)
            .await;
        pool.get(&WorkerId::new("unreachable"))
            .await
            .unwrap()
            .set_status(WorkerStatus::Unreachable)
            .await;
        pool.get(&WorkerId::new("disabled"))
            .await
            .unwrap()
            .disable(None)
            .await;
        pool.get(&WorkerId::new("draining"))
            .await
            .unwrap()
            .drain()
            .await;

        let healthy = pool.healthy_workers().await;

        // Should include Healthy and Degraded only
        assert_eq!(healthy.len(), 2);

        // Collect worker ids manually
        let mut ids = Vec::new();
        for w in &healthy {
            ids.push(w.config.read().await.id.clone());
        }

        assert!(ids.contains(&WorkerId::new("healthy")));
        assert!(ids.contains(&WorkerId::new("degraded")));
    }

    #[tokio::test]
    async fn test_pool_set_status() {
        let pool = WorkerPool::new();
        pool.add_worker(test_config("worker-1")).await;

        pool.set_status(&WorkerId::new("worker-1"), WorkerStatus::Unreachable)
            .await;

        let worker = pool.get(&WorkerId::new("worker-1")).await.unwrap();
        assert_eq!(worker.status().await, WorkerStatus::Unreachable);

        // Setting status on non-existent worker is a no-op
        pool.set_status(&WorkerId::new("nonexistent"), WorkerStatus::Healthy)
            .await;
    }

    #[tokio::test]
    async fn test_pool_release_slots() {
        let pool = WorkerPool::new();
        pool.add_worker(test_config("worker-1")).await;

        let worker = pool.get(&WorkerId::new("worker-1")).await.unwrap();
        worker.reserve_slots(4).await;
        assert_eq!(worker.available_slots().await, 4);

        pool.release_slots(&WorkerId::new("worker-1"), 2).await;
        assert_eq!(worker.available_slots().await, 6);

        // Release on non-existent worker is a no-op
        pool.release_slots(&WorkerId::new("nonexistent"), 10).await;
    }

    #[tokio::test]
    async fn test_prune_drained() {
        let pool = WorkerPool::new();

        // Active worker
        let active = WorkerState::new(WorkerConfig {
            id: WorkerId::new("active"),
            host: "localhost".to_string(),
            user: "u".to_string(),
            identity_file: "i".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        });
        pool.add_worker_state(active).await;

        // User-drained worker with 0 slots used. This must remain in the pool
        // so `rch workers enable <id>` can bring it back.
        let user_drained_empty = WorkerState::new(WorkerConfig {
            id: WorkerId::new("user_drained_empty"),
            host: "localhost".to_string(),
            user: "u".to_string(),
            identity_file: "i".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        });
        user_drained_empty.drain().await;
        pool.add_worker_state(user_drained_empty).await;

        // Config-removal drain with 0 slots used. This is the only kind of
        // drained worker the background cleanup should prune.
        let removed_empty = WorkerState::new(WorkerConfig {
            id: WorkerId::new("removed_empty"),
            host: "localhost".to_string(),
            user: "u".to_string(),
            identity_file: "i".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        });
        removed_empty.drain_for_removal().await;
        pool.add_worker_state(removed_empty).await;

        // Config-removal drain with slots in use (should NOT be pruned yet).
        //
        // In production, slot reservation happens while the worker is
        // still healthy (selection path) and a subsequent removal drain just
        // stops new reservations without releasing the in-flight ones.
        // `reserve_slots` (correctly) refuses after drain, so the test
        // must mirror that ordering.
        let removed_busy = WorkerState::new(WorkerConfig {
            id: WorkerId::new("removed_busy"),
            host: "localhost".to_string(),
            user: "u".to_string(),
            identity_file: "i".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        });
        assert!(removed_busy.reserve_slots(1).await);
        removed_busy.drain_for_removal().await;
        pool.add_worker_state(removed_busy).await;

        assert_eq!(pool.len(), 4);

        let pruned = pool.prune_drained().await;
        assert_eq!(pruned, 1);
        assert_eq!(pool.len(), 3);

        assert!(pool.get(&WorkerId::new("active")).await.is_some());
        assert!(
            pool.get(&WorkerId::new("user_drained_empty"))
                .await
                .is_some()
        );
        assert!(pool.get(&WorkerId::new("removed_busy")).await.is_some());
        assert!(pool.get(&WorkerId::new("removed_empty")).await.is_none());

        let removed_busy = pool.get(&WorkerId::new("removed_busy")).await.unwrap();
        removed_busy.release_slots(1).await;
        assert_eq!(pool.prune_drained().await, 1);
        assert!(pool.get(&WorkerId::new("removed_busy")).await.is_none());
    }

    #[tokio::test]
    async fn test_prune_drained_empty_pool() {
        let pool = WorkerPool::new();
        let pruned = pool.prune_drained().await;
        assert_eq!(pruned, 0);
    }

    #[tokio::test]
    async fn test_prune_drained_no_draining_workers() {
        let pool = WorkerPool::new();
        pool.add_worker(test_config("worker-1")).await;
        pool.add_worker(test_config("worker-2")).await;

        let pruned = pool.prune_drained().await;
        assert_eq!(pruned, 0);
        assert_eq!(pool.len(), 2);
    }

    #[tokio::test]
    async fn test_pool_default() {
        let pool = WorkerPool::default();
        assert!(pool.is_empty());
    }

    #[tokio::test]
    async fn shared_transport_failure_invalidates_disk_capacity_until_fresh_probe() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};

        let worker = WorkerState::new(recovered_worker_config("shared-disk-worker", 8));
        let caps = WorkerCapabilities {
            disk_free_gb: Some(30.0),
            disk_total_gb: Some(900.0),
            build_disk_free_gb: Some(30.0),
            build_disk_total_gb: Some(900.0),
            ..Default::default()
        };
        worker.set_capabilities(caps.clone()).await;
        assert!(worker.reserve_slots(1).await);
        let before_failure = worker.capability_probe_context().await;
        let mut budget = DiskHeadroomAdmission {
            requested_gib: 8,
            floor_gib: 10,
            warm_policy: None,
            capacity: worker.disk_capacity_observation().await,
        };
        assert!(budget.check("shared-disk-worker", 12).is_ok());
        let heartbeat = Duration::from_secs(30);
        let circuit = CircuitBreakerConfig {
            failure_threshold: 1,
            ..Default::default()
        };

        // Historical recovery can revoke this shared endpoint directly,
        // without invoking the current Worker's disconnect callback.
        worker
            .transport()
            .record_result(false, heartbeat, &circuit)
            .await;
        assert!(!worker.reserve_slots(1).await);
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(
            budget.check("shared-disk-worker", 12),
            Err(DiskHeadroomRejection::Stale)
        );
        worker
            .record_transport_result(true, heartbeat, &circuit)
            .await;
        assert!(
            !worker
                .publish_capabilities(before_failure, caps.clone())
                .await
        );
        assert_eq!(
            budget.check("shared-disk-worker", 12),
            Err(DiskHeadroomRejection::Stale)
        );
        assert_eq!(worker.used_slots(), 1);

        worker.set_capabilities(caps).await;
        assert_eq!(
            budget.check("shared-disk-worker", 12),
            Err(DiskHeadroomRejection::Stale),
            "fresh telemetry cannot revive a previously captured admission token"
        );
        budget.capacity = worker.disk_capacity_observation().await;
        assert!(budget.check("shared-disk-worker", 12).is_ok());
        budget.requested_gib = 9;
        assert_eq!(
            budget.check("shared-disk-worker", 12),
            Err(DiskHeadroomRejection::Insufficient {
                free_gib: 30,
                required_gib: 31,
            })
        );
        assert_eq!(worker.used_slots(), 1);
        assert_eq!(worker.available_slots().await, 1);
    }
}
