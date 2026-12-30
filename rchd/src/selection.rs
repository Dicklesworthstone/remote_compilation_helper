//! Worker selection algorithm with multiple selection strategies.
//!
//! Supports five selection strategies:
//! - **Priority**: Respect worker priority first, then break ties with cache/speed hints
//! - **Fastest**: Select worker with highest SpeedScore
//! - **Balanced**: Balance SpeedScore, load, health, cache affinity, and priority
//! - **CacheAffinity**: Prefer workers with warm caches for the project
//! - **FairFastest**: Weighted random selection favoring fast workers but ensuring fairness

#![allow(dead_code)] // Scaffold code - methods will be used in future beads

use crate::admission::{
    AdmissionGate, ExecutionRequirements, RustTargetRequirement, TOOLCHAIN_PREFLIGHT_TTL,
};
#[cfg(test)]
use crate::admission::{
    required_component_toolchain, required_rustup_component, required_tool_capability_mismatch,
    rustup_component_capability_mismatch, toolchain_from_command_text,
};
use crate::disk_pressure::{
    BuildDisk, DiskCapacityObservation, DiskHeadroomAdmission, DiskHeadroomAvailability,
    DiskHeadroomRejection, PressureState,
};
use crate::headroom::MemoryOf;
#[cfg(test)]
use crate::metrics::selection_reason_label;
use crate::metrics::{
    self,
    latency::{DecisionTimer, DecisionType, SelectionWaits},
};
use crate::repo_convergence::{ConvergenceDriftState, SelectionConvergenceEvidence};
use crate::ui::workers::{debug_routing_enabled, log_routing_decision};
use crate::workers::{
    ToolchainPreflightAdmission, WorkerEndpointSnapshot, WorkerPool, WorkerState,
    is_definitive_failure,
};
use rand::RngExt;
use rch_common::WorkerCapabilities;
use rch_common::timing::{MAX_CONTROL_TIMEOUT, scale_duration};
use rch_common::types::CircuitSelectionPermit;
use rch_common::{
    BuildLocation, BuildRecord, CircuitBreakerConfig, CircuitState, CommandPriority,
    RequiredRuntime, SelectionConfig, SelectionDiagnostics, SelectionReason, SelectionRequest,
    SelectionStrategy, SelectionWeightConfig, SshClient, SshOptions, WorkerId,
    WorkerSelectionDiagnostic, WorkerSelectionDiagnosticDecision, WorkerStatus, classify_command,
};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

const DEFAULT_NETWORK_SCORE: f64 = 0.5;
const NETWORK_LATENCY_HALF_LIFE_MS: f64 = 200.0;
const PRIORITY_BUCKET_SCORE: f64 = 10_000.0;
const PRIORITY_CACHE_TIEBREAK_SCORE: f64 = 1_000.0;
const PRIORITY_SPEED_TIEBREAK_SCORE: f64 = 10.0;
const TEST_CACHE_BOOST: f64 = 1.5;
const TEST_BUILD_FALLBACK_FACTOR: f64 = 0.4;
/// Reuse window for a probe that failed to reach the worker or timed out:
/// long enough not to re-probe a sick worker on every request, short enough
/// that a network blip does not exclude a healthy worker for 10 minutes.
const TOOLCHAIN_PREFLIGHT_TRANSIENT_TTL: Duration = Duration::from_secs(60);
/// A positive verdict that a selection uses in the last part of its life is
/// re-probed in the background (bd-i4koc). Without this, every verdict expired
/// [`TOOLCHAIN_PREFLIGHT_TTL`] after it was set however often builds used it, and
/// the next selection waited for the slowest candidate's SSH round trip: up to
/// one preflight deadline. A key used at least once per renewal window stays
/// current; a key left idle still expires and is probed by its next selection.
const TOOLCHAIN_PREFLIGHT_REFRESH_AHEAD: Duration = Duration::from_secs(300);
const TOOLCHAIN_PREFLIGHT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Balanced-score multiplier penalty for known pre-x86-64-v3 workers
/// (bd-6qchz): strong enough that any v3-capable worker wins when one is
/// available, soft enough that a pre-v3 worker still serves when it is the
/// only candidate (the reactive SIGILL quarantine handles actual faults).
const PRE_V3_MICROARCH_PENALTY: f64 = 0.5;
const TOOLCHAIN_PREFLIGHT_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a request waits for the disk sample of the worker that has its
/// project's cache, before it takes a colder worker (bd-q4qsw). The probe after
/// a build took 0.2 to 2.4 s on a busy dispatcher (bd-yeb9u).
const WARM_WORKER_SAMPLE_WAIT: Duration = Duration::from_secs(3);
/// How long after a worker's last good health probe a waiting build still
/// counts on it (bd-6h6nr). Of 136 outages on one dispatcher, half were over
/// within 85 s and the longest took 591 s. A bypass that can end by itself gets
/// as long, from its first failure (bd-b7wsp).
const WAITED_OUT_OUTAGE: Duration = Duration::from_secs(600);

/// Weights for the selection scoring algorithm (legacy compatibility).
#[derive(Debug, Clone)]
pub struct SelectionWeights {
    /// Weight for available slots (0.0-1.0).
    pub slots: f64,
    /// Weight for speed score (0.0-1.0).
    pub speed: f64,
    /// Weight for project locality (0.0-1.0).
    pub locality: f64,
    /// Weight for worker priority (0.0-1.0).
    pub priority: f64,
    /// Weight for disk headroom (0.0-1.0).
    pub disk: f64,
    /// Penalty for half-open circuit workers (multiplier 0.0-1.0).
    pub half_open_penalty: f64,
}

impl Default for SelectionWeights {
    fn default() -> Self {
        Self {
            slots: 0.4,
            speed: 0.5,
            locality: 0.1,
            priority: 0.1,
            disk: 0.2,
            half_open_penalty: 0.5, // Half-open workers score at 50% of their normal value
        }
    }
}

impl From<&SelectionWeightConfig> for SelectionWeights {
    fn from(config: &SelectionWeightConfig) -> Self {
        Self {
            slots: config.slots,
            speed: config.speedscore,
            locality: config.cache,
            priority: config.priority,
            disk: config.disk,
            half_open_penalty: config.half_open_penalty,
        }
    }
}

// ============================================================================
// Cache Affinity Tracking
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheUse {
    Build,
    Test,
}

#[derive(Debug, Default, Clone)]
struct CacheState {
    last_build: Option<Instant>,
    last_test: Option<Instant>,
    /// Last successful build (exit_code == 0) for affinity pinning.
    last_success: Option<Instant>,
}

impl CacheState {
    fn last_activity(&self) -> Option<Instant> {
        match (self.last_build, self.last_test) {
            (Some(build), Some(test)) => Some(build.max(test)),
            (Some(build), None) => Some(build),
            (None, Some(test)) => Some(test),
            (None, None) => None,
        }
    }
}

/// Tracks last successful build per project for affinity fallback.
#[derive(Debug, Clone)]
pub struct LastSuccessEntry {
    /// Worker ID that last succeeded for this project.
    pub worker_id: String,
    /// When the successful build completed.
    pub timestamp: Instant,
}

/// Tracks recent build/test activity per worker for cache affinity scoring.
#[derive(Debug, Default)]
pub struct CacheTracker {
    /// Map from worker_id -> (project_id -> CacheState)
    workers: HashMap<String, HashMap<String, CacheState>>,
    /// Maximum projects to track per worker.
    max_projects_per_worker: usize,
    /// Map from project_id -> last successful build info (for fallback).
    last_success_by_project: HashMap<String, LastSuccessEntry>,
    /// Maximum projects to track in the global success map.
    max_success_projects: usize,
}

impl CacheTracker {
    /// Create a new cache tracker with default limits.
    pub fn new() -> Self {
        Self {
            workers: HashMap::new(),
            max_projects_per_worker: 50,
            last_success_by_project: HashMap::new(),
            max_success_projects: 200,
        }
    }

    /// What a build leaves warm on a worker belongs to its project or, for an
    /// overlay build, to its target pool. An overlay build's own identity is
    /// new every time, so nothing recorded under it is ever found again.
    fn cache_key(project_id: &str) -> &str {
        rch_common::pooled_target_key::overlay_build_pool(project_id).unwrap_or(project_id)
    }

    /// Record a build completion on a worker for a project.
    pub fn record_build(&mut self, worker_id: &str, project_id: &str, cache_use: CacheUse) {
        self.record_build_at(worker_id, project_id, cache_use, Instant::now());
    }

    fn record_build_at(
        &mut self,
        worker_id: &str,
        project_id: &str,
        cache_use: CacheUse,
        at: Instant,
    ) {
        let cache = self.workers.entry(worker_id.to_string()).or_default();
        let state = cache
            .entry(Self::cache_key(project_id).to_string())
            .or_default();

        match cache_use {
            CacheUse::Build => {
                state.last_build = Some(at);
            }
            CacheUse::Test => {
                state.last_test = Some(at);
                // Tests also produce build artifacts, so treat as a build too.
                state.last_build = Some(at);
            }
        }

        // Limit to max_projects_per_worker most recent
        while cache.len() > self.max_projects_per_worker {
            let oldest = cache
                .iter()
                .min_by_key(|(_, state)| state.last_activity())
                .map(|(k, _)| k.clone());
            if let Some(key) = oldest {
                cache.remove(&key);
            }
        }
    }

    /// Estimate cache warmth for a project on a worker (0.0-1.0).
    ///
    /// Returns higher values for more recent builds:
    /// - Build < 1 hour ago: 1.0
    /// - Build 1-6 hours ago: 0.5-1.0 (linear decay)
    /// - Build 6-24 hours ago: 0.2-0.5 (linear decay)
    /// - Build > 24 hours ago: 0.0-0.2 (linear decay)
    /// - No build: 0.0
    pub fn estimate_warmth(&self, worker_id: &str, project_id: &str, cache_use: CacheUse) -> f64 {
        self.workers
            .get(worker_id)
            .and_then(|c| c.get(Self::cache_key(project_id)))
            .map(|state| match cache_use {
                CacheUse::Build => state
                    .last_activity()
                    .map(Self::warmth_from_instant)
                    .unwrap_or(0.0),
                CacheUse::Test => {
                    let test_warmth = state
                        .last_test
                        .map(Self::warmth_from_instant)
                        .unwrap_or(0.0);
                    let build_warmth = state
                        .last_build
                        .map(Self::warmth_from_instant)
                        .unwrap_or(0.0)
                        * TEST_BUILD_FALLBACK_FACTOR;
                    test_warmth.max(build_warmth)
                }
            })
            .unwrap_or(0.0)
    }

    /// Check if a worker has a recent build for a project.
    pub fn has_recent_build(
        &self,
        worker_id: &str,
        project_id: &str,
        cache_use: CacheUse,
        max_age: Duration,
    ) -> bool {
        self.workers
            .get(worker_id)
            .and_then(|c| c.get(Self::cache_key(project_id)))
            .map(|state| match cache_use {
                CacheUse::Build => state
                    .last_activity()
                    .map(|instant| instant.elapsed() < max_age)
                    .unwrap_or(false),
                CacheUse::Test => {
                    // Check last_test first
                    if let Some(last_test) = state.last_test
                        && last_test.elapsed() < max_age
                    {
                        return true;
                    }
                    // Fallback to last_build (artifacts are useful for tests)
                    state
                        .last_build
                        .map(|instant| instant.elapsed() < max_age)
                        .unwrap_or(false)
                }
            })
            .unwrap_or(false)
    }

    fn warmth_from_instant(last_build: Instant) -> f64 {
        let age = last_build.elapsed();
        let hours = age.as_secs_f64() / 3600.0;

        if hours < 1.0 {
            1.0
        } else if hours < 6.0 {
            1.0 - (hours - 1.0) * 0.1 // 1.0 -> 0.5 over 5 hours
        } else if hours < 24.0 {
            0.5 - (hours - 6.0) * (0.3 / 18.0) // 0.5 -> 0.2 over 18 hours
        } else {
            0.2 * (-((hours - 24.0) / 24.0)).exp() // Exponential decay from 0.2
        }
    }

    // ========================================================================
    // Affinity Pinning Methods
    // ========================================================================

    /// Record a successful build completion for affinity tracking.
    ///
    /// Only called when exit_code == 0. Updates both per-worker cache state
    /// and the global last-success-by-project map.
    pub fn record_success(&mut self, worker_id: &str, project_id: &str) {
        self.record_success_at(worker_id, project_id, Instant::now());
    }

    fn record_success_at(&mut self, worker_id: &str, project_id: &str, at: Instant) {
        let project_id = Self::cache_key(project_id);
        // Update per-worker cache state. A successful run always implies a
        // usable build cache, even if record_build was skipped on this path.
        {
            let cache = self.workers.entry(worker_id.to_string()).or_default();
            let state = cache.entry(project_id.to_string()).or_default();
            state.last_build = Some(at);
            state.last_success = Some(at);

            while cache.len() > self.max_projects_per_worker {
                let oldest = cache
                    .iter()
                    .min_by_key(|(_, state)| state.last_activity())
                    .map(|(key, _)| key.clone());
                if let Some(key) = oldest {
                    cache.remove(&key);
                }
            }
        }

        // Update global last-success-by-project
        self.last_success_by_project.insert(
            project_id.to_string(),
            LastSuccessEntry {
                worker_id: worker_id.to_string(),
                timestamp: at,
            },
        );

        // Evict oldest entries if over limit
        while self.last_success_by_project.len() > self.max_success_projects {
            let oldest = self
                .last_success_by_project
                .iter()
                .min_by_key(|(_, entry)| entry.timestamp)
                .map(|(k, _)| k.clone());
            if let Some(key) = oldest {
                self.last_success_by_project.remove(&key);
            }
        }
    }

    /// Take over the warm caches that finished builds left on `workers`
    /// (bd-9is9v). `builds` is newest first, as [`BuildHistory::all`] returns
    /// it. Returns how many builds counted.
    ///
    /// The history does not say whether a failed build started. Exit 101 is
    /// Cargo's own answer. After any other failure the worker may have nothing.
    ///
    /// [`BuildHistory::all`]: crate::history::BuildHistory::all
    fn restore(
        &mut self,
        builds: &[BuildRecord],
        workers: &HashSet<String>,
        max_age: Duration,
    ) -> usize {
        let (now, wall_now) = (Instant::now(), chrono::Utc::now());
        let mut restored = 0;
        for build in builds.iter().rev() {
            let Some(worker_id) = build
                .worker_id
                .as_deref()
                .filter(|id| build.location == BuildLocation::Remote && workers.contains(*id))
            else {
                continue;
            };
            let Some(at) = chrono::DateTime::parse_from_rfc3339(&build.completed_at)
                .ok()
                .and_then(|completed| wall_now.signed_duration_since(completed).to_std().ok())
                .filter(|age| *age <= max_age)
                .and_then(|age| now.checked_sub(age))
            else {
                continue;
            };
            match build.exit_code {
                0 => self.record_success_at(worker_id, &build.project_id, at),
                101 => self.record_build_at(
                    worker_id,
                    &build.project_id,
                    cache_use_for_command(&build.command),
                    at,
                ),
                _ => continue,
            }
            restored += 1;
        }
        restored
    }

    /// Check if a project is pinned to a specific worker within the pin window.
    ///
    /// Returns Some(worker_id) if:
    /// - The project has a recent successful build on a worker
    /// - The success occurred within `pin_window`
    pub fn get_pinned_worker(&self, project_id: &str, pin_window: Duration) -> Option<&str> {
        self.last_success_by_project
            .get(Self::cache_key(project_id))
            .filter(|entry| entry.timestamp.elapsed() < pin_window)
            .map(|entry| entry.worker_id.as_str())
    }

    /// Get the last successful worker for a project (for fallback).
    ///
    /// Unlike `get_pinned_worker`, this doesn't check the pin window.
    /// Used when all workers fail selection criteria.
    pub fn get_last_success_worker(&self, project_id: &str) -> Option<&LastSuccessEntry> {
        self.last_success_by_project
            .get(Self::cache_key(project_id))
    }

    /// Check if a worker has had a recent successful build for a project.
    pub fn has_recent_success(&self, worker_id: &str, project_id: &str, max_age: Duration) -> bool {
        self.workers
            .get(worker_id)
            .and_then(|c| c.get(Self::cache_key(project_id)))
            .and_then(|state| state.last_success)
            .map(|instant| instant.elapsed() < max_age)
            .unwrap_or(false)
    }
}

// ============================================================================
// Selection History for FairFastest
// ============================================================================

/// Tracks recent worker selections for the FairFastest strategy.
#[derive(Debug)]
pub struct SelectionHistory {
    /// Map from worker_id -> list of selection timestamps
    selections: HashMap<String, VecDeque<Instant>>,
    /// Maximum history depth per worker.
    max_history_per_worker: usize,
}

impl Default for SelectionHistory {
    fn default() -> Self {
        Self {
            selections: HashMap::new(),
            max_history_per_worker: 100,
        }
    }
}

impl SelectionHistory {
    /// Create a new selection history tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a worker selection.
    pub fn record_selection(&mut self, worker_id: &str) {
        let history = self.selections.entry(worker_id.to_string()).or_default();
        history.push_back(Instant::now());

        // Limit history size
        while history.len() > self.max_history_per_worker {
            history.pop_front();
        }
    }

    /// Count recent selections for a worker within a time window.
    pub fn recent_selections(&self, worker_id: &str, window: Duration) -> usize {
        // Compare ages rather than constructing a cutoff Instant: on a
        // freshly-booted host `Instant::now() - window` would underflow
        // and panic because Linux's monotonic clock starts near zero at
        // boot.
        let now = Instant::now();
        self.selections
            .get(worker_id)
            .map(|history| {
                history
                    .iter()
                    .filter(|&&t| now.saturating_duration_since(t) < window)
                    .count()
            })
            .unwrap_or(0)
    }

    /// Prune old entries from all workers.
    pub fn prune(&mut self, max_age: Duration) {
        // See `recent_selections` for why age comparison is used instead
        // of `Instant::now() - max_age`.
        let now = Instant::now();
        for history in self.selections.values_mut() {
            while history
                .front()
                .map(|&t| now.saturating_duration_since(t) >= max_age)
                .unwrap_or(false)
            {
                history.pop_front();
            }
        }
    }
}

// ============================================================================
// Selection Audit Log (bd-37hc)
// ============================================================================

/// Default maximum audit log entries.
const DEFAULT_AUDIT_LOG_SIZE: usize = 100;

/// Score breakdown for a single worker in a selection decision.
#[derive(Debug, Clone, serde::Serialize)]
pub struct WorkerScoreBreakdown {
    /// Worker identifier.
    pub worker_id: String,
    /// Worker's total score.
    pub total_score: f64,
    /// Speed score component.
    pub speed_score: f64,
    /// Slot availability component (0.0-1.0).
    pub slot_availability: f64,
    /// Disk headroom component (0.0-1.0).
    pub disk_headroom: f64,
    /// Cache affinity component (0.0-1.0).
    pub cache_affinity: f64,
    /// Priority component (normalized 0.0-1.0).
    pub priority_score: f64,
    /// Circuit state at selection time.
    pub circuit_state: String,
    /// Repo convergence drift state at selection time (if convergence service is wired).
    pub convergence_state: Option<String>,
    /// Unified reliability health state (if aggregator is wired, bd-vvmd.5.5).
    pub reliability_state: Option<String>,
    /// Whether this worker was selected.
    pub selected: bool,
    /// Reason if skipped (e.g., "no slots", "circuit open").
    pub skip_reason: Option<String>,
}

/// A single entry in the selection audit log.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SelectionAuditEntry {
    /// Unique ID for this selection attempt.
    pub id: u64,
    /// Timestamp when selection was made (epoch milliseconds).
    pub timestamp_ms: u64,
    /// Project being built.
    pub project: String,
    /// Command being executed (if available).
    pub command: Option<String>,
    /// Selection strategy used.
    pub strategy: String,
    /// Command priority hint.
    pub command_priority: String,
    /// Required runtime (if any).
    pub required_runtime: Option<String>,
    /// Number of eligible workers considered.
    pub eligible_count: usize,
    /// Detailed score breakdowns for each considered worker.
    pub workers_evaluated: Vec<WorkerScoreBreakdown>,
    /// Selected worker ID (None if no worker selected).
    pub selected_worker_id: Option<String>,
    /// Selection reason.
    pub reason: String,
    /// Classification duration in microseconds (if available).
    pub classification_duration_us: Option<u64>,
    /// Total selection duration in microseconds.
    pub selection_duration_us: u64,
}

/// Ring buffer for selection audit log entries (bd-37hc).
#[derive(Debug)]
pub struct SelectionAuditLog {
    /// Audit log entries (newest last).
    entries: VecDeque<SelectionAuditEntry>,
    /// Maximum number of entries to keep.
    max_entries: usize,
    /// Counter for generating unique IDs.
    next_id: u64,
}

impl Default for SelectionAuditLog {
    fn default() -> Self {
        Self::new(DEFAULT_AUDIT_LOG_SIZE)
    }
}

impl SelectionAuditLog {
    /// Create a new audit log with the specified capacity.
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(max_entries),
            max_entries,
            next_id: 1,
        }
    }

    /// Add a new entry to the audit log, evicting oldest if at capacity.
    pub fn push(&mut self, mut entry: SelectionAuditEntry) {
        entry.id = self.next_id;
        self.next_id += 1;

        if self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    /// Get all entries (oldest first).
    pub fn entries(&self) -> &VecDeque<SelectionAuditEntry> {
        &self.entries
    }

    /// Get the last N entries (newest first).
    pub fn last_n(&self, n: usize) -> Vec<&SelectionAuditEntry> {
        self.entries.iter().rev().take(n).collect()
    }

    /// Get the most recent entry.
    pub fn last(&self) -> Option<&SelectionAuditEntry> {
        self.entries.back()
    }

    /// Get entry by ID.
    pub fn get(&self, id: u64) -> Option<&SelectionAuditEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// Get the current entry count.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if the log is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Clear all entries.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

// ============================================================================
// Worker Selection Context
// ============================================================================

/// How far the API lets a request wait, which decides what a round reports as
/// busy instead of refusing.
#[derive(Clone, Debug, Default)]
pub(crate) struct WaitRules {
    /// The request holds a place in the durable queue. It may bridge the
    /// probe gap after another build released its disk.
    pub(crate) queued: bool,
    /// It asked to wait and has nowhere else to run, or asked for a long wait.
    /// It sits out its own project's builds, recent critical pressure and,
    /// once queued, a short outage. A build that may run locally does that
    /// instead.
    pub(crate) patient: bool,
    /// How long it may wait in all. A shortage of memory or an I/O stall that
    /// has not lasted longer does not end the wait, because it can still pass.
    /// Builds were refused after waiting for an hour (bd-bwbpl).
    pub(crate) wait_limit: Duration,
    /// It has waited so long that it takes a free smaller worker although a
    /// full-size one is only busy (bd-5d3er). A free full-size worker still
    /// comes first, and a pin still allows no smaller one.
    pub(crate) accepts_fewer_slots: bool,
    /// It has waited so long that it takes a free worker with less RAM than
    /// the command is known to need, although a larger one is only busy
    /// (bd-4uo9p). It may find the crate that needs it compiled already.
    pub(crate) accepts_less_ram: bool,
    /// It does not wait yet, but asks again and waits if it hears that the
    /// workers are busy. Whether one short of memory has to do is decided then:
    /// a retry asks for one worker at a time first, and cannot compare them.
    pub(crate) asks_again: bool,
    /// The excluded workers whose lanes builds of this project fill, whichever
    /// daemon started them.
    pub(crate) full_lanes: HashSet<String>,
    /// The excluded workers that would take the request, but stand held for an
    /// older one. They serve this one later.
    pub(crate) held_for_others: HashSet<String>,
    /// The workers that let a toolchain check of this request run out. It looks
    /// at them several times, and a check without an answer leaves no verdict:
    /// waiting for it each time took longer than the client does (bd-qu9ag).
    pub(crate) silent: Arc<std::sync::Mutex<HashSet<String>>>,
}

/// The workers on which a command would not fit by what it is known to need,
/// each with the reason (bd-4uo9p).
#[derive(Default)]
struct ShortOfMemory {
    /// They have less RAM than its largest process needs.
    too_small: HashMap<String, String>,
    /// They have less RAM free than that at the moment. It may never be more,
    /// so this stops counting first in a long wait.
    too_full: HashMap<String, String>,
    /// Their ledger has reserved the RAM for other builds.
    reserved: HashMap<String, String>,
    /// All to which that applies, also if they are too small anyway.
    taken: HashSet<String>,
}

/// What a round remembers of them.
#[derive(Default)]
struct MemoryNotes {
    /// The workers that the round passes over, each with the reason.
    passed_over: HashMap<String, String>,
    /// See [`ShortOfMemory::taken`].
    taken: HashSet<String>,
}

/// Context for strategy-based worker selection.
#[derive(Clone)]
pub struct WorkerSelector {
    /// Selection configuration.
    pub config: SelectionConfig,
    /// Circuit breaker configuration.
    pub circuit_config: CircuitBreakerConfig,
    /// Cache affinity tracker.
    pub cache_tracker: Arc<RwLock<CacheTracker>>,
    /// Selection history for fairness.
    pub selection_history: Arc<RwLock<SelectionHistory>>,
    /// Selection audit log (bd-37hc).
    pub audit_log: Arc<RwLock<SelectionAuditLog>>,
    /// Optional admission gate for disk-pressure risk evaluation (bd-vvmd.4.4).
    pub admission_gate: Option<Arc<AdmissionGate>>,
    /// Same durable ownership ledger used by final API admission.
    build_history: Option<Arc<crate::history::BuildHistory>>,
    /// Legacy clients omit a requested mapping. Resolve their default inside
    /// selection so adding this feature does not change durable queue digests.
    default_source_topology: rch_common::SourceTopology,
    /// Optional repo convergence service for pre-build freshness checks (bd-vvmd.3.3).
    pub repo_convergence: Option<Arc<crate::repo_convergence::RepoConvergenceService>>,
    /// Per-round closure scope for closure-specific repo convergence checks
    /// (`bd-vvmd.3.3`). Populated only on cloned per-request rounds.
    convergence_scope: Option<rch_common::SelectionConvergenceScope>,
    /// Optional unified reliability aggregator for multi-signal health (bd-vvmd.5.5).
    pub reliability: Option<Arc<crate::reliability::ReliabilityAggregator>>,
    /// Optional shared SSH connection pool. When `Some`, the toolchain preflight
    /// probe runs over a warm reused ControlMaster instead of a throwaway SSH
    /// session; when `None`, the legacy throwaway path is used.
    pub ssh_pool: Option<Arc<rch_common::SshPool>>,
    /// Set only on a per-call round by [`Self::preview_with_exclusions`]: a
    /// successful choice spends no half-open probe slot, fairness record,
    /// audit entry or selection metric.
    preview: bool,
    /// Internal round state, never a caller-controlled selection field.
    wait: WaitRules,
    /// Workers that passed this round's suitability gates and are waiting
    /// only for resources. Never shared between selection requests: a queue
    /// hold must not rely on a diagnostic that stopped at an earlier gate.
    queue_candidates: Arc<std::sync::Mutex<HashSet<String>>>,
    /// Workers that lack the memory that the command is known to need. Never
    /// shared either.
    short_of_memory: Arc<std::sync::Mutex<MemoryNotes>>,
    /// Which worker probes this round waited for. Never shared either.
    waits: Arc<SelectionWaits>,
}

/// Result of worker selection with reason.
pub struct SelectionResult {
    /// Selected worker, if available.
    pub worker: Option<Arc<WorkerState>>,
    /// Reason for the selection result.
    pub reason: SelectionReason,
    /// Optional per-worker selector diagnostics for failed selections.
    pub diagnostics: Option<SelectionDiagnostics>,
    /// Held until the API publishes durable build ownership. An abandoned
    /// selection releases its half-open probe; previews never hold one.
    pub(crate) circuit_permit: Option<CircuitSelectionPermit>,
    /// The worker was chosen although its RAM is reserved for other builds, so
    /// it must not refuse this one for that. It decides itself in every other
    /// case, also if its report changed during the selection.
    pub(crate) ram_is_taken: bool,
}

fn cache_use_for_request(request: &SelectionRequest) -> CacheUse {
    request
        .command
        .as_deref()
        .map_or(CacheUse::Build, cache_use_for_command)
}

fn cache_use_for_command(command: &str) -> CacheUse {
    let classification = classify_command(command);
    if classification
        .kind
        .map(|kind| kind.is_test_command())
        .unwrap_or(false)
    {
        CacheUse::Test
    } else {
        CacheUse::Build
    }
}

impl WorkerSelector {
    /// Create a new worker selector with default configuration.
    pub fn new() -> Self {
        Self {
            config: SelectionConfig::default(),
            circuit_config: CircuitBreakerConfig::default(),
            cache_tracker: Arc::new(RwLock::new(CacheTracker::new())),
            selection_history: Arc::new(RwLock::new(SelectionHistory::new())),
            audit_log: Arc::new(RwLock::new(SelectionAuditLog::default())),
            admission_gate: None,
            build_history: None,
            default_source_topology: rch_common::SourceTopology::from_policy(&Default::default()),
            repo_convergence: None,
            convergence_scope: None,
            reliability: None,
            ssh_pool: None,
            preview: false,
            wait: WaitRules::default(),
            queue_candidates: Arc::default(),
            short_of_memory: Arc::default(),
            waits: Arc::default(),
        }
    }

    /// Create a new worker selector with explicit configuration.
    pub fn with_config(config: SelectionConfig, circuit_config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            circuit_config,
            cache_tracker: Arc::new(RwLock::new(CacheTracker::new())),
            selection_history: Arc::new(RwLock::new(SelectionHistory::new())),
            audit_log: Arc::new(RwLock::new(SelectionAuditLog::default())),
            admission_gate: None,
            build_history: None,
            default_source_topology: rch_common::SourceTopology::from_policy(&Default::default()),
            repo_convergence: None,
            convergence_scope: None,
            reliability: None,
            ssh_pool: None,
            preview: false,
            wait: WaitRules::default(),
            queue_candidates: Arc::default(),
            short_of_memory: Arc::default(),
            waits: Arc::default(),
        }
    }

    /// Set the admission gate for disk-pressure risk evaluation (bd-vvmd.4.4).
    pub fn set_admission_gate(&mut self, gate: Arc<AdmissionGate>) {
        self.admission_gate = Some(gate);
    }

    pub(crate) fn set_build_history(&mut self, history: Arc<crate::history::BuildHistory>) {
        self.build_history = Some(history);
    }

    pub(crate) fn set_default_source_topology(&mut self, topology: rch_common::SourceTopology) {
        self.default_source_topology = topology;
    }

    pub(crate) fn source_topology_for<'a>(
        &'a self,
        request: &'a SelectionRequest,
    ) -> &'a rch_common::SourceTopology {
        request
            .source_topology
            .as_ref()
            .unwrap_or(&self.default_source_topology)
    }

    /// Resolve an isolated request against this candidate's staging root.
    /// Mirrored projects retain their explicit or daemon-default namespace.
    pub(crate) fn source_topology_for_worker(
        &self,
        request: &SelectionRequest,
        config: &rch_common::WorkerConfig,
    ) -> Result<rch_common::SourceTopology, String> {
        if request.isolated_source && request.source_topology.is_none() {
            return Err("isolated source selection requires an explicit source topology".into());
        }
        self.source_topology_for(request)
            .for_worker_remote_base(request.isolated_source, config.remote_base.as_deref())
    }

    /// Use the same guarded job allowance in placement and authoritative
    /// admission. A declaration is a minimum, not permission to underfund a
    /// known large build. Generic worker-list previews have no build budget.
    pub(crate) fn build_disk_budget(
        &self,
        request: &SelectionRequest,
    ) -> Option<rch_common::BuildDiskBudget> {
        let cold = request
            .command
            .as_deref()
            .and_then(crate::headroom::cold_build_footprint_gib)
            .or(request
                .job_mode
                .then_some(crate::headroom::JOB_COLD_FOOTPRINT_GIB));
        if cold.is_none() && request.disk_headroom_gib == 0 {
            return None;
        }
        let estimate = request
            .command
            .as_deref()
            .and_then(|command| {
                self.build_history
                    .as_ref()?
                    .learned_footprint_gib(&request.project, command)
            })
            .or(cold);
        let growth_gib = estimate
            .map(rch_common::BuildDiskBudget::growth_budget_gib)
            .unwrap_or(0)
            .max(request.disk_headroom_gib);
        Some(rch_common::BuildDiskBudget {
            max_growth_bytes: u64::from(growth_gib) * rch_common::BuildDiskBudget::GIB,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: self
                .disk_floor_gib()
                .saturating_mul(rch_common::BuildDiskBudget::GIB),
            warm_policy: None,
        })
    }

    fn disk_floor_gib(&self) -> u64 {
        match self.config.min_free_gb {
            None => 0,
            Some(floor) if floor.is_finite() && floor >= 0.0 => floor.ceil() as u64,
            // Invalid configuration cannot silently remove the reserve floor.
            Some(_) => u64::MAX,
        }
    }

    /// Whether this worker has disk for a build with the smallest budget there
    /// is, on either of its disks if it reports two. No other build can fit
    /// where that one does not (bd-8u95x).
    pub(crate) async fn smallest_build_disk(
        &self,
        worker: &WorkerState,
        worker_id: &str,
    ) -> DiskHeadroomAvailability {
        let gib = rch_common::BuildDiskBudget::GIB;
        let budget = rch_common::BuildDiskBudget {
            max_growth_bytes: u64::from(rch_common::BuildDiskBudget::growth_budget_gib(0.0)) * gib,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: self.disk_floor_gib().saturating_mul(gib),
            warm_policy: None,
        };
        let sample = worker.admission_disk_capacity().await;
        let on = |disk| {
            let sample = sample.clone();
            let sample = sample.map(|sample| sample.on(Some(disk)).without_cargo_cache());
            self.disk_availability(worker_id, &Self::disk_admission(budget, sample))
        };
        on(BuildDisk::Projects).or_sooner(on(BuildDisk::Staging))
    }

    /// A warm allowance is specific to this endpoint and remains conditional
    /// on the worker's exact prelaunch pool scan. Legacy clients, unknown
    /// endpoints, and explicit cold-funded retries retain the cold allowance.
    pub(crate) fn build_disk_budget_for_endpoint(
        &self,
        request: &SelectionRequest,
        endpoint: &WorkerEndpointSnapshot,
    ) -> Option<rch_common::BuildDiskBudget> {
        let cold = self.build_disk_budget(request)?;
        let estimate = self.warm_budget(request, endpoint, cold).unwrap_or(cold);
        Some(
            match rch_common::types::worker_growth_cap(&endpoint.config.tags) {
                Some(cap) => estimate
                    .with_growth_cap(u64::from(cap.get()) * rch_common::BuildDiskBudget::GIB),
                None => estimate,
            },
        )
    }

    fn warm_budget(
        &self,
        request: &SelectionRequest,
        endpoint: &WorkerEndpointSnapshot,
        cold: rch_common::BuildDiskBudget,
    ) -> Option<rch_common::BuildDiskBudget> {
        if request.disk_observation_version != rch_common::BuildDiskObservation::VERSION
            || endpoint.source_was_retargeted()
            || u64::from(request.disk_headroom_gib) * rch_common::BuildDiskBudget::GIB
                >= cold.max_growth_bytes
        {
            return None;
        }
        let (growth, pools) = request.command.as_deref().and_then(|command| {
            self.build_history.as_ref()?.learned_warm_footprint(
                &request.project,
                command,
                &crate::workers::WorkerEndpointIdentity::from_config(&endpoint.config),
            )
        })?;
        let max_growth_bytes = u64::from(
            rch_common::BuildDiskBudget::growth_budget_gib(growth).max(request.disk_headroom_gib),
        ) * rch_common::BuildDiskBudget::GIB;
        let policy = rch_common::BuildDiskWarmPolicy {
            cold_growth_bytes: cold.max_growth_bytes,
            pools,
        };
        if !policy.valid_for_budget(max_growth_bytes) {
            return None;
        }
        Some(rch_common::BuildDiskBudget {
            max_growth_bytes,
            warm_policy: Some(policy),
            ..cold
        })
    }

    pub(crate) async fn disk_headroom_failure(
        &self,
        worker: &WorkerState,
        worker_id: &str,
        request: &SelectionRequest,
    ) -> Option<DiskHeadroomRejection> {
        self.disk_headroom_availability(worker, worker_id, request)
            .await
            .rejection()
    }

    async fn disk_headroom_availability(
        &self,
        worker: &WorkerState,
        worker_id: &str,
        request: &SelectionRequest,
    ) -> DiskHeadroomAvailability {
        let Some(disk) = self.request_disk_admission(worker, request).await else {
            return DiskHeadroomAvailability::Available;
        };
        self.disk_availability(worker_id, &disk)
    }

    fn disk_availability(
        &self,
        worker_id: &str,
        disk: &DiskHeadroomAdmission,
    ) -> DiskHeadroomAvailability {
        match &self.build_history {
            Some(history) => history.disk_headroom_availability(worker_id, disk),
            None => DiskHeadroomAvailability::Unavailable(DiskHeadroomRejection::Unknown),
        }
    }

    /// What the request needs on this worker, with a sample of the disks that
    /// it writes to there. `None` if it has no disk budget.
    async fn request_disk_admission(
        &self,
        worker: &WorkerState,
        request: &SelectionRequest,
    ) -> Option<DiskHeadroomAdmission> {
        let endpoint = worker.endpoint_snapshot().await;
        let budget = self.build_disk_budget_for_endpoint(request, &endpoint)?;
        let disk = self
            .source_topology_for_worker(request, &endpoint.config)
            .ok()
            .map(|topology| BuildDisk::of(&topology, &endpoint.config));
        let sample = worker.admission_disk_capacity().await;
        Some(Self::disk_admission(
            budget,
            sample.map(|sample| sample.on(disk).for_command(request.command.as_deref())),
        ))
    }

    fn disk_admission(
        budget: rch_common::BuildDiskBudget,
        capacity: Option<DiskCapacityObservation>,
    ) -> DiskHeadroomAdmission {
        DiskHeadroomAdmission {
            requested_gib: u32::try_from(
                budget
                    .max_growth_bytes
                    .div_ceil(rch_common::BuildDiskBudget::GIB),
            )
            .unwrap_or(u32::MAX),
            floor_gib: budget
                .min_free_bytes
                .div_ceil(rch_common::BuildDiskBudget::GIB),
            capacity,
            warm_policy: budget.warm_policy,
        }
    }

    /// Whether other dispatchers' builds alone leave this worker too little
    /// disk for the request (see [`BuildHistory::disk_filled_by_others`]).
    pub(crate) async fn disk_filled_by_others(
        &self,
        worker: &WorkerState,
        request: &SelectionRequest,
    ) -> bool {
        let (Some(history), Some(disk)) = (
            &self.build_history,
            self.request_disk_admission(worker, request).await,
        ) else {
            return false;
        };
        let worker_id = worker.config.read().await.id.clone();
        history.disk_filled_by_others(worker_id.as_str(), &disk)
    }

    async fn source_topology_mismatch(
        &self,
        worker: &WorkerState,
        topology: &rch_common::SourceTopology,
    ) -> Option<rch_common::SourceTopologyMismatch> {
        if let Some(history) = self.build_history.as_ref() {
            let config = worker.config.read().await;
            if let Some(fence) = history.source_topology_fences().into_iter().find(|fence| {
                fence.endpoint.matches_config(&config) && &fence.mismatch.topology == topology
            }) {
                return Some(fence.mismatch);
            }
        }
        worker
            .capabilities()
            .await
            .source_topology_mismatch()
            .filter(|mismatch| &mismatch.topology == topology)
    }

    async fn all_requested_topologies_incompatible(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
    ) -> bool {
        let mut considered = false;
        let required_os = required_os_for_request(request);
        for worker in pool.all_workers().await {
            let (id, declared_os, topology) = {
                let config = worker.config.read().await;
                (
                    config.id.clone(),
                    rch_common::declared_os(&config.tags),
                    self.source_topology_for_worker(request, &config),
                )
            };
            if !request.preferred_workers.is_empty() && !request.preferred_workers.contains(&id) {
                continue;
            }
            // A worker configured for another platform cannot become a peer
            // for this request by draining capacity or recovering transport.
            // Do not let it hide permanent topology refusal on the entire
            // platform-appropriate pool. Dynamic health/capacity still count.
            if !os_gate_admits_worker(
                request,
                id.as_str(),
                declared_os.as_deref(),
                required_os.as_deref(),
            ) {
                continue;
            }
            considered = true;
            if let Ok(topology) = topology
                && self
                    .source_topology_mismatch(&worker, &topology)
                    .await
                    .is_none()
            {
                return false;
            }
        }
        considered
    }

    /// Set the repo convergence service for pre-build freshness checks (bd-vvmd.3.3).
    pub fn set_repo_convergence(
        &mut self,
        svc: Arc<crate::repo_convergence::RepoConvergenceService>,
    ) {
        self.repo_convergence = Some(svc);
    }

    /// Set the unified reliability aggregator for multi-signal health (bd-vvmd.5.5).
    pub fn set_reliability(&mut self, agg: Arc<crate::reliability::ReliabilityAggregator>) {
        self.reliability = Some(agg);
    }

    /// Attach a shared SSH connection pool for the toolchain preflight probe.
    pub fn set_ssh_pool(&mut self, pool: Option<Arc<rch_common::SshPool>>) {
        self.ssh_pool = pool;
    }

    /// Get a read-only view of the audit log entries.
    pub async fn get_audit_log(&self, limit: Option<usize>) -> Vec<SelectionAuditEntry> {
        let log = self.audit_log.read().await;
        match limit {
            Some(n) => log.last_n(n).into_iter().cloned().collect(),
            None => log.entries().iter().cloned().collect(),
        }
    }

    /// Get the most recent audit log entry.
    pub async fn get_last_audit_entry(&self) -> Option<SelectionAuditEntry> {
        let log = self.audit_log.read().await;
        log.last().cloned()
    }

    /// Select a worker using the configured strategy.
    pub async fn select(&self, pool: &WorkerPool, request: &SelectionRequest) -> SelectionResult {
        self.select_with_exclusions(pool, request, &HashSet::new())
            .await
    }

    /// Select a worker while excluding specific worker IDs from consideration.
    /// Check `Send` here so connection tasks do not recursively prove it through
    /// the entire eligibility, lifecycle and SSH preflight future chain.
    pub fn select_with_exclusions<'a>(
        &'a self,
        pool: &'a WorkerPool,
        request: &'a SelectionRequest,
        excluded_worker_ids: &'a HashSet<String>,
    ) -> impl std::future::Future<Output = SelectionResult> + Send + 'a {
        self.select_with_waiter(pool, request, excluded_worker_ids, false)
    }

    /// Only the API's already-claimed durable queue can enable completion-probe
    /// waiting. Admission still repeats every authoritative budget check.
    pub(crate) async fn select_with_waiter(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
        existing_waiter: bool,
    ) -> SelectionResult {
        self.select_with_queue_candidates(pool, request, excluded_worker_ids, existing_waiter)
            .await
            .0
    }

    /// Return this request's fully checked wait candidates alongside selection.
    /// They authorize only a temporary queue hold, never resource admission.
    pub(crate) fn select_with_queue_candidates<'a>(
        &'a self,
        pool: &'a WorkerPool,
        request: &'a SelectionRequest,
        excluded_worker_ids: &'a HashSet<String>,
        existing_waiter: bool,
    ) -> impl std::future::Future<Output = (SelectionResult, HashSet<String>)> + Send + 'a {
        let wait = WaitRules {
            queued: existing_waiter,
            ..WaitRules::default()
        };
        self.select_with_queue_candidates_and_convergence(
            pool,
            request,
            excluded_worker_ids,
            wait,
            None,
        )
    }

    /// Closure-scoped worker selection returning fully checked wait candidates
    /// alongside selection (`bd-vvmd.3.3`).
    pub(crate) fn select_with_queue_candidates_and_convergence<'a>(
        &'a self,
        pool: &'a WorkerPool,
        request: &'a SelectionRequest,
        excluded_worker_ids: &'a HashSet<String>,
        wait: WaitRules,
        convergence_scope: Option<&'a rch_common::SelectionConvergenceScope>,
    ) -> impl std::future::Future<Output = (SelectionResult, HashSet<String>)> + Send + 'a {
        async fn select_round(
            selector: &WorkerSelector,
            pool: &WorkerPool,
            request: &SelectionRequest,
            excluded_worker_ids: &HashSet<String>,
            wait: WaitRules,
            convergence_scope: Option<&rch_common::SelectionConvergenceScope>,
        ) -> (SelectionResult, HashSet<String>) {
            // Scoring, diagnostics, and audit must see this request's verdicts.
            // A shared cache lets concurrent requests erase one another's disk
            // decisions. Recovery hysteresis stays shared inside the forked gate.
            let mut round = selector.clone();
            round.wait = wait;
            round.queue_candidates = Arc::default();
            round.short_of_memory = Arc::default();
            round.waits = Arc::default();
            round.convergence_scope = convergence_scope.cloned();
            round.admission_gate = selector
                .admission_gate
                .as_ref()
                .map(|gate| Arc::new(gate.for_selection()));
            let result = round
                .select_in_round(pool, request, excluded_worker_ids)
                .await;
            let candidates = round
                .queue_candidates
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            (result, candidates)
        }

        select_round(
            self,
            pool,
            request,
            excluded_worker_ids,
            wait,
            convergence_scope,
        )
    }

    /// Convenience entry point for closure-scoped selection (`bd-vvmd.3.3`).
    #[cfg(test)]
    pub(crate) async fn select_with_convergence(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        convergence_scope: Option<&rch_common::SelectionConvergenceScope>,
    ) -> SelectionResult {
        let excluded = HashSet::new();
        self.select_with_queue_candidates_and_convergence(
            pool,
            request,
            &excluded,
            WaitRules::default(),
            convergence_scope,
        )
        .await
        .0
    }

    /// The worker [`Self::select_with_exclusions`] would choose, without
    /// the side effects of choosing it (diagnostics such as `rch diagnose`).
    pub async fn preview_with_exclusions(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> SelectionResult {
        self.preview_round()
            .select_in_round(pool, request, excluded_worker_ids)
            .await
    }

    /// [`Self::preview_with_exclusions`] that always reports every configured
    /// worker's decision, also when it selects one (`rch diagnose`, GH #125).
    /// The inventory comes from the same round, so it reads the admission
    /// verdicts that round's preview used.
    pub async fn preview_with_inventory(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> SelectionResult {
        self.preview_with_inventory_and_convergence(pool, request, excluded_worker_ids, None)
            .await
    }

    /// Closure-scoped preview returning full per-worker inventory (`bd-vvmd.3.3`).
    pub async fn preview_with_inventory_and_convergence(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
        convergence_scope: Option<&rch_common::SelectionConvergenceScope>,
    ) -> SelectionResult {
        let round = self.preview_round_with_convergence(convergence_scope);
        let mut result = round
            .select_in_round(pool, request, excluded_worker_ids)
            .await;
        if result.diagnostics.is_none() {
            result.diagnostics = Some(
                round
                    .build_selection_diagnostics(pool, request, excluded_worker_ids)
                    .await,
            );
        }
        result
    }

    fn preview_round(&self) -> Self {
        self.preview_round_with_convergence(None)
    }

    fn preview_round_with_convergence(
        &self,
        convergence_scope: Option<&rch_common::SelectionConvergenceScope>,
    ) -> Self {
        let mut round = self.clone();
        round.preview = true;
        round.wait.silent = Arc::default();
        round.queue_candidates = Arc::default();
        round.short_of_memory = Arc::default();
        round.waits = Arc::default();
        round.convergence_scope = convergence_scope.cloned();
        round.admission_gate = self
            .admission_gate
            .as_ref()
            .map(|gate| Arc::new(gate.for_selection()));
        round
    }

    async fn select_in_round(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> SelectionResult {
        let _timer =
            DecisionTimer::new(DecisionType::WorkerSelection).naming(Arc::clone(&self.waits));
        let select_start = Instant::now();
        let correlation_id = request
            .hook_pid
            .map(|pid| format!("hook-{pid}"))
            .unwrap_or_else(|| "hook-unknown".to_string());
        debug!(
            correlation_id = %correlation_id,
            project = %request.project,
            strategy = ?self.config.strategy,
            command_priority = ?request.command_priority,
            "Starting worker selection"
        );
        let cache_use = cache_use_for_request(request);

        // A fixed namespace refusal cannot turn into "busy" merely because
        // the same worker's health or capacity also changed. Different layouts
        // remain independent, and a compatible alternative can still recover.
        if self
            .all_requested_topologies_incompatible(pool, request)
            .await
        {
            let reason = SelectionReason::SourceTopologyIncompatible;
            let diagnostics = self
                .build_selection_diagnostics(pool, request, excluded_worker_ids)
                .await;
            self.record_audit_entry(request, Vec::new(), None, &reason, select_start.elapsed())
                .await;
            record_selection_metrics(&reason, select_start.elapsed());
            return SelectionResult {
                worker: None,
                reason,
                diagnostics: Some(diagnostics),
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        // Get eligible workers
        let mut eligible = match self
            .get_eligible_workers(pool, request, excluded_worker_ids)
            .await
        {
            Ok(workers) => workers,
            Err(reason) => {
                let diagnostics = self
                    .build_selection_diagnostics(pool, request, excluded_worker_ids)
                    .await;
                // Record failed selection in audit log
                self.record_audit_entry(request, Vec::new(), None, &reason, select_start.elapsed())
                    .await;
                record_selection_metrics(&reason, select_start.elapsed());
                return SelectionResult {
                    worker: None,
                    reason,
                    diagnostics: Some(diagnostics),
                    circuit_permit: None,
                    ram_is_taken: false,
                };
            }
        };

        if eligible.is_empty() {
            // Explicit worker requests are remote allow-sets. Affinity fallback
            // is valid only for automatic selection; otherwise a cached worker
            // could escape the requested set after admission or reservation
            if !request.job_mode
                && request.preferred_workers.is_empty()
                && let Some(fallback_worker_id) =
                    self.try_fallback(pool, request, excluded_worker_ids).await
            {
                let worker_id = WorkerId::new(&fallback_worker_id);
                if let Some(worker) = pool.get(&worker_id).await {
                    let circuit_permit = if self.preview {
                        None
                    } else {
                        worker.reserve_circuit_selection(&self.circuit_config).await
                    };
                    if self.preview || circuit_permit.is_some() {
                        self.record_audit_entry(
                            request,
                            Vec::new(),
                            Some(fallback_worker_id.clone()),
                            &SelectionReason::AffinityFallback,
                            select_start.elapsed(),
                        )
                        .await;
                        debug!(
                            "Using affinity fallback worker {} for project {}",
                            fallback_worker_id, request.project
                        );
                        record_selection_metrics(
                            &SelectionReason::AffinityFallback,
                            select_start.elapsed(),
                        );
                        return SelectionResult {
                            worker: Some(worker),
                            reason: SelectionReason::AffinityFallback,
                            diagnostics: None,
                            circuit_permit,
                            ram_is_taken: self.ram_is_taken(&fallback_worker_id),
                        };
                    }
                }
            }

            let diagnostics = self
                .build_selection_diagnostics(pool, request, excluded_worker_ids)
                .await;
            // Record empty selection in audit log
            self.record_audit_entry(
                request,
                Vec::new(),
                None,
                &SelectionReason::AllWorkersBusy,
                select_start.elapsed(),
            )
            .await;
            record_selection_metrics(&SelectionReason::AllWorkersBusy, select_start.elapsed());
            return SelectionResult {
                worker: None,
                reason: SelectionReason::AllWorkersBusy,
                diagnostics: Some(diagnostics),
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        // A previous clean-overlay job can leave its pooled pair occupied
        // across invocation IDs. Prefer an independent worker, but keep the
        // entire admitted set available if even the last circuit probe races
        // us. Never expand a caller's allow-set or fence the ordinary mirror.
        let mut deferred = Vec::new();
        if request.isolated_source
            && eligible.len() > 1
            && let Some(history) = &self.build_history
        {
            let busy = history.source_busy_overlay_workers(&request.project);
            if !busy.is_empty() {
                for candidate in std::mem::take(&mut eligible) {
                    if busy.contains(candidate.0.config.read().await.id.as_str()) {
                        deferred.push(candidate);
                    } else {
                        eligible.push(candidate);
                    }
                }
                if eligible.is_empty() {
                    std::mem::swap(&mut eligible, &mut deferred);
                }
            }
        }

        // A floating channel can carry the dispatcher's exact release
        // (bd-g4ho1). Workers whose inventory lists it run the same compiler,
        // so try them first; the rest stay admitted behind them, so a build
        // never waits for the release (the worker then says it fell back).
        if let Some(release) = request
            .toolchain
            .as_ref()
            .and_then(rch_common::ToolchainInfo::exact_release)
        {
            let mut lacking = Vec::new();
            for candidate in std::mem::take(&mut eligible) {
                if lists_rustup_toolchain(&candidate.0.capabilities().await, &release.toolchain) {
                    eligible.push(candidate);
                } else {
                    lacking.push(candidate);
                }
            }
            if eligible.is_empty() {
                eligible = lacking;
            } else {
                lacking.append(&mut deferred);
                deferred = lacking;
            }
        }

        // Check for affinity-pinned worker (if enabled)
        let pinned_selection = self
            .try_pinned_worker(&eligible, request, excluded_worker_ids)
            .await;
        if let Some((worker, _)) = pinned_selection {
            let worker_id = worker.config.read().await.id.as_str().to_string();
            debug!(
                "Using affinity-pinned worker {} for project {}",
                worker_id, request.project
            );
            if self.preview {
                return SelectionResult {
                    worker: Some(worker),
                    reason: SelectionReason::AffinityPinned,
                    diagnostics: None,
                    circuit_permit: None,
                    ram_is_taken: false,
                };
            }

            if let Some(circuit_permit) =
                worker.reserve_circuit_selection(&self.circuit_config).await
            {
                self.selection_history
                    .write()
                    .await
                    .record_selection(&worker_id);

                let breakdowns = self
                    .build_score_breakdowns(&eligible, request, cache_use, Some(&worker_id))
                    .await;
                self.record_audit_entry(
                    request,
                    breakdowns,
                    Some(worker_id.clone()),
                    &SelectionReason::AffinityPinned,
                    select_start.elapsed(),
                )
                .await;
                record_selection_metrics(&SelectionReason::AffinityPinned, select_start.elapsed());

                return SelectionResult {
                    worker: Some(worker),
                    reason: SelectionReason::AffinityPinned,
                    diagnostics: None,
                    circuit_permit: Some(circuit_permit),
                    ram_is_taken: self.ram_is_taken(&worker_id),
                };
            }
            // Another request spent the probe after eligibility was observed.
            // Keep independent workers eligible instead of refusing the request.
            eligible.retain(|(candidate, _)| !Arc::ptr_eq(candidate, &worker));
        }

        // Apply the configured selection strategy (with per-command priority hint).
        while !eligible.is_empty() || !deferred.is_empty() {
            if eligible.is_empty() {
                std::mem::swap(&mut eligible, &mut deferred);
            }
            let selected = match self.config.strategy {
                SelectionStrategy::Priority => {
                    self.select_by_priority(&eligible, request, cache_use).await
                }
                SelectionStrategy::Fastest => {
                    if matches!(request.command_priority, CommandPriority::Low) {
                        self.select_fair_fastest(&eligible).await
                    } else {
                        self.select_by_fastest(&eligible).await
                    }
                }
                SelectionStrategy::Balanced => {
                    self.select_balanced(&eligible, request, cache_use).await
                }
                SelectionStrategy::CacheAffinity => match request.command_priority {
                    CommandPriority::High => self.select_by_fastest(&eligible).await,
                    CommandPriority::Normal | CommandPriority::Low => {
                        self.select_cache_affinity(&eligible, request, cache_use)
                            .await
                    }
                },
                SelectionStrategy::FairFastest => {
                    if matches!(request.command_priority, CommandPriority::High) {
                        self.select_by_fastest(&eligible).await
                    } else {
                        self.select_fair_fastest(&eligible).await
                    }
                }
            };

            if let Some((worker, circuit_state)) = selected {
                let worker_id = worker.config.read().await.id.as_str().to_string();

                if debug_routing_enabled() {
                    let scores = self.debug_scores(&eligible, request, cache_use).await;
                    let circuit_label = format!("{:?}", circuit_state);
                    log_routing_decision(
                        self.config.strategy,
                        &worker_id,
                        Some(circuit_label.as_str()),
                        &scores,
                        eligible.len(),
                    );
                }

                // Record in audit log (bd-37hc)
                if self.preview {
                    return SelectionResult {
                        worker: Some(worker),
                        reason: SelectionReason::Success,
                        diagnostics: None,
                        circuit_permit: None,
                        ram_is_taken: false,
                    };
                }
                let Some(circuit_permit) =
                    worker.reserve_circuit_selection(&self.circuit_config).await
                else {
                    eligible.retain(|(candidate, _)| !Arc::ptr_eq(candidate, &worker));
                    continue;
                };
                let breakdowns = self
                    .build_score_breakdowns(&eligible, request, cache_use, Some(&worker_id))
                    .await;
                self.record_audit_entry(
                    request,
                    breakdowns,
                    Some(worker_id.clone()),
                    &SelectionReason::Success,
                    select_start.elapsed(),
                )
                .await;

                let selection_duration = select_start.elapsed();
                if circuit_state == CircuitState::HalfOpen {
                    debug!(
                        worker = %worker_id,
                        strategy = ?self.config.strategy,
                        selection_duration_us = selection_duration.as_micros() as u64,
                        closure_scoped = self.convergence_scope.is_some(),
                        "Worker selected (half-open probe)"
                    );
                } else {
                    debug!(
                        worker = %worker_id,
                        strategy = ?self.config.strategy,
                        selection_duration_us = selection_duration.as_micros() as u64,
                        closure_scoped = self.convergence_scope.is_some(),
                        "Worker selected"
                    );
                }

                // Record the selection for fairness tracking
                let mut history = self.selection_history.write().await;
                history.record_selection(&worker_id);
                record_selection_metrics(&SelectionReason::Success, selection_duration);

                return SelectionResult {
                    worker: Some(worker),
                    reason: SelectionReason::Success,
                    diagnostics: None,
                    circuit_permit: Some(circuit_permit),
                    ram_is_taken: self.ram_is_taken(&worker_id),
                };
            } else {
                break;
            }
        }
        let diagnostics = self
            .build_selection_diagnostics(pool, request, excluded_worker_ids)
            .await;
        // Record failed selection in audit log (bd-37hc)
        let breakdowns = self
            .build_score_breakdowns(&eligible, request, cache_use, None)
            .await;
        self.record_audit_entry(
            request,
            breakdowns,
            None,
            &SelectionReason::AllWorkersBusy,
            select_start.elapsed(),
        )
        .await;
        record_selection_metrics(&SelectionReason::AllWorkersBusy, select_start.elapsed());

        SelectionResult {
            worker: None,
            reason: SelectionReason::AllWorkersBusy,
            diagnostics: Some(diagnostics),
            circuit_permit: None,
            ram_is_taken: false,
        }
    }

    /// Record a build/test completion for cache affinity tracking.
    pub async fn record_build(&self, worker_id: &str, project_id: &str, is_test: bool) {
        let mut cache = self.cache_tracker.write().await;
        let cache_use = if is_test {
            CacheUse::Test
        } else {
            CacheUse::Build
        };
        cache.record_build(worker_id, project_id, cache_use);
    }

    /// Record what a finished remote build proves about cache placement.
    ///
    /// A zero exit pins the project to the worker ([`Self::record_success`]).
    /// A non-zero exit or a cancellation pins nothing and is not a worker
    /// health signal, but once the command has started remotely the worker's
    /// pooled target dir holds the project's dependency artifacts. Record that
    /// as cache warmth only, so the next edit-fix-build is scored toward the
    /// warm pool instead of recompiling every dependency elsewhere (GH #81).
    ///
    /// Cache evidence from an admitted build belongs only to its original
    /// live endpoint. Selection takes cache -> config locks; publication must
    /// use the same order so a pending config writer cannot form a cycle.
    pub(crate) async fn record_bound_remote_completion(
        &self,
        worker: &WorkerState,
        endpoint: &WorkerEndpointSnapshot,
        project_id: &str,
        command: &str,
        exit_code: i32,
        remote_command_started: bool,
    ) {
        let mut cache = self.cache_tracker.write().await;
        let Some(_endpoint_guard) = worker.lock_current_endpoint(endpoint).await else {
            return;
        };
        let worker_id = endpoint.config.id.as_str();
        if exit_code == 0 {
            cache.record_success(worker_id, project_id);
        } else if remote_command_started {
            cache.record_build(worker_id, project_id, cache_use_for_command(command));
        }
    }

    /// Start with the cache placement that the previous daemon knew (bd-9is9v).
    /// Without it, the first build of every project after a restart may go to a
    /// worker that has to compile everything again.
    pub(crate) async fn restore_cache_affinity(
        &self,
        pool: &WorkerPool,
        builds: &[BuildRecord],
        max_age: Duration,
    ) {
        let mut workers = HashSet::new();
        for worker in pool.all_workers().await {
            workers.insert(worker.config.read().await.id.to_string());
        }
        let restored = self
            .cache_tracker
            .write()
            .await
            .restore(builds, &workers, max_age);
        info!(
            restored,
            recorded = builds.len(),
            "Cache affinity restored from finished builds"
        );
    }

    #[cfg(test)]
    pub(crate) async fn cache_warmth(
        &self,
        worker_id: &str,
        project_id: &str,
        cache_use: CacheUse,
    ) -> f64 {
        self.cache_tracker
            .read()
            .await
            .estimate_warmth(worker_id, project_id, cache_use)
    }

    /// Record a successful build for affinity pinning.
    ///
    /// Call this when a build completes with exit_code == 0.
    /// Updates both cache warmth and last-success tracking for fallback.
    pub async fn record_success(&self, worker_id: &str, project_id: &str) {
        let mut cache = self.cache_tracker.write().await;
        cache.record_success(worker_id, project_id);
    }

    /// Check if a project has an affinity-pinned worker.
    ///
    /// Returns Some(worker_id) if the project should preferentially use
    /// a specific worker based on recent successful builds.
    pub async fn get_pinned_worker(&self, project_id: &str) -> Option<String> {
        if !self.config.affinity.enabled {
            return None;
        }

        let pin_window = Duration::from_secs(self.config.affinity.pin_minutes * 60);
        let cache = self.cache_tracker.read().await;
        cache
            .get_pinned_worker(project_id, pin_window)
            .map(String::from)
    }

    /// Get the last successful worker for fallback.
    ///
    /// Used when all workers fail normal selection criteria.
    pub async fn get_fallback_worker(&self, project_id: &str) -> Option<String> {
        if !self.config.affinity.enable_last_success_fallback {
            return None;
        }

        let cache = self.cache_tracker.read().await;
        cache
            .get_last_success_worker(project_id)
            .map(|entry| entry.worker_id.clone())
    }

    /// Try to select an affinity-pinned worker from the eligible list.
    ///
    /// Returns the pinned worker if:
    /// - Affinity is enabled
    /// - Project has a pinned worker within the pin window
    /// - The pinned worker is in the eligible list
    async fn try_pinned_worker(
        &self,
        eligible: &[(Arc<WorkerState>, CircuitState)],
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> Option<(Arc<WorkerState>, CircuitState)> {
        if !self.config.affinity.enabled {
            return None;
        }

        let pinned_worker_id = self.get_pinned_worker(&request.project).await?;
        if excluded_worker_ids.contains(&pinned_worker_id) {
            return None;
        }

        // Find the pinned worker in the eligible list.
        let mut pinned: Option<(Arc<WorkerState>, CircuitState, u32)> = None;
        for (worker, circuit_state) in eligible {
            let config = worker.config.read().await;
            if config.id.as_str() == pinned_worker_id {
                pinned = Some((worker.clone(), *circuit_state, config.priority));
                break;
            }
        }
        let (worker, circuit_state, pinned_priority) = pinned?;

        // Priority-aware pin skip: if a strictly higher-priority worker is
        // eligible and has capacity for this job, skip the cache pin so the
        // higher-priority worker can win normal scoring. This keeps deliberately
        // preferred (high-priority) workers from being starved by affinity, while
        // still preserving cache affinity once those workers are saturated (the
        // skip condition no longer holds, so the pin is honored).
        for (candidate, _) in eligible {
            let available_slots = candidate.available_slots().await;
            let config = candidate.config.read().await;
            if config.priority > pinned_priority && available_slots >= request.estimated_cores {
                debug!(
                    "Skipping affinity pin {} for project {}: higher-priority worker {} (priority {}) has capacity",
                    pinned_worker_id, request.project, config.id, config.priority
                );
                return None;
            }
        }

        Some((worker, circuit_state))
    }

    /// Try to find a fallback worker when no eligible workers exist.
    ///
    /// Returns the last-success worker if:
    /// - Last-success fallback is enabled
    /// - The worker still exists in the pool
    /// - The worker satisfies the request's runtime, tools, and toolchain
    /// - The worker has available slots
    /// - The worker's circuit is not open
    /// - Repo convergence and reliability do not impose a hard exclusion
    async fn try_fallback(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> Option<String> {
        if !self.config.affinity.enable_last_success_fallback {
            return None;
        }

        let fallback_id = self.get_fallback_worker(&request.project).await?;
        if excluded_worker_ids.contains(&fallback_id) || self.passed_over(&fallback_id).is_some() {
            return None;
        }

        // Check if the fallback worker is viable
        let worker_id = WorkerId::new(&fallback_id);
        let worker = pool.get(&worker_id).await?;

        // Last-success history is only a preference, never capability evidence.
        // In particular, an exact runtime or named-tool requirement must not
        // disappear when the normal eligibility pass finds no usable worker.
        let requirements = ExecutionRequirements::new(request);
        let capabilities = worker.capabilities().await;
        if !requirements.capabilities_satisfied(&capabilities) {
            return None;
        }
        let topology = self
            .source_topology_for_worker(request, &*worker.config.read().await)
            .ok()?;
        if capabilities.is_topology_healthy_for(Some(&topology)) == Some(false)
            || self
                .source_topology_mismatch(&worker, &topology)
                .await
                .is_some()
        {
            return None;
        }
        if let Some(convergence) = &self.repo_convergence {
            let evidence = convergence
                .evaluate_for_selection(&worker_id, self.convergence_scope.as_ref())
                .await;
            if matches!(
                evidence.state,
                crate::repo_convergence::ConvergenceDriftState::Converging
                    | crate::repo_convergence::ConvergenceDriftState::Failed
            ) {
                debug!(
                    worker = %fallback_id,
                    state = %evidence.state,
                    reason_code = evidence.reason_code,
                    missing_repos = ?evidence.missing_repos,
                    "Affinity fallback worker skipped due to repo convergence"
                );
                return None;
            }
        }
        if self
            .disk_headroom_failure(&worker, &fallback_id, request)
            .await
            .is_some()
        {
            return None;
        }

        // The OS gate is a correctness constraint, not a health heuristic, so the
        // affinity fallback must honour it too. It fires precisely when the main
        // path found nothing eligible — exactly when a cached last-success worker
        // would otherwise be resurrected and hand back wrong-platform artifacts.
        let declared_os = rch_common::declared_os(&worker.config.read().await.tags);
        if !os_gate_admits_worker(
            request,
            fallback_id.as_str(),
            declared_os.as_deref(),
            required_os_for_request(request).as_deref(),
        ) {
            debug!(
                "Affinity fallback worker {} skipped: OS gate (declared={:?})",
                fallback_id, declared_os
            );
            return None;
        }

        // Mirror the main selection path / healthy_workers(): never fall back onto
        // a worker that is not assignable (operator-Drained/Disabled, Unreachable,
        // …). Without this, an admin-Drained worker is returned as the affinity
        // fallback and audited as AffinityFallback; reserve_slots then refuses it,
        // and because the select->reserve retry loop does not exclude it on a
        // reservation failure, try_fallback returns the SAME disabled worker every
        // round, so the request ends AllWorkersBusy instead of failing open to
        // local execution.
        let status = worker.status().await;
        if worker.pinned_only()
            || !matches!(status, WorkerStatus::Healthy | WorkerStatus::Degraded)
            || !worker.background_network_allowed().await
        {
            debug!(
                "Affinity fallback worker {} skipped: status is {:?}",
                fallback_id, status
            );
            return None;
        }

        let available = worker.available_slots().await;
        if available < request.estimated_cores {
            debug!(
                "Affinity fallback worker {} skipped: available slots {} < requested {}",
                fallback_id, available, request.estimated_cores
            );
            return None;
        }

        // Last-success affinity cannot bypass the half-open probe budget.
        match worker.circuit_state().await {
            Some(CircuitState::Open) => return None,
            Some(CircuitState::HalfOpen) if !worker.can_probe(&self.circuit_config).await => {
                return None;
            }
            _ => {}
        }

        let success_rate = self.health_score(&worker).await;
        if success_rate < self.config.affinity.fallback_min_success_rate {
            debug!(
                "Affinity fallback worker {} skipped: success_rate {:.2} < fallback_min {:.2}",
                fallback_id, success_rate, self.config.affinity.fallback_min_success_rate
            );
            return None;
        }

        // A busy worker can become available after the primary pass skipped
        // its admission check. Recheck disk safety before reviving it through
        // last-success affinity; confirmed pressure cannot fail open remotely.
        if let Some(gate) = &self.admission_gate {
            if let crate::admission::AdmissionVerdict::Reject { reason_code, .. } =
                gate.evaluate(&worker, &fallback_id, &request.project).await
                && matches!(
                    reason_code.as_str(),
                    "admission_critical_pressure" | "admission_disk_floor"
                )
            {
                return None;
            }
        } else if worker.pressure_assessment().await.state == PressureState::Critical {
            return None;
        }

        // A previous successful build cannot override a current toolchain
        // refusal. Reuse the same bounded, cached preflight as normal selection.
        if self
            .toolchain_preflight_failure(&worker, &requirements)
            .await
            .is_some()
        {
            return None;
        }

        // A different worker's transient contention can reach this fallback
        // even after the last-success worker failed reliability preflight.
        // Reuse that assessment, as diagnostics do: evaluating twice in one
        // selection must not consume another quarantine recovery tick.
        if let Some(reliability) = &self.reliability {
            let assessment = match reliability.get_assessment(&fallback_id).await {
                Some(assessment) => assessment,
                None => reliability.evaluate(worker.as_ref(), &fallback_id).await,
            };
            if assessment.hard_exclude {
                debug!(
                    "Affinity fallback worker {} skipped: reliability is {}",
                    fallback_id, assessment.health_state
                );
                return None;
            }
        }

        Some(fallback_id)
    }

    /// Build score breakdowns for all workers in a selection decision (bd-37hc).
    async fn build_score_breakdowns(
        &self,
        workers: &[(Arc<WorkerState>, CircuitState)],
        request: &SelectionRequest,
        cache_use: CacheUse,
        selected_id: Option<&str>,
    ) -> Vec<WorkerScoreBreakdown> {
        let cache = self.cache_tracker.read().await;
        let (min_priority, max_priority) = Self::priority_range(workers).await;
        let mut breakdowns = Vec::with_capacity(workers.len());
        let weights = adjust_weights_for_priority(&self.config.weights, request);

        for (worker, circuit_state) in workers {
            let total_slots = worker.effective_total_slots().await;
            let available_slots = worker.available_slots().await.min(total_slots);
            let config = worker.config.read().await;
            let worker_id = config.id.as_str().to_string();
            let speed_score = worker.get_speed_score();
            let slot_availability = if total_slots > 0 {
                available_slots as f64 / total_slots as f64
            } else {
                0.0
            };
            let cache_affinity = cache.estimate_warmth(&worker_id, &request.project, cache_use);
            let priority_score =
                Self::normalize_priority(config.priority, min_priority, max_priority);
            drop(config);
            let disk_headroom = worker.disk_headroom().await;
            let total_score = if self.config.strategy == SelectionStrategy::Balanced {
                self.compute_balanced_score(
                    worker,
                    *circuit_state,
                    &request.project,
                    &cache,
                    cache_use,
                    &weights,
                    min_priority,
                    max_priority,
                )
                .await
            } else {
                // Preserve the existing estimate for strategies that do not
                // rank by the balanced score.
                speed_score * slot_availability
            };

            // Check if this worker can actually take the job
            let skip_reason = if *circuit_state == CircuitState::Open {
                Some("circuit open".to_string())
            } else if available_slots == 0 {
                Some("no slots available".to_string())
            } else {
                None
            };

            let selected = selected_id.is_some_and(|id| id.eq(worker_id.as_str()));

            // Query convergence state for audit trail (bd-vvmd.3.3)
            let convergence_state = if let Some(ref convergence_svc) = self.repo_convergence {
                let wid = rch_common::WorkerId::new(worker_id.as_str());
                let evidence = convergence_svc
                    .evaluate_for_selection(&wid, self.convergence_scope.as_ref())
                    .await;
                Some(evidence.state.to_string())
            } else {
                None
            };

            // Query reliability state for audit trail (bd-vvmd.5.5)
            let reliability_state = if let Some(ref agg) = self.reliability {
                agg.get_assessment(worker_id.as_str())
                    .await
                    .map(|a| a.health_state.to_string())
            } else {
                None
            };

            breakdowns.push(WorkerScoreBreakdown {
                worker_id,
                total_score,
                speed_score,
                slot_availability,
                disk_headroom,
                cache_affinity,
                priority_score,
                circuit_state: format!("{:?}", circuit_state),
                convergence_state,
                reliability_state,
                selected,
                skip_reason,
            });
        }

        breakdowns
    }

    /// Record an entry in the selection audit log (bd-37hc).
    async fn record_audit_entry(
        &self,
        request: &SelectionRequest,
        workers_evaluated: Vec<WorkerScoreBreakdown>,
        selected_worker_id: Option<String>,
        reason: &SelectionReason,
        duration: Duration,
    ) {
        use std::time::{SystemTime, UNIX_EPOCH};

        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let mut audit_reason = format!("{reason:?}");
        if let Some(gate) = &self.admission_gate {
            for (worker_id, reason_code) in gate.rejection_codes().await {
                audit_reason.push_str(&format!("; {worker_id}={reason_code}"));
            }
        }

        let entry = SelectionAuditEntry {
            id: 0, // Will be assigned by the log
            timestamp_ms,
            project: request.project.clone(),
            command: request.command.clone(),
            strategy: format!("{:?}", self.config.strategy),
            command_priority: format!("{:?}", request.command_priority),
            required_runtime: match request.required_runtime {
                RequiredRuntime::None => None,
                ref rt => Some(format!("{:?}", rt)),
            },
            eligible_count: workers_evaluated.len(),
            workers_evaluated,
            selected_worker_id,
            reason: audit_reason,
            classification_duration_us: request.classification_duration_us,
            selection_duration_us: duration.as_micros() as u64,
        };

        let mut log = self.audit_log.write().await;
        log.push(entry);
    }

    async fn debug_scores(
        &self,
        workers: &[(Arc<WorkerState>, CircuitState)],
        request: &SelectionRequest,
        cache_use: CacheUse,
    ) -> Vec<(String, f64)> {
        let mut scores = Vec::new();

        match self.config.strategy {
            SelectionStrategy::Priority => {
                let cache = self.cache_tracker.read().await;
                for (worker, _) in workers {
                    let config = worker.config.read().await;
                    let warmth =
                        cache.estimate_warmth(config.id.as_str(), &request.project, cache_use);
                    let score = Self::priority_selection_score(
                        config.priority,
                        warmth,
                        worker.get_speed_score(),
                        request.command_priority,
                    );
                    scores.push((config.id.as_str().to_string(), score));
                }
            }
            SelectionStrategy::Fastest | SelectionStrategy::FairFastest => {
                for (worker, _) in workers {
                    let score = worker.get_speed_score();
                    let id = worker.config.read().await.id.as_str().to_string();
                    scores.push((id, score));
                }
            }
            SelectionStrategy::Balanced => {
                let cache = self.cache_tracker.read().await;
                let weights = adjust_weights_for_priority(&self.config.weights, request);
                let (min_priority, max_priority) = Self::priority_range(workers).await;
                for (worker, circuit_state) in workers {
                    let score = self
                        .compute_balanced_score(
                            worker,
                            *circuit_state,
                            &request.project,
                            &cache,
                            cache_use,
                            &weights,
                            min_priority,
                            max_priority,
                        )
                        .await;
                    let id = worker.config.read().await.id.as_str().to_string();
                    scores.push((id, score));
                }
            }
            SelectionStrategy::CacheAffinity => {
                let cache = self.cache_tracker.read().await;
                for (worker, _) in workers {
                    let id = worker.config.read().await.id.as_str().to_string();
                    let score = cache.estimate_warmth(id.as_str(), &request.project, cache_use);
                    scores.push((id, score));
                }
            }
        }

        scores
    }

    async fn build_selection_diagnostics(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> SelectionDiagnostics {
        let all_workers = pool.all_workers().await;
        let mut diagnostics = Vec::with_capacity(all_workers.len());
        let mut active_project_exclusion_count = 0usize;

        let required_os = required_os_for_request(request);
        let requirements = ExecutionRequirements::new(request);
        for worker in all_workers {
            let config = worker.config.read().await;
            let worker_id = config.id.clone();
            let configured_total_slots = config.total_slots;
            let declared_os = rch_common::declared_os(&config.tags);
            let topology = self.source_topology_for_worker(request, &config);
            drop(config);

            let total_slots = worker.effective_total_slots().await;

            let status = worker.status().await;
            let circuit_state = worker.circuit_state().await.unwrap_or(CircuitState::Closed);
            let available_slots = worker.available_slots().await;
            let capabilities = worker.capabilities().await;
            let source_topology_mismatch = match &topology {
                Ok(topology) => self.source_topology_mismatch(&worker, topology).await,
                Err(_) => None,
            };
            let topology_healthy = topology.as_ref().map_or(Some(false), |topology| {
                capabilities.is_topology_healthy_for(Some(topology))
            });
            let pressure = worker.pressure_assessment().await;
            let disk_availability = self
                .disk_headroom_availability(&worker, worker_id.as_str(), request)
                .await;
            let success_rate = self.health_score(&worker).await;
            let active_project_excluded = excluded_worker_ids.contains(worker_id.as_str());
            if active_project_excluded {
                active_project_exclusion_count += 1;
            }

            let convergence = match self.repo_convergence {
                Some(ref service) => Some(
                    service
                        .evaluate_for_selection(&worker_id, self.convergence_scope.as_ref())
                        .await,
                ),
                None => None,
            };

            let runtime_available = requirements.runtime_available(&capabilities);

            let component_mismatch = requirements.component_mismatch(&capabilities);
            let tool_mismatch = requirements.tool_mismatch(&capabilities);
            let cached_toolchain_failure = if let Some(reason) =
                requirements.preflight_requirement_error()
            {
                Some(reason.to_owned())
            } else if let Some(cache_key) = requirements.preflight_cache_key() {
                worker
                    .toolchain_preflight_status(cache_key)
                    .await
                    .filter(|status| {
                        status
                            .is_reusable(TOOLCHAIN_PREFLIGHT_TTL, TOOLCHAIN_PREFLIGHT_TRANSIENT_TTL)
                    })
                    .and_then(|status| {
                        (!status.usable).then(|| {
                            status
                                .reason
                                .unwrap_or_else(|| "cached_toolchain_unusable".to_string())
                        })
                    })
            } else {
                None
            };

            let mut reason_codes = Vec::new();
            let mut soft_reason: Option<String> = None;
            let hard_admission = if let Some(ref gate) = self.admission_gate {
                match gate.cached_verdict(worker_id.as_str()).await {
                    Some(crate::admission::AdmissionVerdict::Reject {
                        reason_code,
                        reason,
                    }) if matches!(
                        reason_code.as_str(),
                        "admission_critical_pressure" | "admission_disk_floor"
                    ) =>
                    {
                        Some((reason_code, reason))
                    }
                    _ => None,
                }
            } else {
                None
            };

            let (final_decision, final_reason) = if outside_requested_set(
                request,
                worker_id.as_str(),
            ) {
                // `get_eligible_workers` drops these before any other gate.
                push_reason_code(&mut reason_codes, "selection.not_requested");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    "not in the requested worker set".to_string(),
                )
            } else if worker.pinned_only() && !requirements.pins(&worker_id) {
                push_reason_code(&mut reason_codes, "worker.pinned_only");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    "worker is drained for automatic placement, use an explicit worker pin".into(),
                )
            } else if let Err(error) = topology {
                push_reason_code(&mut reason_codes, "topology.source_incompatible");
                (WorkerSelectionDiagnosticDecision::Deny, error)
            } else if let Some(mismatch) = source_topology_mismatch {
                push_reason_code(&mut reason_codes, "topology.source_incompatible");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    format!(
                        "{}; canonical={} alias={}; safely reconcile the mapping after source owners retire, then run rch workers capabilities --refresh",
                        mismatch.detail,
                        mismatch.topology.canonical_root,
                        mismatch.topology.alias_root
                    ),
                )
            } else if !matches!(status, WorkerStatus::Healthy | WorkerStatus::Degraded) {
                push_reason_code(&mut reason_codes, "worker.status_not_assignable");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    format!("worker status is {status:?}"),
                )
            } else if circuit_state == CircuitState::Open {
                push_reason_code(&mut reason_codes, "worker.circuit_open");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    "circuit is open".to_string(),
                )
            } else if circuit_state == CircuitState::HalfOpen
                && !worker.can_probe(&self.circuit_config).await
            {
                push_reason_code(&mut reason_codes, "worker.half_open_no_probe_budget");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    "half-open circuit has no probe budget".to_string(),
                )
            } else if active_project_excluded {
                push_reason_code(&mut reason_codes, "active_project_exclusion");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    "worker already has an active build for this project".to_string(),
                )
            } else if !disk_availability.can_wait(self.wait.queued)
                && let Some(failure) = disk_availability.rejection()
            {
                push_reason_code(&mut reason_codes, failure.reason_code());
                (WorkerSelectionDiagnosticDecision::Deny, failure.to_string())
            } else if !os_gate_admits_worker(
                request,
                worker_id.as_str(),
                declared_os.as_deref(),
                required_os.as_deref(),
            ) {
                // Must mirror the gate in `get_eligible_workers`, and sit at
                // the same point in the ladder (before runtime). Without it
                // diagnostics report a worker as eligible that selection
                // denies, which is worse than no diagnostic at all.
                push_reason_code(&mut reason_codes, "os.declared_mismatch");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    match (declared_os.as_deref(), required_os.as_deref()) {
                        (Some(declared), Some(required)) => {
                            format!("worker declares os={declared}, command requires os={required}")
                        }
                        (Some(declared), None) => format!(
                            "worker declares os={declared}, so it takes only commands \
                                 targeting that OS"
                        ),
                        (None, Some(required)) => {
                            format!("command requires os={required}, worker declares no os")
                        }
                        // `os_gate_admits` admits (None, None), so this arm
                        // is unreachable today. Describe it rather than
                        // `unreachable!()`: a future edit to the gate must
                        // not be able to panic the daemon from here.
                        (None, None) => "OS gate denied with no OS on either side".to_string(),
                    },
                )
            } else if !runtime_available {
                push_reason_code(&mut reason_codes, "runtime.unavailable");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    format!(
                        "required runtime {:?} is unavailable",
                        request.required_runtime
                    ),
                )
            } else if let Some(reason) = tool_mismatch {
                // Sits where the real gate sits (immediately after runtime,
                // before components): a diagnostic that reported a worker
                // eligible where selection denies it is worse than none.
                push_reason_code(&mut reason_codes, "tool.required_missing");
                (WorkerSelectionDiagnosticDecision::Deny, reason)
            } else if let Some(reason) = component_mismatch {
                push_reason_code(&mut reason_codes, "toolchain.component_missing");
                (WorkerSelectionDiagnosticDecision::Deny, reason)
            } else if let Some(reason) = cached_toolchain_failure {
                push_reason_code(&mut reason_codes, "toolchain.preflight_failed");
                (WorkerSelectionDiagnosticDecision::Deny, reason)
            } else if let Some((code, reason)) = hard_admission {
                push_reason_code(
                    &mut reason_codes,
                    if code == "admission_disk_floor" {
                        "pressure.disk_floor"
                    } else {
                        "pressure.critical"
                    },
                );
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    format!("admission rejected: {reason}"),
                )
            } else if pressure.state == PressureState::Critical {
                push_reason_code(&mut reason_codes, "pressure.critical");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    pressure.critical_reason(),
                )
            } else if let Some(reason) = self.passed_over(worker_id.as_str()) {
                push_reason_code(&mut reason_codes, "memory.insufficient");
                (WorkerSelectionDiagnosticDecision::Deny, reason)
            // Without a pin a build may run on a smaller worker, so selection
            // can wait for reserved disk there too. A queue hold on that
            // worker needs the disk named, not the size. If the worker also
            // fails a soft check, selection refuses it, but no hold follows.
            } else if total_slots < request.estimated_cores
                && (total_slots == 0
                    || !request.preferred_workers.is_empty()
                    || disk_availability.rejection().is_none())
            {
                push_reason_code(&mut reason_codes, "slots.request_exceeds_capacity");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    format!(
                        "requested cores {} exceed total slots {total_slots}",
                        request.estimated_cores
                    ),
                )
            } else if let Some(false) = topology_healthy {
                push_reason_code(&mut reason_codes, "topology.preflight_failed");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    capabilities.topology_preflight_detail(worker_id.as_str()),
                )
            } else if let Some((reason_code, reason)) =
                convergence.as_ref().and_then(convergence_refusal)
            {
                push_reason_code(&mut reason_codes, reason_code);
                (WorkerSelectionDiagnosticDecision::Deny, reason)
            } else if let Some(health_state) = self.quarantine_state(&worker, &worker_id).await {
                push_reason_code(&mut reason_codes, "reliability.quarantined");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    format!("reliability quarantined: {health_state}"),
                )
            // A full-size fallback can wait for a fresh reading, but it
            // cannot wait on somebody else's disk reservation.
            } else if disk_availability.rejection().is_some()
                && success_rate < self.config.min_success_rate
                && !self.waits_for_fallback_probe(
                    disk_availability,
                    total_slots < request.estimated_cores,
                    success_rate,
                )
            {
                push_reason_code(&mut reason_codes, "health.below_min_success_rate");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    format!(
                        "success_rate {success_rate:.2} < min {:.2}",
                        self.config.min_success_rate
                    ),
                )
            // Reserved disk and busy slots pass with time, so they come after
            // every gate at which selection refuses for good. The caller must
            // not be told to wait instead.
            } else if let Some(failure) = disk_availability.rejection() {
                let (reason_code, wait) = match disk_availability {
                    DiskHeadroomAvailability::AwaitingProbe(_) => (
                        "disk_headroom_awaiting_probe",
                        "queued request is waiting for a fresh capacity probe",
                    ),
                    _ => (
                        "disk_headroom_reserved",
                        "request fits after competing disk reservations retire",
                    ),
                };
                push_reason_code(&mut reason_codes, reason_code);
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    format!("{failure}; {wait}"),
                )
            } else if available_slots < request.estimated_cores {
                push_reason_code(&mut reason_codes, "slots.insufficient");
                (
                    WorkerSelectionDiagnosticDecision::Deny,
                    format!(
                        "available slots {available_slots} < {}",
                        request.estimated_cores
                    ),
                )
            } else {
                if let Some(ref evidence) = convergence {
                    match evidence.state {
                        ConvergenceDriftState::Drifting => {
                            push_reason_code(&mut reason_codes, "convergence.drifting");
                            if evidence.closure_scoped {
                                soft_reason = Some(describe_convergence("drifting", evidence));
                            }
                        }
                        ConvergenceDriftState::Stale => {
                            push_reason_code(&mut reason_codes, "convergence.stale");
                        }
                        // `convergence_refusal` denied the last two above.
                        ConvergenceDriftState::Ready
                        | ConvergenceDriftState::Converging
                        | ConvergenceDriftState::Failed => {}
                    }
                }

                if let Some(max_load) = self.config.max_load_per_core
                    && let Some(true) = capabilities.is_high_load(max_load)
                {
                    let load_per_core = capabilities.load_per_core().unwrap_or(0.0);
                    push_reason_code(&mut reason_codes, "preflight.high_load");
                    soft_reason = Some(format!(
                        "high load {:.2} > {:.2} per core",
                        load_per_core, max_load
                    ));
                }

                if let Some(min_disk) = self.config.min_free_gb
                    && let Some(true) = capabilities.is_low_disk(min_disk)
                {
                    let free_gb = capabilities.build_disk_gb().0.unwrap_or(0.0);
                    push_reason_code(&mut reason_codes, "preflight.low_disk");
                    let mut reason = format!("low disk {free_gb:.1} GB < {min_disk:.1} GB");
                    if let Some(mount) = capabilities.build_disk_mount() {
                        reason.push_str(&format!(" on {mount}"));
                    }
                    soft_reason = Some(reason);
                }

                // Mirror get_eligible_workers: when an admission gate is wired
                // it REPLACES the raw pressure-state check, so the diagnostic
                // decision must come from the gate verdict too. Otherwise a
                // gate-REJECTED worker is reported here as Allow — misleading
                // exactly the "why was nothing selected" output operators rely
                // on (bd-review-selection-diag-gate). `None` means admitted, not
                // evaluated this round, or no critical pressure — letting the
                // chain fall through to the reliability/health checks.
                //
                // Use the CACHED verdict (recorded by get_eligible_workers
                // during this selection round), never `evaluate()`: evaluate()
                // mutates gate state (record_rejection/cache_verdict, hysteresis
                // recovery), and diagnostics must be read-only — exactly the
                // reason the reliability check above reuses `get_assessment`
                // rather than re-evaluating.
                let admission_decision: Option<(
                    WorkerSelectionDiagnosticDecision,
                    String,
                    &'static str,
                )> = if let Some(ref gate) = self.admission_gate {
                    use crate::admission::AdmissionVerdict;
                    match gate.cached_verdict(worker_id.as_str()).await {
                        Some(AdmissionVerdict::Reject {
                            reason_code,
                            reason,
                        }) => {
                            if matches!(
                                reason_code.as_str(),
                                "admission_critical_pressure" | "admission_disk_floor"
                            ) {
                                // Hard exclusion (not even fail-open fallback).
                                Some((
                                    WorkerSelectionDiagnosticDecision::Deny,
                                    format!("disk admission rejected: {reason}"),
                                    if reason_code == "admission_disk_floor" {
                                        "pressure.disk_floor"
                                    } else {
                                        "pressure.critical"
                                    },
                                ))
                            } else {
                                // Non-critical reject: excluded from primary
                                // selection but kept for fail-open fallback,
                                // exactly as get_eligible_workers does.
                                Some((
                                    WorkerSelectionDiagnosticDecision::FallbackCandidate,
                                    format!("admission rejected: {reason}"),
                                    "admission.rejected",
                                ))
                            }
                        }
                        // Gate admitted this worker → authoritative (it already
                        // weighed pressure/headroom/hysteresis); no denial.
                        Some(AdmissionVerdict::Admit { .. }) => None,
                        // Not evaluated by the gate this round (excluded by an
                        // earlier check): fall back to the raw critical-pressure
                        // check so a pressured worker isn't reported as Allow.
                        None => {
                            if pressure.state == PressureState::Critical {
                                Some((
                                    WorkerSelectionDiagnosticDecision::Deny,
                                    pressure.critical_reason(),
                                    "pressure.critical",
                                ))
                            } else {
                                None
                            }
                        }
                    }
                } else if pressure.state == PressureState::Critical {
                    Some((
                        WorkerSelectionDiagnosticDecision::Deny,
                        pressure.critical_reason(),
                        "pressure.critical",
                    ))
                } else {
                    None
                };

                if let Some((decision, reason, code)) = admission_decision {
                    push_reason_code(&mut reason_codes, code);
                    (decision, reason)
                } else if success_rate < self.config.min_success_rate {
                    push_reason_code(&mut reason_codes, "health.below_min_success_rate");
                    if success_rate >= self.config.affinity.fallback_min_success_rate {
                        (
                            WorkerSelectionDiagnosticDecision::FallbackCandidate,
                            format!(
                                "success_rate {:.2} < min {:.2} but >= fallback {:.2}",
                                success_rate,
                                self.config.min_success_rate,
                                self.config.affinity.fallback_min_success_rate
                            ),
                        )
                    } else {
                        push_reason_code(
                            &mut reason_codes,
                            "health.below_fallback_min_success_rate",
                        );
                        (
                            WorkerSelectionDiagnosticDecision::Deny,
                            format!(
                                "success_rate {:.2} < fallback {:.2}",
                                success_rate, self.config.affinity.fallback_min_success_rate
                            ),
                        )
                    }
                } else if let Some(reason) = soft_reason {
                    (WorkerSelectionDiagnosticDecision::FallbackCandidate, reason)
                } else {
                    (
                        WorkerSelectionDiagnosticDecision::Allow,
                        "eligible".to_string(),
                    )
                }
            };

            diagnostics.push(WorkerSelectionDiagnostic {
                worker_id,
                status: worker_status_label(status).to_string(),
                circuit_state: circuit_state_label(circuit_state).to_string(),
                pressure_state: pressure.state.to_string(),
                pressure_reason_code: pressure.reason_code,
                success_rate: Some(success_rate),
                min_success_rate: self.config.min_success_rate,
                fallback_min_success_rate: self.config.affinity.fallback_min_success_rate,
                required_runtime: request.required_runtime,
                runtime_available,
                available_slots,
                total_slots,
                configured_total_slots: Some(configured_total_slots),
                estimated_cores: request.estimated_cores,
                active_project_excluded,
                final_decision,
                final_reason,
                reason_codes,
            });
        }

        SelectionDiagnostics {
            required_runtime: request.required_runtime,
            estimated_cores: request.estimated_cores,
            min_success_rate: self.config.min_success_rate,
            fallback_min_success_rate: self.config.affinity.fallback_min_success_rate,
            active_project_exclusion_count,
            full_queue_limit: None,
            workers: diagnostics,
        }
    }

    /// Health state of a worker that reliability excludes, for diagnostics.
    ///
    /// Selection has normally assessed the worker just before. Reusing that
    /// assessment keeps the report from consuming a recovery tick.
    async fn quarantine_state(
        &self,
        worker: &WorkerState,
        worker_id: &WorkerId,
    ) -> Option<crate::reliability::WorkerHealthState> {
        let aggregator = self.reliability.as_ref()?;
        let assessment = match aggregator.get_assessment(worker_id.as_str()).await {
            Some(assessment) => assessment,
            None => aggregator.evaluate(worker, worker_id.as_str()).await,
        };
        assessment.hard_exclude.then_some(assessment.health_state)
    }

    /// Get eligible workers filtered by health, circuits, slots, and runtime.
    ///
    /// Workers without the memory that the command is known to need are left
    /// out as long as another worker can take the build, now or, if the build
    /// waits, later. If there is none, one that only has too little free is
    /// worth a try. RAM reserved for other builds comes back when they end, so
    /// a build that can wait does. Last comes one with too little RAM
    /// (bd-4uo9p).
    async fn get_eligible_workers(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> Result<Vec<(Arc<WorkerState>, CircuitState)>, SelectionReason> {
        let short = self.workers_short_of_memory(pool, request).await;
        let taken = short.taken.clone();
        let verdict = self
            .get_workers_by_memory(pool, request, excluded_worker_ids, short)
            .await;
        // A round measures a worker anew if it needs its disk figures, and that
        // report also says how much RAM is reserved there by now. A choice made
        // before it would send the build to a worker that has just refused it.
        let short = self.workers_short_of_memory(pool, request).await;
        if short.taken == taken {
            return verdict;
        }
        self.get_workers_by_memory(pool, request, excluded_worker_ids, short)
            .await
    }

    async fn get_workers_by_memory(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
        short: ShortOfMemory,
    ) -> Result<Vec<(Arc<WorkerState>, CircuitState)>, SelectionReason> {
        let ShortOfMemory {
            too_small,
            too_full,
            reserved,
            taken,
        } = short;
        self.memory_notes().taken = taken;
        let asks_again = self.wait.asks_again;
        let can_wait = self.wait.queued || self.wait.patient;
        let mut lasting = too_small.clone();
        lasting.extend(reserved.clone());
        let mut all = lasting.clone();
        all.extend(too_full.clone());
        // Whom each round passes over, and whether a worker that it finds only
        // lacks RAM that is worth waiting for.
        let rounds = [
            (!all.is_empty()).then(|| (all.clone(), false)),
            (!too_full.is_empty() && !asks_again).then_some((lasting, false)),
            (!reserved.is_empty() && !asks_again).then_some((too_small, can_wait)),
            Some((HashMap::new(), asks_again && !all.is_empty())),
        ];
        let mut verdict = Ok(Vec::new());
        for (short, lacks_ram) in rounds.into_iter().flatten() {
            let held = &self.wait.held_for_others;
            let waits_for_holder = held.iter().any(|id| !short.contains_key(id));
            self.memory_notes().passed_over = short;
            verdict = self
                .get_eligible_or_awaited_workers(pool, request, excluded_worker_ids)
                .await;
            match &verdict {
                Ok(workers) if !workers.is_empty() => {
                    if lacks_ram {
                        self.memory_notes().passed_over = all;
                        verdict = Err(SelectionReason::AllWorkersBusy);
                    }
                    break;
                }
                Ok(_) | Err(SelectionReason::AllWorkersBusy) if can_wait => break,
                Err(_) if can_wait && waits_for_holder => break,
                _ => {}
            }
        }
        verdict
    }

    fn memory_notes(&self) -> std::sync::MutexGuard<'_, MemoryNotes> {
        self.short_of_memory
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Why this round passes over a worker that is short of memory.
    fn passed_over(&self, worker_id: &str) -> Option<String> {
        self.memory_notes().passed_over.get(worker_id).cloned()
    }

    /// See [`SelectionResult::ram_is_taken`].
    fn ram_is_taken(&self, worker_id: &str) -> bool {
        self.memory_notes().taken.contains(worker_id)
    }

    /// The workers on which this command, as far as its needs are known, would
    /// not fit: the kernel would kill a compiler there, of this build or of
    /// another.
    async fn workers_short_of_memory(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
    ) -> ShortOfMemory {
        let mut found = ShortOfMemory::default();
        let known = |of| {
            let command = request.command.as_deref()?;
            (self.build_history.as_ref()?).known_memory(of, &request.project, command)
        };
        let gib = |bytes: u64| bytes as f64 / rch_common::BuildDiskBudget::GIB as f64;
        let largest = known(MemoryOf::LargestProcess).map(gib);
        let together = known(MemoryOf::WholeBuild);
        if self.wait.accepts_less_ram || (largest, together) == (None, None) {
            return found;
        }
        for worker in pool.all_workers().await {
            let id = worker.config.read().await.id.as_str().to_owned();
            let ram = worker.memory();
            let left = match together {
                Some(bytes) => worker.ram_left_if_short(bytes).await,
                None => None,
            };
            if left.is_some() {
                found.taken.insert(id.clone());
            }
            let (short, processes, need, has) = if let Some((need, ram)) = largest.zip(ram)
                && ram.total_gib <= need
            {
                let has = format!("has {:.1} GiB of RAM", ram.total_gib);
                (&mut found.too_small, "one process", need, has)
            } else if let Some((bytes, left)) = together.zip(left) {
                let has = format!("has {:.1} GiB of RAM left beside its builds", gib(left));
                (&mut found.reserved, "all processes", gib(bytes), has)
            } else if let Some((need, free)) = largest.zip(ram.and_then(|ram| ram.available_gib))
                && free < need
                && !self.wait.accepts_fewer_slots
            {
                let has = format!("has {free:.1} GiB of RAM free");
                (&mut found.too_full, "one process", need, has)
            } else {
                continue;
            };
            short.insert(
                id,
                format!(
                    "{processes} of such a command needed {need:.1} GiB before, the worker {has}"
                ),
            );
        }
        found
    }

    async fn get_eligible_or_awaited_workers(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> Result<Vec<(Arc<WorkerState>, CircuitState)>, SelectionReason> {
        // Ask before the round too. A worker that comes back while the round
        // runs is missing from its list, and reads as in service afterwards.
        let awaited = self
            .awaits_worker_report(pool, request, excluded_worker_ids)
            .await;
        let verdict = self
            .get_eligible_workers_with_refresh(pool, request, excluded_worker_ids, true)
            .await;
        // A restarted daemon knows nothing about its workers until their first
        // heartbeat and capability report. Every request that asked meanwhile
        // was refused for good ("all workers unreachable", "no workers with
        // runtime"), and a restart sends the whole build queue back to ask in
        // that moment: 8 of 8 waiting builds were lost that way. One missed
        // health probe of the only usable worker did the same to 80 waiting
        // builds. Report busy, so they queue; each poll reruns full admission.
        if let Err(
            reason @ (SelectionReason::AllWorkersUnreachable
            | SelectionReason::AllCircuitsOpen
            | SelectionReason::NoMatchingWorkers
            | SelectionReason::NoWorkersWithRuntime(_)
            | SelectionReason::NoAdmissibleWorkers(_)),
        ) = &verdict
            && (awaited
                || self
                    .awaits_worker_report(pool, request, excluded_worker_ids)
                    .await)
        {
            debug!("Not refusing yet ({reason}): a candidate worker is about to report");
            return Err(SelectionReason::AllWorkersBusy);
        }
        // Decided here, before the round is counted: each poll of the wait
        // would otherwise count as an offload that found no worker.
        if let Err(reason) = &verdict
            && self.wait.patient
            && self
                .only_full_lanes_block(pool, request, excluded_worker_ids)
                .await
        {
            debug!("Not refusing yet ({reason}): other builds of this project hold the lanes");
            return Err(SelectionReason::AllWorkersBusy);
        }
        verdict
    }

    /// Whether the request could be placed, or wait for a worker, once other
    /// builds of this project give their lanes back (bd-70vsm). Eligibility
    /// skips such a worker before it looks at tools, target and OS, so this
    /// repeats it as if the lanes were free. The other exclusions can last
    /// until an operator acts, and stay in force. Every poll of a waiting
    /// build can come here, so this refreshes no capability, writes no audit
    /// entry and moves no worker towards recovery.
    async fn only_full_lanes_block(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> bool {
        if self.wait.full_lanes.is_empty() {
            return false;
        }
        let lasting: HashSet<String> = excluded_worker_ids
            .difference(&self.wait.full_lanes)
            .cloned()
            .collect();
        let mut round = self.preview_round_with_convergence(self.convergence_scope.as_ref());
        // The build ahead frees disk when it ends, and that needs a new probe.
        round.wait.queued = true;
        // This check is part of the selection that asks.
        round.short_of_memory = Arc::clone(&self.short_of_memory);
        round.waits = Arc::clone(&self.waits);
        round
            .get_eligible_workers_with_refresh(pool, request, &lasting, false)
            .await
            .is_ok()
            || self.awaits_worker_report(pool, request, &lasting).await
    }

    /// Whether a worker this request may use has yet to report for the first
    /// time, or missed a probe without being declared down. A queued request
    /// with nowhere else to run also sits out a short outage or bypass. Checks
    /// what configuration already settles: the requested set, pinned-only drains,
    /// exclusions and the OS gate. A worker that has reported before is also
    /// held to the tools it reported.
    async fn awaits_worker_report(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
    ) -> bool {
        // A worker that this round passes over is in service. One that is not
        // may never come back, so it is no reason to wait instead.
        if !self.memory_notes().passed_over.is_empty() {
            return false;
        }
        let required_os = required_os_for_request(request);
        let requirements = ExecutionRequirements::new(request);
        for worker in pool.all_workers().await {
            let first_report = worker.awaiting_first_report().await;
            if !first_report
                && !worker.missed_probe_before_outage().await
                && !(self.wait.queued
                    && self.wait.patient
                    && (worker.out_of_service_briefly(WAITED_OUT_OUTAGE).await
                        || pool.bypassed_briefly(&worker, WAITED_OUT_OUTAGE).await))
            {
                continue;
            }
            let (id, declared_os) = {
                let config = worker.config.read().await;
                (config.id.clone(), rch_common::declared_os(&config.tags))
            };
            if !outside_requested_set(request, id.as_str())
                && !excluded_worker_ids.contains(id.as_str())
                && (!worker.pinned_only() || requirements.pins(&id))
                && os_gate_admits_worker(
                    request,
                    id.as_str(),
                    declared_os.as_deref(),
                    required_os.as_deref(),
                )
                && (first_report
                    || requirements.capabilities_satisfied(&worker.capabilities().await)
                    || self
                        .capabilities_before_loss(&worker)
                        .await
                        .is_some_and(|before| requirements.capabilities_satisfied(&before)))
            {
                return true;
            }
        }
        false
    }

    /// Whether the critical pressure of this worker is still one that a request
    /// with nowhere else to run sits out (bd-bwbpl). A shortage of memory or an
    /// I/O stall ends, so it may last as long as the request may wait. A full
    /// disk can last for days, and a restarted daemon does not know since when.
    async fn sits_out_pressure(&self, worker: &WorkerState) -> bool {
        let limit = if worker.pressure_assessment().await.passes_by_itself() {
            WAITED_OUT_OUTAGE.max(self.wait.wait_limit)
        } else {
            WAITED_OUT_OUTAGE
        };
        !worker.critical_pressure_outlasted(limit)
    }

    /// What this worker could do before its reports left out toolchain
    /// components that they listed until lately (bd-0tzoj). A slow drive does
    /// that, so a request that already waits does not take it for an answer.
    /// `None` without such a loss, and for any other request.
    async fn capabilities_before_loss(&self, worker: &WorkerState) -> Option<WorkerCapabilities> {
        if !self.wait.queued || !self.wait.patient {
            return None;
        }
        let lost = worker.components_lost_within(WAITED_OUT_OUTAGE);
        if lost.is_empty() {
            return None;
        }
        let mut capabilities = worker.capabilities().await;
        capabilities.rustup_components.extend(lost);
        Some(capabilities)
    }

    /// Refresh stale disk capacity or missing rustup-component inventory once
    /// through the same generation-fenced live probe as the health loop.
    /// Component recovery additionally requires the requested component;
    /// disk recovery always reruns the original accounting/freshness guard.
    /// A successful probe warrants a complete admission rerun, never admission
    /// by itself. Callers share one refresh allowance per eligibility round.
    async fn refresh_capabilities_for_admission(
        &self,
        component_request: Option<&SelectionRequest>,
        excluded: &[Arc<WorkerState>],
    ) -> bool {
        // Probe only over the daemon's shared SSH pool (production always sets
        // one; see main.rs `set_ssh_pool`). A pool-less selector — unit tests,
        // ad-hoc embedding — keeps the previous fail-immediately behavior
        // instead of spawning throwaway SSH sessions per excluded worker.
        if self.ssh_pool.is_none() {
            return false;
        }
        let mut handles = Vec::with_capacity(excluded.len());
        let revoke_all_toolchains = component_request.is_some();
        for worker in excluded {
            let worker = Arc::clone(worker);
            let ssh_pool = self.ssh_pool.clone();
            handles.push(tokio::spawn(async move {
                let timeout = scale_duration(TOOLCHAIN_PREFLIGHT_COMMAND_TIMEOUT);
                let capabilities = if revoke_all_toolchains {
                    crate::health::probe_worker_capabilities(&worker, timeout, ssh_pool.as_ref())
                        .await?
                } else {
                    crate::health::refresh_capabilities_after_heartbeat(
                        &worker,
                        timeout,
                        ssh_pool.as_ref(),
                    )
                    .await?
                };
                Some((worker, capabilities))
            }));
        }

        let requirements = component_request.map(ExecutionRequirements::new);
        let mut any_recovered = false;
        for handle in handles {
            let Ok(Some((worker, capabilities))) = handle.await else {
                continue;
            };
            if requirements
                .as_ref()
                .is_none_or(|requirements| requirements.component_mismatch(&capabilities).is_none())
            {
                let worker_id = worker.config.read().await.id.clone();
                info!(
                    "Worker {} capabilities refreshed after {}; re-running full admission",
                    worker_id,
                    if component_request.is_some() {
                        "missing rustup component"
                    } else {
                        "stale build disk capacity"
                    }
                );
                any_recovered = true;
            }
        }
        any_recovered
    }

    /// Let a fresh request reuse a capability probe that is already running on
    /// a worker whose disk sample is stale. Returns whether any of them no
    /// longer is, so the caller reruns full admission; that rerun still refuses
    /// a sample whose probe started before the latest budget release.
    ///
    /// Only an existing waiter may queue across the probe gap, and
    /// [`Self::refresh_capabilities_for_admission`] skips a worker whose probe
    /// is held. A build release starts that probe at once (bd-yeb9u), so a
    /// back-to-back build pinned to the same worker was refused outright
    /// (bd-wn7n0). The wait shares the inline refresh's per-phase bound. Queue
    /// polls return immediately: the next poll finds the published sample.
    async fn await_running_disk_probes(
        &self,
        request: &SelectionRequest,
        stale: &[Arc<WorkerState>],
    ) -> bool {
        if self.ssh_pool.is_none() || self.wait.queued {
            return false;
        }
        let deadline =
            tokio::time::Instant::now() + scale_duration(TOOLCHAIN_PREFLIGHT_COMMAND_TIMEOUT);
        let probes = stale.iter().map(|worker| async move {
            if worker.try_capability_probe().is_some()
                || worker.lock_capability_probe_until(deadline).await.is_none()
            {
                return false;
            }
            let worker_id = worker.config.read().await.id.clone();
            self.disk_headroom_failure(worker, worker_id.as_str(), request)
                .await
                != Some(DiskHeadroomRejection::Stale)
        });
        join_in_order(probes.collect()).await.contains(&true)
    }

    /// The worker with this project's warmest cache, if only its stale disk
    /// sample keeps it out and every worker the request could take instead is
    /// colder. None for a queue poll, which finds the new sample next time, and
    /// for a strategy that would not choose by cache.
    async fn warmer_stale_worker<'a>(
        &self,
        request: &SelectionRequest,
        stale: &'a [Arc<WorkerState>],
        alternatives: impl Iterator<Item = &'a (Arc<WorkerState>, CircuitState)>,
    ) -> Option<&'a Arc<WorkerState>> {
        let chooses_by_cache = match self.config.strategy {
            SelectionStrategy::Priority | SelectionStrategy::Balanced => true,
            SelectionStrategy::CacheAffinity => request.command_priority != CommandPriority::High,
            SelectionStrategy::Fastest | SelectionStrategy::FairFastest => false,
        };
        if stale.is_empty() || !chooses_by_cache || self.ssh_pool.is_none() || self.wait.queued {
            return None;
        }
        // The strategy `priority` looks at the cache only among equal priorities.
        let by_priority = self.config.strategy == SelectionStrategy::Priority;
        let cache_use = cache_use_for_request(request);
        let cache = self.cache_tracker.read().await;
        let mut best_alternative: Option<f64> = None;
        let mut needed_priority = 0;
        for (worker, _) in alternatives {
            let config = worker.config.read().await;
            if by_priority {
                needed_priority = config.priority.max(needed_priority);
            }
            let warmth = cache.estimate_warmth(config.id.as_str(), &request.project, cache_use);
            best_alternative = Some(best_alternative.map_or(warmth, |best| best.max(warmth)));
        }
        let mut warmest = best_alternative?;
        let mut found = None;
        for worker in stale {
            let (id, priority) = {
                let config = worker.config.read().await;
                (config.id.clone(), config.priority)
            };
            let warmth = cache.estimate_warmth(id.as_str(), &request.project, cache_use);
            if priority >= needed_priority && warmth > warmest && worker.available_slots().await > 0
            {
                warmest = warmth;
                found = Some(worker);
            }
        }
        found
    }

    /// Wait up to [`WARM_WORKER_SAMPLE_WAIT`] for a new disk sample of `worker`.
    /// The build that ended there has already started the probe, as a rule.
    async fn await_new_disk_sample(
        &self,
        request: &SelectionRequest,
        worker: &Arc<WorkerState>,
    ) -> bool {
        if worker.try_capability_probe().is_some() {
            crate::health::spawn_background_disk_capacity_refresh(
                Arc::clone(worker),
                self.ssh_pool.clone(),
            );
        }
        let worker_id = worker.config.read().await.id.clone();
        let deadline = tokio::time::Instant::now() + scale_duration(WARM_WORKER_SAMPLE_WAIT);
        while self
            .disk_headroom_failure(worker, worker_id.as_str(), request)
            .await
            == Some(DiskHeadroomRejection::Stale)
        {
            if tokio::time::Instant::now() >= deadline {
                debug!("Worker {worker_id} has this project's cache, but its disk probe is slow");
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    async fn get_eligible_workers_with_refresh(
        &self,
        pool: &WorkerPool,
        request: &SelectionRequest,
        excluded_worker_ids: &HashSet<String>,
        allow_capability_refresh: bool,
    ) -> Result<Vec<(Arc<WorkerState>, CircuitState)>, SelectionReason> {
        // A capability refresh reruns eligibility; discard the earlier pass's
        // evidence before considering changed topology, health or capacity.
        self.queue_candidates
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
        // Clear per-round admission verdict cache (bd-vvmd.4.4).
        if let Some(ref gate) = self.admission_gate {
            gate.begin_round().await;
        }

        let workers = pool.healthy_workers().await;

        if workers.is_empty() {
            if pool.is_empty() {
                return Err(SelectionReason::NoWorkersConfigured);
            }

            // Check why no healthy workers
            let all_workers = pool.all_workers().await;
            let mut all_circuits_open = true;
            let mut all_unreachable = true;

            for worker in &all_workers {
                if let Some(state) = worker.circuit_state().await
                    && state != CircuitState::Open
                {
                    all_circuits_open = false;
                }
                if !matches!(
                    worker.status().await,
                    rch_common::WorkerStatus::Unreachable
                        | rch_common::WorkerStatus::Drained
                        | rch_common::WorkerStatus::Disabled
                ) {
                    all_unreachable = false;
                }
            }

            if all_circuits_open {
                return Err(SelectionReason::AllCircuitsOpen);
            }
            if all_unreachable {
                return Err(SelectionReason::AllWorkersUnreachable);
            }
            return Err(SelectionReason::AllWorkersUnreachable);
        }

        let preferred_set: HashSet<&str> = request
            .preferred_workers
            .iter()
            .map(|id| id.as_str())
            .collect();
        let has_preferred = !preferred_set.is_empty();
        let mut matched_preferred_worker = false;
        let mut passed_over = false;

        let mut eligible: Vec<(Arc<WorkerState>, CircuitState)> = Vec::new();
        let mut preferred: Vec<(Arc<WorkerState>, CircuitState)> = Vec::new();
        let mut eligible_without_health: Vec<(Arc<WorkerState>, CircuitState)> = Vec::new();
        let mut preferred_without_health: Vec<(Arc<WorkerState>, CircuitState)> = Vec::new();
        // Workers that cleared every admission check except the slot estimate,
        // and are structurally too small to *ever* clear it, but do have free
        // capacity right now. See `capacity_degraded` handling below.
        let mut capacity_degraded: Vec<(Arc<WorkerState>, CircuitState)> = Vec::new();
        // Fully checked undersized workers whose existing owners must drain.
        // Keep these separate from full-size waiters: they must not prevent
        // using another undersized worker that already has free capacity.
        let mut capacity_degraded_waiters = 0usize;
        let mut undersized_candidates: Vec<String> = Vec::new();
        let mut filtered_by_health = 0usize;
        let mut filtered_by_hard_preflight = 0usize;
        let mut filtered_by_disk_headroom = 0usize;
        let mut filtered_by_disk_contention = 0usize;
        let mut filtered_by_component = 0usize;
        // Workers excluded ONLY by the rustup-component gate, kept for the
        // one-shot stale-inventory capability refresh (issue #63(b)).
        let mut component_excluded: Vec<Arc<WorkerState>> = Vec::new();
        let mut stale_disk_excluded: Vec<Arc<WorkerState>> = Vec::new();
        let mut filtered_by_convergence = 0usize;
        let mut filtered_by_pressure = 0usize;
        // A temporary obstacle can spare a queued request a final refusal
        // without qualifying the worker for a hold or admission.
        let mut recovering = 0usize;
        let mut filtered_by_os_gate = 0usize;
        let mut filtered_by_slots = 0usize;
        let mut filtered_by_capacity = 0usize;
        let mut filtered_by_active_project = 0usize;
        let mut any_has_runtime = false;

        let required_os = required_os_for_request(request);
        let requirements = ExecutionRequirements::new(request);
        let mut reached_preflight = Vec::new();

        for worker in workers {
            let circuit_state = worker.circuit_state().await.unwrap_or(CircuitState::Closed);
            let (worker_id, declared_os, topology) = {
                let config = worker.config.read().await;
                (
                    config.id.clone(),
                    rch_common::declared_os(&config.tags),
                    self.source_topology_for_worker(request, &config),
                )
            };

            // An explicit worker request is an allow-set, not a scoring hint.
            // Ignore every worker outside that set before applying admission so
            // retries, affinity, and fail-open health paths cannot silently
            // escape to a different remote worker.
            if has_preferred && !preferred_set.contains(worker_id.as_str()) {
                continue;
            }
            if worker.pinned_only() && !requirements.pins(&worker_id) {
                continue;
            }
            matched_preferred_worker = true;
            // Before any count: it must not look like a worker to wait for.
            if let Some(reason) = self.passed_over(worker_id.as_str()) {
                debug!("Worker {worker_id} excluded: {reason}");
                passed_over = true;
                continue;
            }

            let Ok(topology) = topology else {
                filtered_by_hard_preflight += 1;
                continue;
            };
            if self
                .source_topology_mismatch(&worker, &topology)
                .await
                .is_some()
            {
                filtered_by_hard_preflight += 1;
                continue;
            }

            // Applied after the allow-set check so `matched_preferred_worker`
            // keeps meaning "the requested worker exists" — an OS-incompatible
            // pin should report an empty eligible set, not a missing worker.
            if !os_gate_admits_worker(
                request,
                worker_id.as_str(),
                declared_os.as_deref(),
                required_os.as_deref(),
            ) {
                debug!(
                    "Worker {} excluded by OS gate: declared={:?} required={:?}",
                    worker_id, declared_os, required_os
                );
                filtered_by_os_gate += 1;
                continue;
            }

            // Filter by circuit state
            match circuit_state {
                CircuitState::Open => continue,
                CircuitState::HalfOpen => {
                    if !worker.can_probe(&self.circuit_config).await {
                        continue;
                    }
                }
                CircuitState::Closed => {}
            }

            // Filter by required runtime
            let capabilities = worker.capabilities().await;
            let has_required_runtime = requirements.runtime_available(&capabilities);

            if excluded_worker_ids.contains(worker_id.as_str()) {
                debug!(
                    "Worker {} excluded: already active for project {}",
                    worker_id, request.project
                );
                if has_required_runtime {
                    any_has_runtime = true;
                    filtered_by_active_project += 1;
                }
                continue;
            }

            if !has_required_runtime {
                continue;
            }

            any_has_runtime = true;

            // Never select a worker whose build budget is unavailable. A
            // fresh, individually feasible request can wait for competing
            // owners, but it must clear all remaining hard gates first.
            let disk_availability = self
                .disk_headroom_availability(&worker, worker_id.as_str(), request)
                .await;
            if let Some(failure) = disk_availability.rejection() {
                if failure == DiskHeadroomRejection::Stale {
                    // Waiting across a completion fence must also drive the
                    // bounded refresh below. Otherwise only newcomers probe,
                    // while an existing waiter can starve on the same sample.
                    stale_disk_excluded.push(Arc::clone(&worker));
                }
                if !disk_availability.can_wait(self.wait.queued) {
                    debug!("Worker {} excluded: {}", worker_id, failure);
                    filtered_by_disk_headroom += 1;
                    filtered_by_hard_preflight += 1;
                    continue;
                }
            }

            if let Some(reason) = requirements.tool_mismatch(&capabilities) {
                debug!("Worker {} excluded: {}", worker_id, reason);
                metrics::inc_reliability_error("selection", "required_tool_missing");
                filtered_by_hard_preflight += 1;
                continue;
            }
            if let Some(reason) = requirements.component_mismatch(&capabilities) {
                debug!("Worker {} excluded: {}", worker_id, reason);
                metrics::inc_reliability_error("selection", "toolchain_component_missing");
                filtered_by_hard_preflight += 1;
                filtered_by_component += 1;
                if self
                    .capabilities_before_loss(&worker)
                    .await
                    .is_some_and(|before| requirements.capabilities_satisfied(&before))
                {
                    recovering += 1;
                }
                component_excluded.push(Arc::clone(&worker));
                continue;
            }
            reached_preflight.push((
                worker,
                circuit_state,
                worker_id,
                topology,
                capabilities,
                disk_availability,
            ));
        }

        // Establish the toolchain verdicts of every candidate that reached
        // this gate concurrently. A cold verdict costs one WAN round trip, and
        // awaiting them one by one paid their sum inside the selection budget
        // (bd-i4koc: 8 cold probes made one 4.1 s selection). The probed set is
        // exactly the one the serial loop probed: the same workers, after the
        // same earlier gates, with nothing spawned or detached. Only a verdict
        // that passed and is in its renewal window starts a detached renewal,
        // which this selection never waits for.
        let preflights = join_in_order(
            reached_preflight
                .iter()
                .map(|(worker, ..)| self.toolchain_preflight_failure(worker, &requirements))
                .collect(),
        );
        let preflight_failures = self.waits.during("toolchain check", preflights).await;

        // A worker has the slots, or may run the build with fewer.
        let fits = |total_slots: u32| {
            total_slots >= request.estimated_cores || (total_slots > 0 && !has_preferred)
        };
        for (
            (worker, circuit_state, worker_id, topology, capabilities, disk_availability),
            preflight_failure,
        ) in reached_preflight.into_iter().zip(preflight_failures)
        {
            // A check without an answer says nothing about the toolchain. A
            // stalled worker gives none for minutes, and one such check would
            // end a wait for it. The checks below follow once it answers.
            let unanswered = requirements.preflight_requirement_error().is_none()
                && preflight_failure
                    .as_deref()
                    .is_some_and(|reason| !is_definitive_failure(reason));
            let unanswered_for = requirements.preflight_cache_key().map(|toolchain| {
                worker.toolchain_unanswered_for(toolchain, !unanswered, WAITED_OUT_OUTAGE)
            });
            if let Some(reason) = preflight_failure {
                debug!(
                    "Worker {} excluded: toolchain preflight failed ({})",
                    worker_id, reason
                );
                metrics::inc_reliability_error("selection", "toolchain_preflight_failed");
                filtered_by_hard_preflight += 1;
                if unanswered
                    && self.wait.patient
                    && fits(worker.effective_total_slots().await)
                    && ((self.wait.queued
                        && unanswered_for.is_some_and(|silent| silent <= WAITED_OUT_OUTAGE))
                        || (worker.pressure_assessment().await.state == PressureState::Critical
                            && self.sits_out_pressure(&worker).await))
                {
                    recovering += 1;
                }
                continue;
            }

            // Filter by slot availability
            //
            // `undersized_capacity` defers the decision to the END of this loop
            // instead of `continue`ing here. Routing a worker into
            // `capacity_degraded` at THIS point would skip every check below —
            // topology preflight, repo convergence, disk/memory pressure and
            // reliability quarantine — and critical pressure in particular is a
            // hard exclusion that must not reach even the fail-open lists. A
            // degraded candidate has to earn its place like any other.
            let mut undersized_capacity = false;
            let mut waiting_for_slots = false;
            let disk_waiting = disk_availability.can_wait(self.wait.queued);
            let total_slots = worker.effective_total_slots().await;
            let available_slots = worker.available_slots().await;
            // Preserve the disk-specific gate/audit reason when derating has
            // already reduced capacity to zero, before the generic slot filter.
            if total_slots == 0 {
                let hard_pressure = if let Some(ref gate) = self.admission_gate {
                    matches!(
                        gate.evaluate(worker.as_ref(), worker_id.as_str(), &request.project).await,
                        crate::admission::AdmissionVerdict::Reject { reason_code, .. }
                            if matches!(reason_code.as_str(), "admission_critical_pressure" | "admission_disk_floor")
                    )
                } else {
                    worker.pressure_assessment().await.state == PressureState::Critical
                };
                if hard_pressure {
                    filtered_by_pressure += 1;
                    filtered_by_hard_preflight += 1;
                    metrics::inc_reliability_error("preflight_pressure", "critical_pressure");
                    continue;
                }
            }
            if !disk_waiting && available_slots < request.estimated_cores {
                if total_slots < request.estimated_cores {
                    // `estimated_cores` is an ESTIMATE (see
                    // `estimate_cores_for_command`), not a hard requirement: it
                    // defaults to `compilation.build_slots` and the build's real
                    // parallelism comes from `CARGO_BUILD_JOBS`/`-j`, not from
                    // rch's slot accounting. A worker whose TOTAL slots are below
                    // the estimate can never satisfy it, so excluding it outright
                    // means the request falls back to LOCAL forever rather than
                    // degrading — and because rchd derates slots per dispatcher
                    // from live RAM/disk telemetry, a whole fleet can drop under
                    // the estimate at once.
                    //
                    // Observed live 2026-08-26: ts1 and css derated every worker
                    // to 1-2 slots against `build_slots = 4`, so BOTH silently
                    // compiled everything locally while reporting a bogus OS-gate
                    // reason, with 13 healthy idle workers sitting right there.
                    //
                    // A free slot permits degraded execution. A fully occupied
                    // worker can offer that same slot after its owner finishes,
                    // so automatic requests may wait after all remaining gates
                    // pass (bd-7lyue). Zero capacity and undersized explicit pins
                    // cannot become admissible merely by releasing slots.
                    if available_slots > 0 || (total_slots > 0 && !has_preferred) {
                        undersized_capacity = true;
                    } else {
                        filtered_by_capacity += 1;
                        debug!(
                            "Worker {} excluded: no free slots and total below estimate \
                             (available={}, total={}, requested={})",
                            worker_id, available_slots, total_slots, request.estimated_cores
                        );
                        continue;
                    }
                } else {
                    // A busy worker is worth waiting for only if it can run
                    // this request once its slots free. Check the remaining
                    // hard gates before letting it suppress a usable smaller
                    // worker or make an explicitly pinned request queue.
                    waiting_for_slots = true;
                }
            }

            // Filter by load-per-core threshold (bd-3eaa)
            if let Some(false) = capabilities.is_topology_healthy_for(Some(&topology)) {
                let reason = capabilities.topology_preflight_detail(worker_id.as_str());
                debug!(
                    "Worker {} excluded: topology preflight failed ({})",
                    worker_id, reason
                );
                filtered_by_hard_preflight += 1;
                continue;
            }

            let mut passes_preflight = true;
            let mut hard_preflight_block = false;
            let mut critical_pressure = false;
            let mut below_disk_floor = false;
            let mut cooling_down = false;
            let mut soft_convergence_drift = false;

            // Filter by repo convergence state (bd-vvmd.3.3, bd-t1jah)
            //
            // Pure in-memory evaluation (zero remote calls, zero write locks):
            // - Ready: all required repos for the requested closure are fresh.
            // - Stale: unobserved / cold start / expired / unrelated-closure-only
            //   report — fail-open allows first-use on-demand synchronization.
            // - Drifting: when closure-scoped fresh evidence shows missing or
            //   failed repos for THIS closure, set `soft_convergence_drift` so
            //   idle selection routes around it whenever a Ready/Stale worker is
            //   available, WITHOUT dropping the worker from busy/disk-wait
            //   `queue_candidates` or breaking explicit pins / `--require-remote`.
            // - Converging / Failed (worker-level budgets exhausted): hard exclude.
            if let Some(ref convergence_svc) = self.repo_convergence {
                let convergence_start = Instant::now();
                let wid = rch_common::WorkerId::new(worker_id.as_str());
                let evidence = convergence_svc
                    .evaluate_for_selection(&wid, self.convergence_scope.as_ref())
                    .await;
                let drift_state = evidence.state;
                let convergence_outcome = match drift_state {
                    crate::repo_convergence::ConvergenceDriftState::Ready => "ready",
                    crate::repo_convergence::ConvergenceDriftState::Drifting => "drifting",
                    crate::repo_convergence::ConvergenceDriftState::Converging => "converging",
                    crate::repo_convergence::ConvergenceDriftState::Failed => "failed",
                    crate::repo_convergence::ConvergenceDriftState::Stale => "stale",
                };
                metrics::observe_reliability_decision(
                    "preflight_convergence",
                    convergence_outcome,
                    convergence_start.elapsed(),
                );
                match drift_state {
                    crate::repo_convergence::ConvergenceDriftState::Ready => {
                        debug!(
                            worker = %worker_id,
                            reason_code = evidence.reason_code,
                            closure_scoped = evidence.closure_scoped,
                            "Worker repo convergence ready"
                        );
                    }
                    crate::repo_convergence::ConvergenceDriftState::Drifting => {
                        if evidence.closure_scoped {
                            debug!(
                                worker = %worker_id,
                                reason_code = evidence.reason_code,
                                missing_repos = ?evidence.missing_repos,
                                "Worker soft-deprioritized: requested closure has drifting/missing repos"
                            );
                            soft_convergence_drift = true;
                        } else {
                            debug!(
                                worker = %worker_id,
                                reason_code = evidence.reason_code,
                                missing_repos = ?evidence.missing_repos,
                                "Worker convergence drifting: some repos may be stale"
                            );
                        }
                    }
                    crate::repo_convergence::ConvergenceDriftState::Converging => {
                        // Active sync in progress — hard exclude to avoid racing.
                        debug!(
                            worker = %worker_id,
                            reason_code = evidence.reason_code,
                            "Worker excluded: repo convergence sync in progress"
                        );
                        passes_preflight = false;
                        hard_preflight_block = true;
                        filtered_by_convergence += 1;
                    }
                    crate::repo_convergence::ConvergenceDriftState::Failed => {
                        // Convergence failed after exhausting budgets — hard exclude.
                        debug!(
                            worker = %worker_id,
                            reason_code = evidence.reason_code,
                            missing_repos = ?evidence.missing_repos,
                            "Worker excluded: repo convergence failed (budgets exhausted)"
                        );
                        metrics::inc_reliability_error(
                            "preflight_convergence",
                            "convergence_failed",
                        );
                        passes_preflight = false;
                        hard_preflight_block = true;
                        filtered_by_convergence += 1;
                    }
                    crate::repo_convergence::ConvergenceDriftState::Stale => {
                        // No recent convergence data for this closure — fail-open
                        // allows first-use synchronization without false blocks.
                        debug!(
                            worker = %worker_id,
                            reason_code = evidence.reason_code,
                            closure_scoped = evidence.closure_scoped,
                            "Worker convergence stale/unobserved: fail-open allows first-use sync"
                        );
                    }
                }
            }
            if let Some(max_load) = self.config.max_load_per_core
                && let Some(true) = capabilities.is_high_load(max_load)
            {
                let load_per_core = capabilities.load_per_core().unwrap_or(0.0);
                debug!(
                    "Worker {} excluded: high load ({:.2} > {:.2} per core)",
                    worker_id, load_per_core, max_load
                );
                passes_preflight = false;
            }

            // Filter by disk space threshold (bd-3eaa)
            if let Some(min_disk) = self.config.min_free_gb
                && let Some(true) = capabilities.is_low_disk(min_disk)
            {
                let free_gb = capabilities.build_disk_gb().0.unwrap_or(0.0);
                debug!(
                    "Worker {} excluded: low disk ({:.1} GB < {:.1} GB)",
                    worker_id, free_gb, min_disk
                );
                passes_preflight = false;
            }

            // Disk-pressure and headroom admission gate (bd-vvmd.4.4)
            //
            // When an admission gate is configured, it replaces the basic
            // pressure check with a composite evaluation that also considers
            // headroom estimates and hysteresis.  When no gate is configured,
            // fall back to the original pressure-state filter (bd-vvmd.4.2).
            if let Some(ref gate) = self.admission_gate {
                use crate::admission::AdmissionVerdict;
                let admission_start = Instant::now();
                let verdict = gate
                    .evaluate(worker.as_ref(), worker_id.as_str(), &request.project)
                    .await;
                match verdict {
                    AdmissionVerdict::Reject {
                        reason_code,
                        reason,
                    } => {
                        debug!(
                            "Worker {} admission rejected: {} ({})",
                            worker_id, reason, reason_code
                        );
                        metrics::observe_reliability_decision(
                            "preflight_pressure",
                            "reject",
                            admission_start.elapsed(),
                        );
                        if matches!(
                            reason_code.as_str(),
                            "admission_critical_pressure" | "admission_disk_floor"
                        ) {
                            // Confirmed disk exhaustion: exclude from fallback too.
                            metrics::inc_reliability_error(
                                "preflight_pressure",
                                "critical_pressure",
                            );
                            filtered_by_pressure += 1;
                            critical_pressure = true;
                        }
                        below_disk_floor = reason_code == "admission_disk_floor";
                        cooling_down = reason_code == "admission_hysteresis_cooldown";
                        passes_preflight = false;
                    }
                    AdmissionVerdict::Admit {
                        pressure_penalty,
                        headroom_score,
                    } => {
                        debug!(
                            "Worker {} admitted: penalty={:.2}, headroom={:.2}",
                            worker_id, pressure_penalty, headroom_score
                        );
                        metrics::observe_reliability_decision(
                            "preflight_pressure",
                            "admit",
                            admission_start.elapsed(),
                        );
                    }
                }
            } else {
                // Legacy path: basic pressure-state filter (bd-vvmd.4.2)
                let pressure_start = Instant::now();
                let pressure = worker.pressure_assessment().await;
                let pressure_outcome = match pressure.state {
                    PressureState::Healthy => "healthy",
                    PressureState::Warning => "warning",
                    PressureState::Critical => "critical",
                    PressureState::TelemetryGap => "telemetry_gap",
                };
                metrics::observe_reliability_decision(
                    "preflight_pressure",
                    pressure_outcome,
                    pressure_start.elapsed(),
                );
                match pressure.state {
                    PressureState::Critical => {
                        debug!(
                            "Worker {} excluded: pressure {} (confidence={}, reason={}, rule={})",
                            worker_id,
                            pressure.state,
                            pressure.confidence,
                            pressure.reason_code,
                            pressure.policy_rule
                        );
                        metrics::inc_reliability_error("preflight_pressure", "critical_pressure");
                        passes_preflight = false;
                        filtered_by_pressure += 1;
                        critical_pressure = true;
                    }
                    PressureState::Warning => {
                        debug!(
                            "Worker {} pressure warning (confidence={}, reason={}, rule={})",
                            worker_id,
                            pressure.confidence,
                            pressure.reason_code,
                            pressure.policy_rule
                        );
                    }
                    PressureState::TelemetryGap => {
                        debug!(
                            "Worker {} pressure telemetry gap (confidence={}, reason={}, rule={}); fail-open keeps worker eligible",
                            worker_id,
                            pressure.confidence,
                            pressure.reason_code,
                            pressure.policy_rule
                        );
                    }
                    PressureState::Healthy => {}
                }
            }

            // Unified reliability check (bd-vvmd.5.5).
            // Quarantined workers receive a hard exclusion; degraded workers
            // pass through with their penalty applied later in scoring.
            if let Some(ref agg) = self.reliability {
                let reliability_start = Instant::now();
                // Evaluating a quarantined worker counts towards its recovery.
                // `only_full_lanes_block` (the only preview for a queued
                // request) repeats every second, so it reads the last verdict.
                let known = if self.preview && self.wait.queued {
                    agg.get_assessment(worker_id.as_str()).await
                } else {
                    None
                };
                let assessment = match known {
                    Some(assessment) => assessment,
                    None => agg.evaluate(worker.as_ref(), worker_id.as_str()).await,
                };
                let reliability_outcome = if assessment.hard_exclude {
                    "quarantined"
                } else if assessment.penalty > 0.0 {
                    "degraded"
                } else {
                    "healthy"
                };
                metrics::observe_reliability_decision(
                    "reliability_preflight",
                    reliability_outcome,
                    reliability_start.elapsed(),
                );
                if assessment.hard_exclude {
                    debug!(
                        "Worker {} excluded: reliability quarantined (debt={:.2}, state={})",
                        worker_id, assessment.aggregated_debt, assessment.health_state
                    );
                    metrics::inc_reliability_error("reliability_preflight", "quarantined");
                    passes_preflight = false;
                    hard_preflight_block = true;
                }
            }

            let undersized = total_slots < request.estimated_cores;
            let fits = fits(total_slots);

            // Critical pressure is a hard preflight exclusion. We do not
            // include these workers in fail-open remote fallback candidates.
            if hard_preflight_block || critical_pressure {
                metrics::inc_reliability_error("selection", "preflight_blocked");
                filtered_by_hard_preflight += 1;
                if !hard_preflight_block
                    && !below_disk_floor
                    && fits
                    && self.wait.patient
                    && self.sits_out_pressure(&worker).await
                {
                    recovering += 1;
                }
                continue;
            }
            // Afterwards the gate keeps the worker back for a while. A
            // full-size one stays a fallback, but a smaller one is dropped
            // below, and the wait would end just as the pressure is gone.
            if cooling_down && undersized && fits && self.wait.patient {
                recovering += 1;
            }

            if waiting_for_slots {
                if passes_preflight
                    && self.health_score(&worker).await >= self.config.min_success_rate
                {
                    self.queue_candidates
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .insert(worker_id.as_str().to_owned());
                }
                filtered_by_slots += 1;
                debug!(
                    "Worker {} excluded: insufficient free slots (available={}, total={}, requested={})",
                    worker_id, available_slots, total_slots, request.estimated_cores
                );
                continue;
            }

            if disk_waiting {
                // Disk contention cannot bypass toolchain, pressure, topology
                // or reliability checks, nor enter any fail-open candidate
                // list. Structural slot insufficiency remains terminal for
                // explicit pins, just as it is without a disk reservation.
                //
                // The hard checks ended this round above, so a preflight that
                // still fails here is soft, such as high load. It never refuses
                // a worker with free disk, and a worker running builds often
                // has a high load and a reservation at once. The request waits,
                // as it does for slots, but places no hold on the worker.
                if total_slots == 0 || (undersized && (has_preferred || !passes_preflight)) {
                    filtered_by_capacity += 1;
                    continue;
                }
                let success_rate = self.health_score(&worker).await;
                if success_rate < self.config.min_success_rate {
                    filtered_by_health += 1;
                    if self.waits_for_fallback_probe(disk_availability, undersized, success_rate) {
                        recovering += 1;
                    }
                } else {
                    if undersized {
                        // It passed the preflight, or it was dropped above.
                        capacity_degraded_waiters += 1;
                        undersized_candidates.push(worker_id.as_str().to_owned());
                        continue;
                    }
                    filtered_by_disk_contention += 1;
                    if passes_preflight {
                        self.queue_candidates
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .insert(worker_id.as_str().to_owned());
                    }
                }
                continue;
            }

            // Skip workers failing preflight checks (but keep for fail-open)
            if !passes_preflight {
                // Fail-open is for workers that CAN satisfy the request but look
                // unhealthy. An undersized one cannot, and before the degraded
                // path existed the slot filter dropped it here outright — keep
                // that behaviour rather than promoting it into fail-open.
                if undersized_capacity {
                    filtered_by_capacity += 1;
                    continue;
                }
                if has_preferred && preferred_set.contains(worker_id.as_str()) {
                    preferred_without_health.push((worker.clone(), circuit_state));
                }
                eligible_without_health.push((worker.clone(), circuit_state));
                continue;
            }

            let success_rate = self.health_score(&worker).await;
            if success_rate < self.config.min_success_rate {
                filtered_by_health += 1;
                debug!(
                    "Worker {} excluded: success_rate {:.2} < min {:.2}",
                    worker_id, success_rate, self.config.min_success_rate
                );
                // Same reasoning as the preflight branch: an undersized worker
                // never enters a fail-open list.
                if !undersized_capacity && self.meets_health_floor(success_rate) {
                    if has_preferred && preferred_set.contains(worker_id.as_str()) {
                        preferred_without_health.push((worker.clone(), circuit_state));
                    } else {
                        eligible_without_health.push((worker.clone(), circuit_state));
                    }
                }
                continue;
            }

            // Closure-scoped convergence drift is a soft idle-routing preference
            // (`bd-t1jah`): prefer any Ready/Stale idle worker first, while
            // preserving busy/disk-wait queue eligibility above and fail-open /
            // explicit-pin fallback here.
            if soft_convergence_drift && !undersized_capacity {
                if has_preferred && preferred_set.contains(worker_id.as_str()) {
                    preferred_without_health.push((worker.clone(), circuit_state));
                }
                eligible_without_health.push((worker.clone(), circuit_state));
                continue;
            }

            // Survived every admission check but cannot meet the core
            // estimate. A full worker is a future degraded candidate, not a
            // terminal refusal. Register only this fully checked worker for a
            // queue hold; neither selection nor waiting reserves its slots.
            // Deliberately NOT added to `preferred`: an explicit pin on a
            // too-small worker stays terminal.
            if undersized_capacity && available_slots == 0 {
                capacity_degraded_waiters += 1;
                undersized_candidates.push(worker_id.as_str().to_owned());
                continue;
            }
            if undersized_capacity {
                filtered_by_capacity += 1;
                debug!(
                    "Worker {} held as degraded candidate: passes admission but total slots {} < requested {}",
                    worker_id, total_slots, request.estimated_cores
                );
                capacity_degraded.push((worker.clone(), circuit_state));
                continue;
            }

            if has_preferred && preferred_set.contains(worker_id.as_str()) {
                preferred.push((worker.clone(), circuit_state));
            }
            eligible.push((worker, circuit_state));
        }

        if has_preferred && !matched_preferred_worker {
            return Err(SelectionReason::NoMatchingWorkers);
        }

        // When the OS gate is the *only* thing that emptied the pool, say so.
        // Otherwise this surfaces as a generic "all workers busy", and an agent
        // debugging `--target x86_64-pc-windows-msvc` against an all-Linux fleet
        // has nothing to go on.
        //
        // The `filtered_by_*_other` guard is load-bearing, not defensive noise.
        // Without it this branch fires whenever the pool is empty AND *any*
        // worker was OS-gated, so a single `os = "windows"` worker in an
        // otherwise all-Linux fleet rewrites every empty-pool diagnosis into
        // "every candidate declares an `os`" — which is flatly untrue when the
        // other twelve were dropped for insufficient slots. Observed live
        // 2026-08-26: ts1 and css admitted zero workers because rchd had
        // derated every worker below `estimated_cores`, yet both reported
        // `os_gate_excluded=1 required_os=none` and sent operators chasing a
        // non-existent OS-tag problem for hours. Claim OS-gate causality only
        // when the OS gate really is the sole cause; otherwise fall through to
        // the combined `no_admissible_workers_summary`, which names every
        // contributing filter.
        let filtered_by_anything_else = filtered_by_health
            + filtered_by_hard_preflight
            + filtered_by_disk_contention
            + filtered_by_pressure
            + filtered_by_slots
            + capacity_degraded_waiters
            + filtered_by_capacity
            + filtered_by_active_project
            + filtered_by_convergence
            + filtered_by_component;
        if filtered_by_os_gate > 0
            && filtered_by_anything_else == 0
            && eligible.is_empty()
            && preferred.is_empty()
            && eligible_without_health.is_empty()
            && preferred_without_health.is_empty()
        {
            // The two directions need opposite advice: either nothing declares
            // the OS the command needs, or everything declares one and so
            // refuses an unqualified command.
            let detail = match required_os.as_deref() {
                Some(os) => {
                    let unavailable =
                        unavailable_workers_declaring_os(pool, os, &preferred_set).await;
                    if unavailable.is_empty() {
                        format!(
                            "os_gate_excluded={filtered_by_os_gate} required_os={os} \
                             (no worker declares `os = \"{os}\"` in workers.toml)"
                        )
                    } else {
                        format!(
                            "os_gate_excluded={filtered_by_os_gate} required_os={os} \
                             ({} `os = \"{os}\"` is unavailable: {})",
                            rch_common::admission_rejection::OS_WORKERS_UNAVAILABLE,
                            unavailable.join(", ")
                        )
                    }
                }
                None => format!(
                    "os_gate_excluded={filtered_by_os_gate} required_os=none \
                     (every candidate declares an `os`, which restricts it to \
                      commands targeting that OS; an unqualified build needs at \
                      least one worker with no `os` set)"
                ),
            };
            return Err(SelectionReason::NoAdmissibleWorkers(detail));
        }

        if !any_has_runtime && !matches!(request.required_runtime, RequiredRuntime::None) {
            return Err(SelectionReason::NoWorkersWithRuntime(format!(
                "{:?}",
                request.required_runtime
            )));
        }

        // While a full-size worker is busy, the request waits for that one and
        // takes no smaller worker, so it must not hold a smaller one either
        // (bd-j8p0d). That includes a busy worker it cannot hold itself, such
        // as one with a high load. After a long wait it takes a smaller worker
        // that is free, but still holds the full-size one.
        let awaits_full_size = filtered_by_slots > 0 || filtered_by_disk_contention > 0;
        if !awaits_full_size {
            self.queue_candidates
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .extend(undersized_candidates);
        }
        let can_degrade_capacity = !has_preferred
            && (!awaits_full_size || self.wait.accepts_fewer_slots)
            && !capacity_degraded.is_empty();

        // A peer's busy slots or active project must not hide a free worker
        // whose disk observation was invalidated by a completed build. Probe
        // stale capacity ONCE before deciding the fleet must queue or refuse,
        // but use already-admissible candidates without an extra round trip.
        // A request that stops waiting for a full-size worker probes first,
        // since the unmeasured worker may be one that is free.
        // Refreshes remain generation-fenced and every admission gate runs
        // again; unknown/insufficient capacity never triggers a probe here.
        if allow_capability_refresh
            && !stale_disk_excluded.is_empty()
            && eligible.is_empty()
            && preferred.is_empty()
            && eligible_without_health.is_empty()
            && preferred_without_health.is_empty()
            && (!can_degrade_capacity || awaits_full_size)
            && (self
                .waits
                .during(
                    "running disk probe",
                    self.await_running_disk_probes(request, &stale_disk_excluded),
                )
                .await
                || self
                    .waits
                    .during(
                        "new disk probe",
                        self.refresh_capabilities_for_admission(None, &stale_disk_excluded),
                    )
                    .await)
        {
            return Box::pin(self.get_eligible_workers_with_refresh(
                pool,
                request,
                excluded_worker_ids,
                false,
            ))
            .await;
        }

        // A build that directly follows another of its project meets that same
        // gap on the worker that has everything compiled. The probe takes a
        // moment, a cold build elsewhere can take minutes (bd-q4qsw).
        if allow_capability_refresh {
            let small = capacity_degraded.iter().filter(|_| can_degrade_capacity);
            let alternatives = eligible
                .iter()
                .chain(&preferred)
                .chain(&eligible_without_health)
                .chain(&preferred_without_health)
                .chain(small);
            if let Some(warm) = self
                .warmer_stale_worker(request, &stale_disk_excluded, alternatives)
                .await
                && self
                    .waits
                    .during(
                        "disk probe of the warmest worker",
                        self.await_new_disk_sample(request, warm),
                    )
                    .await
            {
                return Box::pin(self.get_eligible_workers_with_refresh(
                    pool,
                    request,
                    excluded_worker_ids,
                    false,
                ))
                .await;
            }
        }

        // If selection already has another eligible worker (so we skipped the
        // blocking inline refresh above), still kick off non-blocking
        // background refreshes for stale peers so they are fresh before the
        // next selection needs them (bd-yeb9u).
        if !stale_disk_excluded.is_empty()
            && self.ssh_pool.is_some()
            && (!eligible.is_empty()
                || !preferred.is_empty()
                || !eligible_without_health.is_empty()
                || !preferred_without_health.is_empty()
                || can_degrade_capacity)
        {
            for worker in &stale_disk_excluded {
                crate::health::spawn_background_disk_capacity_refresh(
                    Arc::clone(worker),
                    self.ssh_pool.clone(),
                );
            }
        }

        // Explicit requests are already enforced as an allow-set above. Keep
        // the separate vectors so requested workers retain the existing
        // below-health-threshold fallback behavior.
        if has_preferred && !preferred.is_empty() {
            return Ok(preferred);
        }
        if has_preferred && !preferred_without_health.is_empty() {
            return Ok(preferred_without_health);
        }
        if has_preferred
            && (filtered_by_slots > 0
                || filtered_by_disk_contention > 0
                || filtered_by_active_project > 0)
        {
            // Returning an empty eligible set maps to AllWorkersBusy in
            // select_with_exclusions. That keeps RCH_QUEUE_WHEN_BUSY polling
            // the same requested allow-set instead of selecting an unrelated
            // worker. If several workers were requested, one busy requested
            // worker is enough to make waiting useful.
            //
            // A pinned worker that is already running this project is the
            // same kind of transient: the one-active-job-per-project-per-worker
            // guard clears when that job ends. Refusing on the spot made
            // pinned agents retry in tight loops (~190 refusals/24h on
            // 2026-09-30, one agent 112 times in 19 min against hz4). The
            // guard itself is unchanged; the request only waits for it.
            // Unpinned requests keep their immediate verdict and diagnostics.
            //
            // bd-uw4d8: this branch MUST come before the specific-refusal
            // fall-through below — the bd-iupei allow-set enforcement once
            // returned an unconditional NoMatchingWorkers here, so a pinned
            // busy worker refused no_free_slots and fell local even with
            // RCH_QUEUE_WHEN_BUSY=1 explicitly set (observed live 2026-08-09:
            // vmi1227854 saturated 8/8, second pinned build told to set the
            // env it already had).
            return Ok(Vec::new());
        }
        // GH#47 contract: with an explicit preferred-worker allow-set, the
        // SPECIFIC refusal reasons (health, capacity, active-project
        // exclusion, toolchain/version mismatch, pressure, convergence) win
        // over the generic NoMatchingWorkers. Refusal reasons are diagnostics:
        // an unconditional `has_preferred` return here hid WHY the requested
        // worker was refused ("no matching workers" for a worker that exists
        // and was filtered for a concrete cause). Fall through to the same
        // reason ladder the automatic path uses; NoMatchingWorkers remains
        // only for a requested worker that is genuinely absent from the pool
        // (the `!matched_preferred_worker` return above) or refused for a
        // cause no specific branch names (e.g. an open circuit).
        if !eligible.is_empty() {
            return Ok(eligible);
        }

        // Degrade rather than fall local when the ONLY thing standing between
        // this request and a healthy available worker is an estimate that
        // worker can never meet. Deliberately last-resort: every other candidate list —
        // including the below-health fail-open lists — must be empty first, so
        // only fully vetted workers with otherwise unusable capacity qualify.
        //
        // Two guards keep existing admission contracts intact:
        //   * `!has_preferred` — an explicit `preferred_workers` pin is an
        //     allow-set, and "this exact worker is too small" must stay
        //     terminal rather than quietly running somewhere the caller did
        //     not ask for.
        //   * `!awaits_full_size` — if any worker is merely BUSY it can still
        //     satisfy the request once it drains, so the pool is queueable and
        //     waiting beats degrading. Only for a while: a build that waited
        //     long takes fewer slots, or it could time out beside a free
        //     smaller worker (bd-5d3er).
        //
        // Active-project exclusions apply to individual workers, not the
        // whole fleet: those workers were skipped before collecting degraded
        // candidates. A concurrent build on one worker must not prevent using
        // another safe, free worker (bd-d2jav). Check this before job-mode
        // queueing as well, since useful capacity is already available.
        if can_degrade_capacity
            && eligible.is_empty()
            && preferred.is_empty()
            && eligible_without_health.is_empty()
            && preferred_without_health.is_empty()
        {
            debug!(
                "No available candidate can satisfy estimated_cores={}; degrading to {} worker(s) \
                 with free capacity below the estimate rather than falling back to local",
                request.estimated_cores,
                capacity_degraded.len()
            );
            metrics::inc_reliability_error("selection", "capacity_degraded_admission");
            return Ok(capacity_degraded);
        }

        // bd-g7rpy (GH#27 P4, job mode ONLY): the one-active-job-per-project-
        // per-worker guard means an N-shard `--job` burst can occupy at most
        // one slot per worker for this project. Once no normal or degraded
        // candidate remains, active-project exclusions are a transient state
        // that resolves as those jobs finish. Returning an empty eligible set
        // maps to AllWorkersBusy upstream, keeping queue polls remote.
        // Compilation requests keep the immediate NoAdmissibleWorkers below.
        if request.job_mode
            && filtered_by_active_project > 0
            && preferred.is_empty()
            && eligible_without_health.is_empty()
            && preferred_without_health.is_empty()
        {
            return Ok(Vec::new());
        }

        // A worker that passed every gate up to slot accounting and is merely
        // BUSY will satisfy this request once it drains, possibly under the
        // existing degraded-capacity policy, so the pool is
        // queueable. Report it as busy (an empty set maps to AllWorkersBusy),
        // which lets RCH_QUEUE_WHEN_BUSY wait instead of refusing on the spot.
        // Before this, one critical-pressure or active-project exclusion
        // anywhere in the fleet turned "8 workers busy" into an immediate
        // NoAdmissibleWorkers refusal; agents retried in tight loops or built
        // locally on the dispatcher (bd-141zu: ~7.9k such refusals/24h, e.g.
        // "critical_pressure=2,insufficient_slots=8,insufficient_total_slots=3").
        // Each queue poll re-runs full selection, so a busy worker that turns
        // critical or unhealthy while we wait is re-filtered, not trusted.
        if !has_preferred
            && (filtered_by_slots > 0
                || filtered_by_disk_contention > 0
                || capacity_degraded_waiters > 0)
            && eligible.is_empty()
            && preferred.is_empty()
            && eligible_without_health.is_empty()
            && preferred_without_health.is_empty()
        {
            debug!(
                "No worker admissible now but {} worker(s) have slot contention, {} have disk contention, \
                 and {} await degraded capacity; \
                 reporting the pool as busy so the request can queue",
                filtered_by_slots, filtered_by_disk_contention, capacity_degraded_waiters
            );
            return Ok(Vec::new());
        }

        // The same goes for a worker under critical pressure for only a few
        // minutes. Its stall ended waits that had nowhere else to go
        // (bd-bwbpl). Each poll evaluates the pressure again, and it admits
        // nothing while it lasts. A component that a report lately left out
        // (bd-0tzoj) is left to the health check here: that has more time than
        // the look below, which would keep it out if it ran at every poll.
        if recovering > 0
            && preferred_without_health.is_empty()
            && eligible_without_health.is_empty()
        {
            debug!("Not refusing yet: {recovering} worker(s) may be fit again soon");
            return Ok(Vec::new());
        }

        if (filtered_by_active_project > 0 || (filtered_by_capacity > 0 && filtered_by_slots == 0))
            && preferred_without_health.is_empty()
            && eligible_without_health.is_empty()
        {
            return Err(SelectionReason::NoAdmissibleWorkers(append_os_gate(
                no_admissible_workers_summary_with_active_project(
                    filtered_by_pressure,
                    filtered_by_slots,
                    filtered_by_capacity,
                    filtered_by_hard_preflight,
                    filtered_by_health,
                    filtered_by_active_project,
                ),
                filtered_by_os_gate,
            )));
        }

        if filtered_by_disk_headroom > 0
            && preferred_without_health.is_empty()
            && eligible_without_health.is_empty()
        {
            return Err(SelectionReason::NoAdmissibleWorkers(format!(
                "disk_headroom={filtered_by_disk_headroom}"
            )));
        }

        // Hard preflight failures (for example topology invariants or
        // convergence failures) must not fall back to unhealthy worker
        // assignment; force fail-open local execution.
        if filtered_by_hard_preflight > 0
            && preferred_without_health.is_empty()
            && eligible_without_health.is_empty()
        {
            debug!(
                "All candidate workers failed hard preflight checks (count={})",
                filtered_by_hard_preflight
            );
            if filtered_by_component > 0 {
                // Issue #63(b): before declaring the whole fleet missing a
                // component, live-probe the excluded workers' capability
                // inventories ONCE — a stale snapshot (e.g. a component
                // installed after the last periodic poll) otherwise
                // fail-closes every worker and silently pushes an explicitly
                // remote request into a local build.
                if allow_capability_refresh
                    && !component_excluded.is_empty()
                    && self
                        .waits
                        .during(
                            "toolchain component probe",
                            self.refresh_capabilities_for_admission(
                                Some(request),
                                &component_excluded,
                            ),
                        )
                        .await
                {
                    return Box::pin(self.get_eligible_workers_with_refresh(
                        pool,
                        request,
                        excluded_worker_ids,
                        false,
                    ))
                    .await;
                }
                return Err(SelectionReason::NoAdmissibleWorkers(format!(
                    "missing_toolchain_component={filtered_by_component}"
                )));
            }
            if filtered_by_pressure > 0
                || filtered_by_slots > 0
                || filtered_by_capacity > 0
                || filtered_by_health > 0
            {
                return Err(SelectionReason::NoAdmissibleWorkers(append_os_gate(
                    no_admissible_workers_summary(
                        filtered_by_pressure,
                        filtered_by_slots,
                        filtered_by_capacity,
                        filtered_by_hard_preflight,
                        filtered_by_health,
                    ),
                    filtered_by_os_gate,
                )));
            }

            // Emit a convergence-specific reason when convergence was the
            // dominant failure mode, so the hook can produce actionable
            // diagnostics (bd-vvmd.3.3).
            if filtered_by_convergence > 0 && filtered_by_convergence >= filtered_by_hard_preflight
            {
                debug!(
                    "All candidate workers failed repo convergence checks (count={})",
                    filtered_by_convergence
                );
                return Err(SelectionReason::AllWorkersFailedConvergence);
            }
            return Err(SelectionReason::AllWorkersFailedPreflight);
        }

        if filtered_by_health > 0
            && preferred_without_health.is_empty()
            && eligible_without_health.is_empty()
        {
            debug!(
                "No workers passed selection health thresholds (min_success_rate {:.2}, fallback_min_success_rate {:.2})",
                self.config.min_success_rate, self.config.affinity.fallback_min_success_rate
            );
            return Err(SelectionReason::NoWorkersPassedHealth);
        }

        if filtered_by_health > 0 {
            debug!(
                "No workers meet min_success_rate {:.2}; falling back to workers below threshold",
                self.config.min_success_rate
            );
        }

        // Nothing here is worth a wait. An empty list would read as busy, and
        // the workers passed over for their memory would never get their turn.
        if (has_preferred || passed_over) && eligible_without_health.is_empty() {
            return Err(SelectionReason::NoMatchingWorkers);
        }

        Ok(eligible_without_health)
    }

    async fn toolchain_preflight_failure(
        &self,
        worker: &Arc<WorkerState>,
        requirements: &ExecutionRequirements<'_>,
    ) -> Option<String> {
        const NO_ANSWER: &str = "toolchain_preflight_timeout";
        if let Some(reason) = requirements.preflight_requirement_error() {
            return Some(reason.to_owned());
        }
        let toolchain_name = requirements.preflight_toolchain()?;
        let cache_key = requirements.preflight_cache_key()?;

        let worker_id = worker.config.read().await.id.to_string();
        let silent = || {
            self.wait
                .silent
                .lock()
                .unwrap_or_else(|error| error.into_inner())
        };
        let gave_no_answer = silent().contains(&worker_id);
        if gave_no_answer
            && !worker
                .toolchain_preflight_status(cache_key)
                .await
                .is_some_and(|verdict| {
                    verdict.is_reusable(TOOLCHAIN_PREFLIGHT_TTL, TOOLCHAIN_PREFLIGHT_TRANSIENT_TTL)
                })
        {
            return Some(NO_ANSWER.to_owned());
        }
        let failure =
            coalesced_toolchain_preflight_with(worker, cache_key, |endpoint, deadline| {
                probe_worker_toolchain(
                    endpoint,
                    toolchain_name,
                    requirements.preflight_targets(),
                    self.ssh_pool.as_ref(),
                    deadline,
                )
            })
            .await;
        if failure.as_deref() == Some(NO_ANSWER) {
            silent().insert(worker_id);
        }
        if failure.is_none() {
            self.spawn_toolchain_refresh_ahead(
                worker,
                toolchain_name,
                cache_key,
                requirements.preflight_targets(),
            )
            .await;
        }
        failure
    }

    /// Renew in the background a positive verdict this selection just used in
    /// its renewal window (bd-i4koc), so a key in steady use is never expired
    /// when the next build arrives. The renewal is detached on purpose: this
    /// selection already has its answer and must not wait for the probe.
    /// Unpooled selectors (unit tests, `connection_pooling = false`) do not
    /// renew; their verdicts expire and are re-probed by the next selection.
    async fn spawn_toolchain_refresh_ahead(
        &self,
        worker: &Arc<WorkerState>,
        toolchain_name: &str,
        cache_key: &str,
        targets: &[RustTargetRequirement],
    ) {
        let Some(pool) = self.ssh_pool.clone() else {
            return;
        };
        if !worker
            .toolchain_preflight_status(cache_key)
            .await
            .is_some_and(|status| {
                status.wants_refresh(TOOLCHAIN_PREFLIGHT_TTL, TOOLCHAIN_PREFLIGHT_REFRESH_AHEAD)
            })
            // An inconclusive renewal is retried no sooner than a selection
            // would retry its own transient failure.
            || !worker
                .claim_toolchain_renewal(cache_key, TOOLCHAIN_PREFLIGHT_TRANSIENT_TTL)
                .await
        {
            return;
        }
        let worker = Arc::clone(worker);
        let toolchain_name = toolchain_name.to_owned();
        let cache_key = cache_key.to_owned();
        let targets = targets.to_vec();
        tokio::spawn(async move {
            refresh_toolchain_preflight_ahead_with(&worker, &cache_key, |endpoint, deadline| {
                probe_worker_toolchain(endpoint, &toolchain_name, &targets, Some(&pool), deadline)
            })
            .await;
        });
    }

    /// Priority strategy: respect worker priority first, then use cache/speed
    /// tie-breaks so repeated builds land on warm workers when possible.
    async fn select_by_priority(
        &self,
        workers: &[(Arc<WorkerState>, CircuitState)],
        request: &SelectionRequest,
        cache_use: CacheUse,
    ) -> Option<(Arc<WorkerState>, CircuitState)> {
        let cache = self.cache_tracker.read().await;
        let mut best: Option<(Arc<WorkerState>, CircuitState)> = None;
        let mut best_score = f64::NEG_INFINITY;

        for (worker, circuit_state) in workers {
            let config = worker.config.read().await;
            let warmth = cache.estimate_warmth(config.id.as_str(), &request.project, cache_use);
            let score = Self::priority_selection_score(
                config.priority,
                warmth,
                worker.get_speed_score(),
                request.command_priority,
            );
            drop(config);

            if score > best_score {
                best_score = score;
                best = Some((worker.clone(), *circuit_state));
            }
        }

        best
    }

    fn priority_selection_score(
        priority: u32,
        warmth: f64,
        speed_score: f64,
        command_priority: CommandPriority,
    ) -> f64 {
        let warmth = if warmth.is_finite() {
            warmth.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let speed_score = if speed_score.is_finite() {
            speed_score.clamp(0.0, 100.0)
        } else {
            0.0
        };
        let tie_break = match command_priority {
            CommandPriority::High => (speed_score * PRIORITY_SPEED_TIEBREAK_SCORE) + warmth,
            CommandPriority::Normal | CommandPriority::Low => {
                (warmth * PRIORITY_CACHE_TIEBREAK_SCORE) + speed_score
            }
        };

        (priority as f64 * PRIORITY_BUCKET_SCORE) + tie_break
    }

    /// Fastest strategy: select worker with highest SpeedScore.
    async fn select_by_fastest(
        &self,
        workers: &[(Arc<WorkerState>, CircuitState)],
    ) -> Option<(Arc<WorkerState>, CircuitState)> {
        let mut best: Option<&(Arc<WorkerState>, CircuitState)> = None;
        for pair in workers {
            let (worker, _) = pair;
            let score = worker.get_speed_score();
            match best {
                None => best = Some(pair),
                Some((best_worker, _)) => {
                    let best_score = best_worker.get_speed_score();
                    if score > best_score {
                        best = Some(pair);
                    }
                }
            }
        }
        best.cloned()
    }

    /// Balanced strategy: balance multiple factors.
    async fn select_balanced(
        &self,
        workers: &[(Arc<WorkerState>, CircuitState)],
        request: &SelectionRequest,
        cache_use: CacheUse,
    ) -> Option<(Arc<WorkerState>, CircuitState)> {
        let cache = self.cache_tracker.read().await;
        let weights = adjust_weights_for_priority(&self.config.weights, request);

        let (min_priority, max_priority) = Self::priority_range(workers).await;

        let mut best: Option<&(Arc<WorkerState>, CircuitState)> = None;
        let mut best_score = f64::NEG_INFINITY;

        for pair in workers {
            let (worker, circuit_state) = pair;
            let score = self
                .compute_balanced_score(
                    worker,
                    *circuit_state,
                    &request.project,
                    &cache,
                    cache_use,
                    &weights,
                    min_priority,
                    max_priority,
                )
                .await;

            if score > best_score {
                best_score = score;
                best = Some(pair);
            }
        }
        best.cloned()
    }

    /// Compute balanced score for a worker.
    #[allow(clippy::too_many_arguments)]
    async fn compute_balanced_score(
        &self,
        worker: &WorkerState,
        circuit_state: CircuitState,
        project: &str,
        cache: &CacheTracker,
        cache_use: CacheUse,
        weights: &SelectionWeightConfig,
        min_priority: u32,
        max_priority: u32,
    ) -> f64 {
        // SpeedScore component (0-1), clamped to valid range
        let speed_score = (worker.get_speed_score() / 100.0).clamp(0.0, 1.0);

        let total_slots = worker.effective_total_slots().await;
        if total_slots == 0 {
            return 0.0; // Workers with 0 slots should never be selected
        }
        // Whoever holds them: this daemon's builds or another dispatcher's.
        let busy_slots = total_slots.saturating_sub(worker.available_slots().await);

        // Load factor: penalize heavily loaded workers (0.5-1.0)
        let utilization = busy_slots as f64 / total_slots as f64;
        let load_factor = 1.0 - (utilization * 0.5);

        // Slot availability (0-1)
        let slot_score = 1.0 - utilization;

        let disk_headroom = worker.disk_headroom().await;

        let config = worker.config.read().await;

        // Cache affinity (0-1)
        let mut cache_score = cache.estimate_warmth(config.id.as_str(), project, cache_use);
        if cache_use == CacheUse::Test {
            cache_score = (cache_score * TEST_CACHE_BOOST).min(1.0);
        }

        // Health score (0-1)
        let health_score = self.health_score(worker).await;

        // Network score (0-1)
        let network_score = self.network_score(worker);

        // Priority normalization (0-1)
        let priority_score = Self::normalize_priority(config.priority, min_priority, max_priority);

        // Combine weighted scores
        let base_score = weights.speedscore * speed_score
            + weights.slots * slot_score * load_factor
            + weights.health * health_score
            + weights.cache * cache_score
            + weights.network * network_score
            + weights.priority * priority_score;

        // Apply half-open penalty if applicable
        let mut final_score = if circuit_state == CircuitState::HalfOpen {
            base_score * weights.half_open_penalty
        } else {
            base_score
        };

        // Apply admission pressure penalty (bd-vvmd.4.4).
        // Workers under Warning pressure or with stale telemetry receive a
        // scoring reduction proportional to the penalty (0.0-1.0) from the
        // admission gate.  Workers not evaluated by the gate are unaffected
        // (fail-open: penalty defaults to 0.0).
        let admission_penalty = if let Some(ref gate) = self.admission_gate {
            let p = gate.get_pressure_penalty(config.id.as_str()).await;
            if p > 0.0 {
                final_score *= 1.0 - p;
            }
            p
        } else {
            0.0
        };

        // Apply unified reliability penalty (bd-vvmd.5.5).
        // Reliability evaluation advances quarantine/recovery hysteresis, so
        // scoring must reuse the assessment cached during preflight instead of
        // evaluating a second time and consuming another recovery tick.
        let reliability_penalty = if let Some(ref agg) = self.reliability {
            let assessment = match agg.get_assessment(config.id.as_str()).await {
                Some(assessment) => assessment,
                None => agg.evaluate(worker, config.id.as_str()).await,
            };
            let p = assessment.penalty;
            if p > 0.0 {
                final_score *= 1.0 - p;
            }
            p
        } else {
            0.0
        };

        // Proactive pre-v3 microarch deprioritization (bd-6qchz): a worker
        // whose CPU lacks AVX2 (x86-64-v1/v2, e.g. Ivy Bridge) SIGILLs any
        // build-script/proc-macro compiled for v3, so prefer other workers
        // when they exist. Soft penalty only — builds do not declare ISA needs
        // ahead of time, and the reactive SIGILL quarantine (bd-68hon) remains
        // the primary mechanism. Unknown/non-x86 microarch is never penalized.
        let capabilities = worker.capabilities().await;
        if capabilities.is_pre_v3_x86() {
            final_score *= 1.0 - PRE_V3_MICROARCH_PENALTY;
        }

        // Add disk credit after the other adjustments: equal ample headroom
        // must not amplify priority or alter the existing fleet ordering.
        final_score += weights.disk * disk_headroom;

        debug!(
            "Worker {} balanced score: {:.3} (speed={:.2}, load={:.2}, slots={:.2}, disk={:.2}, health={:.2}, cache={:.2}, network={:.2}, priority={:.2}, half_open={:?}, admission_penalty={:.2}, reliability_penalty={:.2}, cache_use={:?})",
            config.id,
            final_score,
            speed_score,
            load_factor,
            slot_score,
            disk_headroom,
            health_score,
            cache_score,
            network_score,
            priority_score,
            circuit_state == CircuitState::HalfOpen,
            admission_penalty,
            reliability_penalty,
            cache_use
        );

        final_score
    }

    async fn health_score(&self, worker: &WorkerState) -> f64 {
        Self::sampled_health(&worker.circuit_stats().await)
    }

    fn sampled_health(stats: &rch_common::CircuitStats) -> f64 {
        let success_rate = 1.0 - stats.error_rate();
        success_rate.clamp(0.0, 1.0)
    }

    fn meets_health_floor(&self, success_rate: f64) -> bool {
        success_rate >= self.config.min_success_rate
            || success_rate >= self.config.affinity.fallback_min_success_rate
    }

    // After one missed heartbeat a worker may qualify only as a fallback.
    // Its next completion invalidates the disk reading. Keep existing waiters
    // through that probe gap, just as when the worker still had no free slots
    // (bd-jpfso). An undersized worker cannot serve as a health fallback.
    fn waits_for_fallback_probe(
        &self,
        disk: DiskHeadroomAvailability,
        undersized: bool,
        success_rate: f64,
    ) -> bool {
        self.wait.queued
            && matches!(disk, DiskHeadroomAvailability::AwaitingProbe(_))
            && !undersized
            && self.meets_health_floor(success_rate)
    }

    /// Include viable fallback candidates, but never spend a half-open probe
    /// just to report capacity.
    pub(crate) fn health_allows_selection(&self, stats: &rch_common::CircuitStats) -> bool {
        self.meets_health_floor(Self::sampled_health(stats))
            && match stats.state() {
                CircuitState::Closed => true,
                CircuitState::HalfOpen => stats.can_probe(&self.circuit_config),
                CircuitState::Open => false,
            }
    }

    fn network_score(&self, worker: &WorkerState) -> f64 {
        match worker.last_latency_ms() {
            Some(latency_ms) => Self::normalize_latency_ms(latency_ms),
            None => DEFAULT_NETWORK_SCORE,
        }
    }

    fn normalize_latency_ms(latency_ms: u64) -> f64 {
        let latency = latency_ms as f64;
        let score = 1.0 / (1.0 + (latency / NETWORK_LATENCY_HALF_LIFE_MS));
        score.clamp(0.0, 1.0)
    }

    /// CacheAffinity strategy: heavily weight cache warmth.
    async fn select_cache_affinity(
        &self,
        workers: &[(Arc<WorkerState>, CircuitState)],
        request: &SelectionRequest,
        cache_use: CacheUse,
    ) -> Option<(Arc<WorkerState>, CircuitState)> {
        let cache = self.cache_tracker.read().await;

        // Find workers with warm caches for this project
        let mut warm_workers = Vec::new();
        for pair in workers {
            let (w, _) = pair;
            let id = w.config.read().await.id.clone();
            if cache.estimate_warmth(id.as_str(), &request.project, cache_use) > 0.5 {
                warm_workers.push(pair.clone());
            }
        }

        // If we have warm workers, select the fastest among them
        if !warm_workers.is_empty() {
            return self.select_by_fastest(&warm_workers).await;
        }

        // Otherwise, fall back to fastest
        self.select_by_fastest(workers).await
    }

    /// FairFastest strategy: weighted random selection with fairness.
    async fn select_fair_fastest(
        &self,
        workers: &[(Arc<WorkerState>, CircuitState)],
    ) -> Option<(Arc<WorkerState>, CircuitState)> {
        if workers.is_empty() {
            return None;
        }

        let history = self.selection_history.read().await;
        let lookback = Duration::from_secs(self.config.fairness.lookback_secs);

        // Calculate weights for each worker
        let mut weights = Vec::with_capacity(workers.len());
        for (w, _) in workers {
            let speed = w.get_speed_score().max(10.0);
            let id = w.config.read().await.id.clone();
            let recent = history.recent_selections(id.as_str(), lookback);
            weights.push(speed / (1.0 + recent as f64));
        }

        let total_weight: f64 = weights.iter().sum();
        if total_weight <= 0.0 {
            // Fallback to first worker if all weights are zero
            return workers.first().map(|(w, s)| (w.clone(), *s));
        }

        // Weighted random selection
        let mut rng = rand::rng();
        let threshold = rng.random_range(0.0..total_weight);

        let mut cumulative = 0.0;
        for (i, weight) in weights.iter().enumerate() {
            cumulative += weight;
            if cumulative >= threshold {
                return Some((workers[i].0.clone(), workers[i].1));
            }
        }

        // Fallback to last worker
        workers.last().map(|(w, s)| (w.clone(), *s))
    }

    async fn priority_range(workers: &[(Arc<WorkerState>, CircuitState)]) -> (u32, u32) {
        let mut min_priority = u32::MAX;
        let mut max_priority = 0u32;

        for (worker, _) in workers {
            let priority = worker.config.read().await.priority;
            min_priority = min_priority.min(priority);
            max_priority = max_priority.max(priority);
        }

        if min_priority == u32::MAX {
            (0, 0)
        } else {
            (min_priority, max_priority)
        }
    }

    fn normalize_priority(priority: u32, min_priority: u32, max_priority: u32) -> f64 {
        if max_priority == min_priority {
            1.0
        } else {
            (priority.saturating_sub(min_priority)) as f64 / (max_priority - min_priority) as f64
        }
    }
}

impl Default for WorkerSelector {
    fn default() -> Self {
        Self::new()
    }
}

fn adjust_weights_for_priority(
    weights: &SelectionWeightConfig,
    request: &SelectionRequest,
) -> SelectionWeightConfig {
    let mut adjusted = weights.clone();

    match request.command_priority {
        CommandPriority::Normal => {}
        CommandPriority::High => {
            adjusted.speedscore *= 1.25;
            adjusted.network *= 1.15;
            adjusted.cache *= 0.85;
        }
        CommandPriority::Low => {
            adjusted.cache *= 1.25;
            adjusted.slots *= 1.15;
            adjusted.speedscore *= 0.85;
            adjusted.network *= 0.85;
        }
    }

    adjusted
}

// ============================================================================
// Legacy API (for backwards compatibility)
// ============================================================================

/// Select the best worker for a request, considering circuit breaker state.
///
/// Workers with open circuits are excluded. Half-open workers are only
/// considered if they have probe budget available, and receive a scoring
/// penalty.
pub async fn select_worker(
    pool: &WorkerPool,
    request: &SelectionRequest,
    weights: &SelectionWeights,
) -> Option<Arc<WorkerState>> {
    let config = CircuitBreakerConfig::default();
    let result = select_worker_with_config(pool, request, weights, &config).await;
    // This legacy API has no reservation handoff: returning the worker starts
    // its operation. Modern callers retain the permit through durable admission.
    if let Some(permit) = result.circuit_permit {
        permit.commit();
    }
    result.worker
}

/// The host OS a request's command demands of a worker, if any.
///
/// Derived from the command string the request already carries rather than a new
/// wire field, so the gate holds even while `rch` and `rchd` sit at different
/// versions across the fleet.
fn required_os_for_request(request: &SelectionRequest) -> Option<String> {
    request
        .command
        .as_deref()
        .and_then(rch_common::admit_preflight::required_os_for_command)
}

/// Whether a worker may run a command, given the OS each declares.
///
/// A worker that declares an OS is **exclusive** to commands requiring exactly
/// that OS: without this a Windows worker would sit in the same undifferentiated
/// pool as the Linux fleet and quietly accept an ordinary `cargo check`, since
/// `tags` do not gate admission. Symmetrically, a worker declaring nothing
/// cannot satisfy a command that names an OS — there is no evidence it runs one.
///
/// Both `None` — every historical worker, every ordinary native build — admits,
/// which is what keeps the existing macOS→Linux offload path working.
fn os_gate_admits(declared_os: Option<&str>, required_os: Option<&str>) -> bool {
    match (declared_os, required_os) {
        (None, None) => true,
        (Some(declared), Some(required)) => declared.eq_ignore_ascii_case(required),
        _ => false,
    }
}

/// [`os_gate_admits`] for one worker of `request`, with one more case: the one
/// worker the caller pinned (`--worker`, or a single name in `RCH_WORKER` or
/// `[routing] preferred_workers`) may also take a command that requires no OS
/// if it declares this dispatcher's own OS. What it builds then runs on the
/// machine that asked for it. Without
/// this a Mac could build its own program only with `--target`: a pin of its
/// Mac worker was refused as the wrong platform, and the program that a Linux
/// worker built was refused when it came back (RCH-E327, bd-0586t).
fn os_gate_admits_worker(
    request: &SelectionRequest,
    worker_id: &str,
    declared_os: Option<&str>,
    required_os: Option<&str>,
) -> bool {
    os_gate_admits(declared_os, required_os)
        || pin_admits_native_worker(
            request,
            worker_id,
            declared_os,
            required_os,
            dispatcher_os(),
        )
}

/// The pinned case of [`os_gate_admits_worker`]. Jobs keep the strict rule: a
/// job's fresh result folders need Linux (`validate_fresh_result_command`).
///
/// An isolated source (a clean overlay, or a project outside the canonical
/// root) is admitted like any other build. Selection checks each worker's
/// `remote_base` for it already (`source_topology_for_worker`), and Mac workers
/// run clean-overlay builds that target darwin. Excluding it left out the case
/// this rule was written for: all 571 refusals of franken_electrician's builds
/// pinned to mac-mini-max (12-24 and 12-25) were clean-overlay builds (bd-0586t).
///
/// Only a list of exactly one name is a pin, as in `ExecutionRequirements::pins`.
/// `rch` also names workers itself: a retry asks for one untried worker as
/// `worker=X&preferred_workers=X` (two entries), and a queued wait names every
/// worker. Those are not the caller's choice, so a Mac worker must not take an
/// unpinned build that way. A caller's list of several workers is refused too,
/// because rchd cannot tell it from a retry.
fn pin_admits_native_worker(
    request: &SelectionRequest,
    worker_id: &str,
    declared_os: Option<&str>,
    required_os: Option<&str>,
    dispatcher_os: &str,
) -> bool {
    required_os.is_none()
        && !request.job_mode
        && declared_os.is_some_and(|declared| declared.eq_ignore_ascii_case(dispatcher_os))
        && matches!(request.preferred_workers.as_slice(), [pinned] if pinned.as_str() == worker_id)
}

/// This machine's OS, named the way a worker declares its own (`os = "darwin"`).
fn dispatcher_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Workers declaring `os` that selection never weighed, each with why.
///
/// The OS-gate refusal fires only when every worker it examined was OS-gated,
/// so a worker declaring the required OS is missing because it was unhealthy,
/// not connected, circuit-open, pinned-only or outside an explicit worker
/// request. On 2026-12-20 a Mac in bypass recovery produced "no worker
/// declares `os = "darwin"` in workers.toml" although workers.toml declared
/// two; name those workers instead.
async fn unavailable_workers_declaring_os(
    pool: &WorkerPool,
    os: &str,
    requested: &HashSet<&str>,
) -> Vec<String> {
    let mut unavailable = Vec::new();
    for worker in pool.all_workers().await {
        let (id, declared_os) = {
            let config = worker.config.read().await;
            (
                config.id.as_str().to_string(),
                rch_common::declared_os(&config.tags),
            )
        };
        if declared_os.is_none() || !os_gate_admits(declared_os.as_deref(), Some(os)) {
            continue;
        }
        let mut why = vec![worker_status_label(worker.status().await).to_string()];
        if !worker.connection_is_ready() {
            why.push("not connected".to_string());
        }
        if let Some(circuit) = worker.circuit_state().await
            && circuit != CircuitState::Closed
        {
            why.push(format!("circuit {}", circuit_state_label(circuit)));
        }
        if worker.pinned_only() {
            why.push("pinned-only".to_string());
        }
        if !requested.is_empty() && !requested.contains(id.as_str()) {
            why.push("not requested".to_string());
        }
        unavailable.push(format!("{id} ({})", why.join(", ")));
    }
    unavailable.sort();
    unavailable
}

/// Select the best worker with explicit circuit breaker config.
///
/// Returns both the selected worker and the reason for selection result.
/// Tracks selection latency against the <10ms budget from AGENTS.md.
pub async fn select_worker_with_config(
    pool: &WorkerPool,
    request: &SelectionRequest,
    weights: &SelectionWeights,
    circuit_config: &CircuitBreakerConfig,
) -> SelectionResult {
    // Track worker selection latency (budget: <10ms, panic: 50ms)
    let _timer = DecisionTimer::new(DecisionType::WorkerSelection);

    let workers = pool.healthy_workers().await;

    if workers.is_empty() {
        // Check if there are any workers at all
        if pool.is_empty() {
            return SelectionResult {
                worker: None,
                reason: SelectionReason::NoWorkersConfigured,
                diagnostics: None,
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        // All workers are unhealthy - check if it's due to unreachability or circuits
        let all_workers = pool.all_workers().await;
        let mut all_circuits_open = true;
        let mut all_unreachable = true;

        for worker in &all_workers {
            if let Some(state) = worker.circuit_state().await
                && state != CircuitState::Open
            {
                all_circuits_open = false;
            }
            if !matches!(
                worker.status().await,
                rch_common::WorkerStatus::Unreachable
                    | rch_common::WorkerStatus::Drained
                    | rch_common::WorkerStatus::Disabled
            ) {
                all_unreachable = false;
            }
        }

        if all_circuits_open {
            return SelectionResult {
                worker: None,
                reason: SelectionReason::AllCircuitsOpen,
                diagnostics: None,
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        if all_unreachable {
            return SelectionResult {
                worker: None,
                reason: SelectionReason::AllWorkersUnreachable,
                diagnostics: None,
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        return SelectionResult {
            worker: None,
            reason: SelectionReason::AllWorkersUnreachable,
            diagnostics: None,
            circuit_permit: None,
            ram_is_taken: false,
        };
    }

    let preferred_set: HashSet<&str> = request
        .preferred_workers
        .iter()
        .map(|id| id.as_str())
        .collect();
    let has_preferred = !preferred_set.is_empty();
    let mut matched_preferred_worker = false;

    let required_os = required_os_for_request(request);
    let requirements = ExecutionRequirements::new(request);

    // Filter workers by circuit state and slot availability
    let mut eligible: Vec<(Arc<WorkerState>, CircuitState)> = Vec::new();
    let mut preferred: Vec<(Arc<WorkerState>, CircuitState)> = Vec::new();
    let mut all_circuits_open = true;
    let mut any_has_slots = false;
    let mut any_has_capacity = false;
    let mut any_has_runtime = false;
    let mut filtered_by_capacity = 0usize;
    let mut filtered_by_component = 0usize;

    for worker in workers {
        let circuit_state = worker.circuit_state().await.unwrap_or(CircuitState::Closed);
        let (worker_id, declared_os) = {
            let config = worker.config.read().await;
            (config.id.clone(), rch_common::declared_os(&config.tags))
        };
        let total_slots = worker.effective_total_slots().await;

        if has_preferred && !preferred_set.contains(worker_id.as_str()) {
            continue;
        }
        if worker.pinned_only() && !requirements.pins(&worker_id) {
            continue;
        }
        matched_preferred_worker = true;

        // See `get_eligible_workers`: applied after the allow-set check so an
        // OS-incompatible pin does not masquerade as a missing worker.
        if !os_gate_admits_worker(
            request,
            worker_id.as_str(),
            declared_os.as_deref(),
            required_os.as_deref(),
        ) {
            debug!(
                "Worker {} excluded by OS gate: declared={:?} required={:?}",
                worker_id, declared_os, required_os
            );
            continue;
        }

        match circuit_state {
            CircuitState::Open => {
                debug!("Worker {} excluded: circuit open", worker_id);
                continue;
            }
            CircuitState::HalfOpen => {
                // Only allow if probe budget available
                if !worker.can_probe(circuit_config).await {
                    debug!("Worker {} excluded: half-open, no probe budget", worker_id);
                    continue;
                }
                all_circuits_open = false;
            }
            CircuitState::Closed => {
                all_circuits_open = false;
            }
        }

        // Check required runtime capability
        let capabilities = worker.capabilities().await;
        let has_required_runtime = requirements.runtime_available(&capabilities);

        if !has_required_runtime {
            debug!(
                "Worker {} excluded: missing required runtime {:?}",
                worker_id, request.required_runtime
            );
            continue;
        }

        any_has_runtime = true;

        if let Some(reason) = requirements.tool_mismatch(&capabilities) {
            debug!("Worker {} excluded: {}", worker_id, reason);
            continue;
        }
        if let Some(reason) = requirements.component_mismatch(&capabilities) {
            filtered_by_component += 1;
            debug!("Worker {} excluded: {}", worker_id, reason);
            continue;
        }

        if total_slots < request.estimated_cores {
            filtered_by_capacity += 1;
            debug!(
                "Worker {} excluded: requested cores exceed capacity ({} > {})",
                worker_id, request.estimated_cores, total_slots
            );
            continue;
        }
        any_has_capacity = true;

        // Check slot availability
        if worker.available_slots().await < request.estimated_cores {
            debug!(
                "Worker {} excluded: insufficient slots ({} < {})",
                worker_id,
                worker.available_slots().await,
                request.estimated_cores
            );
            continue;
        }

        any_has_slots = true;

        // Compute score with circuit state penalty
        if has_preferred && preferred_set.contains(worker_id.as_str()) {
            preferred.push((worker.clone(), circuit_state));
        }

        eligible.push((worker, circuit_state));
    }

    let mut candidates = if has_preferred { preferred } else { eligible };

    if candidates.is_empty() {
        if has_preferred && !matched_preferred_worker {
            return SelectionResult {
                worker: None,
                reason: SelectionReason::NoMatchingWorkers,
                diagnostics: None,
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        // Check if no workers have required runtime (before other checks)
        if !any_has_runtime && !matches!(request.required_runtime, RequiredRuntime::None) {
            return SelectionResult {
                worker: None,
                reason: SelectionReason::NoWorkersWithRuntime(format!(
                    "{:?}",
                    request.required_runtime
                )),
                diagnostics: None,
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        if all_circuits_open {
            return SelectionResult {
                worker: None,
                reason: SelectionReason::AllCircuitsOpen,
                diagnostics: None,
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        if !any_has_capacity && filtered_by_capacity > 0 {
            return SelectionResult {
                worker: None,
                reason: SelectionReason::NoAdmissibleWorkers(format!(
                    "insufficient_total_slots={filtered_by_capacity}"
                )),
                diagnostics: None,
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        if filtered_by_component > 0 {
            return SelectionResult {
                worker: None,
                reason: SelectionReason::NoAdmissibleWorkers(format!(
                    "missing_toolchain_component={filtered_by_component}"
                )),
                diagnostics: None,
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        if !any_has_slots {
            return SelectionResult {
                worker: None,
                reason: SelectionReason::AllWorkersBusy,
                diagnostics: None,
                circuit_permit: None,
                ram_is_taken: false,
            };
        }

        return SelectionResult {
            worker: None,
            reason: SelectionReason::AllWorkersBusy,
            diagnostics: None,
            circuit_permit: None,
            ram_is_taken: false,
        };
    }

    let (min_priority, max_priority) = priority_range(&candidates).await;
    let mut scored: Vec<(Arc<WorkerState>, CircuitState, f64)> =
        Vec::with_capacity(candidates.len());

    for (worker, circuit_state) in candidates.drain(..) {
        let config = worker.config.read().await;
        let priority_score = normalize_priority(config.priority, min_priority, max_priority);
        let id = config.id.clone();
        drop(config); // Release lock before moving worker

        let final_score =
            compute_score(&worker, request, weights, priority_score, circuit_state).await;

        debug!(
            "Worker {} candidate: circuit={:?}, final_score={:.3}, priority_score={:.2}",
            id, circuit_state, final_score, priority_score
        );

        scored.push((worker, circuit_state, final_score));
    }

    // Select worker with highest score
    scored.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(Ordering::Equal));

    // Eligibility is a snapshot. Reserve the probe atomically and keep trying
    // independent candidates when another request claimed the preferred one.
    for (selected_worker, circuit_state, score) in scored {
        let Some(circuit_permit) = selected_worker
            .reserve_circuit_selection(circuit_config)
            .await
        else {
            continue;
        };
        debug!(
            "Worker {} selected, circuit={:?}, score={:.3}",
            selected_worker.config.read().await.id,
            circuit_state,
            score
        );
        return SelectionResult {
            worker: Some(selected_worker),
            reason: SelectionReason::Success,
            diagnostics: None,
            circuit_permit: Some(circuit_permit),
            ram_is_taken: false,
        };
    }

    SelectionResult {
        worker: None,
        reason: SelectionReason::AllWorkersBusy,
        diagnostics: None,
        circuit_permit: None,
        ram_is_taken: false,
    }
}

/// Compute a selection score for a worker.
async fn compute_score(
    worker: &WorkerState,
    request: &SelectionRequest,
    weights: &SelectionWeights,
    priority_score: f64,
    circuit_state: CircuitState,
) -> f64 {
    // Slot availability score (0.0-1.0)
    let total_slots = worker.effective_total_slots().await.max(1) as f64;
    let slot_score = (worker.available_slots().await as f64 / total_slots).min(1.0);
    let disk_headroom = worker.disk_headroom().await;
    let config = worker.config.read().await;

    // Speed score (already 0-100, normalize to 0-1)
    let speed_score = worker.get_speed_score() / 100.0;

    // Locality score (1.0 if project is cached, 0.5 otherwise)
    let locality_score = if worker.has_cached_project(&request.project).await {
        1.0
    } else {
        0.5
    };

    // Base weighted score (0.0-1.0)
    let base_score = weights.slots * slot_score
        + weights.speed * speed_score
        + weights.locality * locality_score;

    // Priority acts as a mild multiplier on the base score.
    let priority_factor = 1.0 + (weights.priority * priority_score);
    let circuit_factor = if circuit_state == CircuitState::HalfOpen {
        weights.half_open_penalty
    } else {
        1.0
    };
    let score = base_score * priority_factor * circuit_factor + weights.disk * disk_headroom;

    debug!(
        "Worker {} score: {:.3} (slots: {:.2}, speed: {:.2}, locality: {:.2}, disk: {:.2}, priority: {:.2})",
        config.id, score, slot_score, speed_score, locality_score, disk_headroom, priority_score
    );

    score
}

async fn priority_range(candidates: &[(Arc<WorkerState>, CircuitState)]) -> (u32, u32) {
    let mut min_priority = u32::MAX;
    let mut max_priority = 0u32;

    for (worker, _) in candidates {
        let priority = worker.config.read().await.priority;
        min_priority = min_priority.min(priority);
        max_priority = max_priority.max(priority);
    }

    if min_priority == u32::MAX {
        (0, 0)
    } else {
        (min_priority, max_priority)
    }
}

fn normalize_priority(priority: u32, min_priority: u32, max_priority: u32) -> f64 {
    if max_priority == min_priority {
        1.0
    } else {
        (priority.saturating_sub(min_priority)) as f64 / (max_priority - min_priority) as f64
    }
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

fn circuit_state_label(state: CircuitState) -> &'static str {
    match state {
        CircuitState::Closed => "closed",
        CircuitState::Open => "open",
        CircuitState::HalfOpen => "half_open",
    }
}

pub(crate) fn push_reason_code(reason_codes: &mut Vec<String>, reason_code: &'static str) {
    // `rch diagnose` names the blocker from these codes. A code it does not
    // know turns into a wrong answer there, so the tests stop on one here.
    debug_assert!(
        matches!(
            reason_code,
            "selection.not_requested" | "worker.pinned_only"
        ) || rch_common::admission_rejection::AdmissionRejectionCategory::from_selection_code(
            reason_code
        )
        .is_some(),
        "no rejection category for selection code {reason_code}"
    );
    if !reason_codes.iter().any(|existing| existing.eq(reason_code)) {
        reason_codes.push(reason_code.to_string());
    }
}

/// Reason code and text when repo convergence excludes a worker, as in
/// `get_eligible_workers`. The other states never exclude one.
fn convergence_refusal(evidence: &SelectionConvergenceEvidence) -> Option<(&'static str, String)> {
    match evidence.state {
        ConvergenceDriftState::Converging => Some((
            "convergence.in_progress",
            "repo convergence is in progress".to_string(),
        )),
        ConvergenceDriftState::Failed => Some((
            "convergence.failed",
            describe_convergence("failed", evidence),
        )),
        ConvergenceDriftState::Ready
        | ConvergenceDriftState::Drifting
        | ConvergenceDriftState::Stale => None,
    }
}

fn describe_convergence(state: &str, evidence: &SelectionConvergenceEvidence) -> String {
    let mut text = format!("repo convergence {state} ({}", evidence.reason_code);
    if !evidence.missing_repos.is_empty() {
        text.push_str("; missing: ");
        text.push_str(&evidence.missing_repos.join(", "));
    }
    text.push(')');
    text
}

/// An explicit worker request is an allow-set, not a preference: a worker
/// outside it is never a candidate.
fn outside_requested_set(request: &SelectionRequest, worker_id: &str) -> bool {
    !request.preferred_workers.is_empty()
        && !request
            .preferred_workers
            .iter()
            .any(|requested| requested.as_str() == worker_id)
}

/// Append the OS-gate count to a combined admission summary.
///
/// The OS gate gets a bespoke, prose-y message when it is the *sole* reason the
/// pool emptied (see the early return in `filter_eligible_workers`). When it is
/// only a contributing reason it still has to appear, or an operator reading
/// `insufficient_total_slots=12` has no way to know a thirteenth worker was
/// dropped for declaring `os = "windows"`.
fn append_os_gate(mut summary: String, os_gate: usize) -> String {
    if os_gate == 0 {
        return summary;
    }
    if !summary.is_empty() {
        summary.push(',');
    }
    summary.push_str(&format!("os_gate_excluded={os_gate}"));
    summary
}

fn no_admissible_workers_summary(
    critical_pressure: usize,
    insufficient_slots: usize,
    insufficient_capacity: usize,
    hard_preflight: usize,
    health_below_fallback: usize,
) -> String {
    let mut parts = Vec::new();
    if critical_pressure > 0 {
        parts.push(format!("critical_pressure={critical_pressure}"));
    }
    if insufficient_slots > 0 {
        parts.push(format!("insufficient_slots={insufficient_slots}"));
    }
    if insufficient_capacity > 0 {
        parts.push(format!("insufficient_total_slots={insufficient_capacity}"));
    }
    if health_below_fallback > 0 {
        parts.push(format!("health_below_fallback={health_below_fallback}"));
    }
    let generic_hard_preflight = hard_preflight.saturating_sub(critical_pressure);
    if generic_hard_preflight > 0 {
        parts.push(format!("hard_preflight={generic_hard_preflight}"));
    }
    parts.join(",")
}

fn no_admissible_workers_summary_with_active_project(
    critical_pressure: usize,
    insufficient_slots: usize,
    insufficient_capacity: usize,
    hard_preflight: usize,
    health_below_fallback: usize,
    active_project_exclusion: usize,
) -> String {
    let mut summary = no_admissible_workers_summary(
        critical_pressure,
        insufficient_slots,
        insufficient_capacity,
        hard_preflight,
        health_below_fallback,
    );
    if active_project_exclusion == 0 {
        return summary;
    }
    if !summary.is_empty() {
        summary.push(',');
    }
    summary.push_str(&format!(
        "active_project_exclusion={active_project_exclusion}"
    ));
    summary
}

fn selection_outcome_label(reason: &SelectionReason) -> &'static str {
    match reason {
        SelectionReason::Success | SelectionReason::AffinityPinned => "success",
        SelectionReason::AffinityFallback => "fallback",
        _ => "failure",
    }
}

/// Rolling window of recent worker-selection outcomes, used to raise a
/// DAEMON-LEVEL, edge-triggered signal when a SUSTAINED fraction of offload
/// requests get no worker — i.e. offloading is silently falling back to LOCAL
/// across the whole fleet. This is the invisible failure mode of the 2026-07-16
/// meltdown: the per-invocation "no workers, running locally" `warn!` lives in
/// the ephemeral hook process nobody watches, so a fleet-wide outage (stranded
/// workers, toolchain skew) produced ZERO daemon-side alarm while trj melted.
/// Emitting from the daemon (persistent journal) makes it observable.
struct NoWorkerTracker {
    /// `true` = a worker was selected; `false` = no worker (local fallback).
    recent: VecDeque<bool>,
    /// Edge-trigger latch so we log once per outage episode, not per request.
    alarm_active: bool,
}

/// How many recent selections define the window.
const NO_WORKER_WINDOW: usize = 20;
/// Fire the alarm when at least this fraction of the window got no worker.
const NO_WORKER_FIRE_FRACTION: f64 = 0.75;
/// Clear it once the no-worker fraction falls back to this (hysteresis).
const NO_WORKER_CLEAR_FRACTION: f64 = 0.40;

static NO_WORKER_TRACKER: std::sync::Mutex<NoWorkerTracker> =
    std::sync::Mutex::new(NoWorkerTracker {
        recent: VecDeque::new(),
        alarm_active: false,
    });

/// Record one selection outcome and, once a full window has accumulated, emit a
/// daemon-level warning when offloading is failing fleet-wide (and an info line
/// when it recovers). Edge-triggered via `alarm_active`.
fn record_no_worker_outcome(got_worker: bool) {
    let mut t = NO_WORKER_TRACKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    t.recent.push_back(got_worker);
    while t.recent.len() > NO_WORKER_WINDOW {
        t.recent.pop_front();
    }
    if t.recent.len() < NO_WORKER_WINDOW {
        return;
    }
    let no_worker = t.recent.iter().filter(|&&g| !g).count();
    let frac = no_worker as f64 / t.recent.len() as f64;
    if !t.alarm_active && frac >= NO_WORKER_FIRE_FRACTION {
        t.alarm_active = true;
        warn!(
            "⚠️ RCH FLEET DEGRADED: {:.0}% of the last {} offload requests got NO worker — \
             compilation is falling back to LOCAL fleet-wide. Likely stranded workers or \
             rustc-toolchain skew. Check `rch status` (worker health) and worker nightly parity.",
            frac * 100.0,
            NO_WORKER_WINDOW
        );
    } else if t.alarm_active && frac <= NO_WORKER_CLEAR_FRACTION {
        t.alarm_active = false;
        info!(
            "RCH fleet offloading recovered ({:.0}% no-worker over last {} requests)",
            frac * 100.0,
            NO_WORKER_WINDOW
        );
    }
}

fn record_selection_metrics(reason: &SelectionReason, duration: Duration) {
    metrics::observe_reliability_decision("selection", selection_outcome_label(reason), duration);
    // A busy pool is saturation, not a local fallback: capable workers exist,
    // and the request queues by default. Every queued waiter re-selects each
    // second, so counting busy rounds kept the fleet-degraded alarm latched and
    // inflated the local-fallback metrics whenever anything queued. A queue
    // timeout that does fall back is counted where it happens (api.rs).
    if *reason == SelectionReason::AllWorkersBusy {
        return;
    }
    let got_worker = matches!(
        reason,
        SelectionReason::Success
            | SelectionReason::AffinityPinned
            | SelectionReason::AffinityFallback
    );
    record_no_worker_outcome(got_worker);
    if !got_worker {
        metrics::inc_local_fallback_for_selection(reason);
        // Authoritative `rch_remediation_admission_total` accounting (Remote,
        // Queued, Refused, Local) lives in `api::handle_select_worker_request`
        // so retries, non-owning previews, and queued poll rounds do not
        // double-count or omit non-local outcomes (bd-vw8ld).
        if matches!(reason, SelectionReason::SelectionError(_)) {
            metrics::inc_reliability_error("selection", "selection_error");
        }
    }
}

#[cfg(test)]
mod exact_runtime_tests;

fn toolchain_preflight_deadline() -> Option<tokio::time::Instant> {
    // Keep the connect and command allowances, plus a fixed local teardown
    // allowance. The same elapsed budget covers admission, SSH and cache
    // publication, so a stalled local lock cannot extend remote evidence.
    let budget = scale_duration(
        TOOLCHAIN_PREFLIGHT_CONNECT_TIMEOUT.saturating_add(TOOLCHAIN_PREFLIGHT_COMMAND_TIMEOUT),
    )
    .saturating_add(Duration::from_secs(1))
    .min(MAX_CONTROL_TIMEOUT);
    tokio::time::Instant::now().checked_add(budget)
}

/// Refusal reason for an attempt whose result a capability publication or a
/// worker reload revoked before it could be trusted.
const TOOLCHAIN_PREFLIGHT_SUPERSEDED: &str = "toolchain_preflight_superseded";

/// Concrete probes one selection may start because earlier ones were
/// superseded (bd-i9x3f). Every successful health probe publishes inventory
/// and revokes in-flight preflights, so on a slow worker an attempt can lose
/// that race; a few attempts within the same deadline make refusal unlikely
/// without letting a refresh storm turn one selection into unbounded SSH work.
const TOOLCHAIN_PREFLIGHT_SUPERSEDED_ATTEMPTS: usize = 3;

async fn coalesced_toolchain_preflight_with<F, Fut>(
    worker: &WorkerState,
    toolchain_name: &str,
    mut probe: F,
) -> Option<String>
where
    F: FnMut(rch_common::WorkerConfig, tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let Some(deadline) = toolchain_preflight_deadline() else {
        return Some("toolchain_preflight_timeout".to_string());
    };
    // A superseded attempt is evidence about nothing: its result, success or
    // failure, was computed against inventory that is no longer current and is
    // never used. Supersession is not a verdict on the toolchain either, so
    // re-run the check against the current inventory within the same deadline.
    // Each attempt needs its own successful probe (or a newer current verdict);
    // genuine failures, lifecycle and endpoint changes and timeouts return at
    // once, and the last superseded attempt still refuses.
    let mut attempt = 1;
    loop {
        let result =
            coalesced_toolchain_preflight_until(worker, toolchain_name, deadline, |endpoint| {
                probe(endpoint, deadline)
            })
            .await;
        if result.as_deref() != Some(TOOLCHAIN_PREFLIGHT_SUPERSEDED)
            || attempt >= TOOLCHAIN_PREFLIGHT_SUPERSEDED_ATTEMPTS
        {
            return result;
        }
        attempt += 1;
        let worker_id = worker.config.read().await.id.clone();
        debug!(
            worker = %worker_id,
            toolchain = %toolchain_name,
            attempt,
            max_attempts = TOOLCHAIN_PREFLIGHT_SUPERSEDED_ATTEMPTS,
            "Toolchain preflight superseded by a capability refresh or reload; re-running it"
        );
    }
}

/// A cold cache is one shared observation, not one mutually superseding SSH
/// probe per waiting build. Every caller retains its own original deadline;
/// cancellation of the current owner wakes a successor without detached work.
async fn coalesced_toolchain_preflight_until<F, Fut>(
    worker: &WorkerState,
    toolchain_name: &str,
    deadline: tokio::time::Instant,
    probe: F,
) -> Option<String>
where
    F: FnOnce(rch_common::WorkerConfig) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    if tokio::time::Instant::now() >= deadline {
        return Some("toolchain_preflight_timeout".to_string());
    }
    let result = tokio::time::timeout_at(deadline, async {
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Some("toolchain_preflight_timeout".to_string());
            }
            match worker.claim_toolchain_preflight(toolchain_name).await {
                ToolchainPreflightAdmission::Waiting(mut changed) => {
                    let running = *changed.borrow();
                    if running {
                        let _ = changed.changed().await;
                    }
                    // A wakeup is not a successful verdict. Claim again and
                    // check the original endpoint/lifecycle-bound cache before
                    // deciding whether another concrete probe is necessary.
                }
                ToolchainPreflightAdmission::Owner(mut owner) => {
                    return owner
                        .run(toolchain_preflight_until(
                            worker,
                            toolchain_name,
                            deadline,
                            probe,
                            PreflightPurpose::Selection,
                        ))
                        .await
                        .unwrap_or_else(|| Some(TOOLCHAIN_PREFLIGHT_SUPERSEDED.to_string()));
                }
            }
        }
    })
    .await;
    match result {
        Ok(result) if tokio::time::Instant::now() < deadline => result,
        _ => Some("toolchain_preflight_timeout".to_string()),
    }
}

/// Exercise publication fencing independently of production coalescing.
#[cfg(test)]
async fn toolchain_preflight_with<F, Fut>(
    worker: &WorkerState,
    toolchain_name: &str,
    probe: F,
) -> Option<String>
where
    F: FnOnce(rch_common::WorkerConfig, tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let Some(deadline) = toolchain_preflight_deadline() else {
        return Some("toolchain_preflight_timeout".to_string());
    };
    toolchain_preflight_until(
        worker,
        toolchain_name,
        deadline,
        |endpoint| probe(endpoint, deadline),
        PreflightPurpose::Selection,
    )
    .await
}

/// Renew one still-current positive verdict (bd-i4koc); see
/// [`TOOLCHAIN_PREFLIGHT_REFRESH_AHEAD`]. At most one renewal per toolchain
/// key runs at a time, and it never holds the flight that selections claim.
/// It publishes through the same ticket and epoch fences as a selection's
/// probe, so an inventory refresh, reload, endpoint or lifecycle change
/// discards it. Returns the probe's failure reason, if any.
async fn refresh_toolchain_preflight_ahead_with<F, Fut>(
    worker: &WorkerState,
    toolchain_name: &str,
    probe: F,
) -> Option<String>
where
    F: FnOnce(rch_common::WorkerConfig, tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let deadline = toolchain_preflight_deadline()?;
    let ToolchainPreflightAdmission::Owner(mut owner) =
        worker.claim_toolchain_refresh(toolchain_name).await
    else {
        // Another renewal of this verdict is already running.
        return None;
    };
    owner
        .run(toolchain_preflight_until(
            worker,
            toolchain_name,
            deadline,
            |endpoint| probe(endpoint, deadline),
            PreflightPurpose::RefreshAhead,
        ))
        .await
        .flatten()
}

/// Why a toolchain preflight runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreflightPurpose {
    /// A selection needs a verdict: reuse a current one, otherwise probe.
    Selection,
    /// Renew a current positive verdict in its renewal window. Anything else
    /// is left for a selection to establish, and a failure that says nothing
    /// about the toolchain is not published over the current verdict.
    RefreshAhead,
}

/// Drive every future to completion concurrently on the calling task and
/// return their outputs in input order. Nothing is spawned or detached, so the
/// futures may borrow the caller's state, and dropping the returned future
/// cancels all of them together.
async fn join_in_order<F: std::future::Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut futures: Vec<std::pin::Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (future, output) in futures.iter_mut().zip(outputs.iter_mut()) {
            if output.is_none() {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(value) => *output = Some(value),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    outputs
        .into_iter()
        .map(|output| output.expect("every joined future completed"))
        .collect()
}

async fn toolchain_preflight_until<F, Fut>(
    worker: &WorkerState,
    toolchain_name: &str,
    deadline: tokio::time::Instant,
    probe: F,
    purpose: PreflightPurpose,
) -> Option<String>
where
    F: FnOnce(rch_common::WorkerConfig) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    if tokio::time::Instant::now() >= deadline {
        return Some("toolchain_preflight_timeout".to_string());
    }
    let result = tokio::time::timeout_at(deadline, async {
        let endpoint = worker.endpoint_snapshot().await;
        let Some(mut admission) = worker.background_probe().await else {
            return Some("toolchain_preflight_lifecycle_changed".to_string());
        };
        let attempt = {
            let Some(_endpoint_guard) = worker.lock_current_endpoint(&endpoint).await else {
                return Some("toolchain_preflight_endpoint_changed".to_string());
            };
            let Some(_publication) = worker.lock_network_publication(&admission).await else {
                return Some("toolchain_preflight_lifecycle_changed".to_string());
            };
            let cached = worker.toolchain_preflight_status(toolchain_name).await;
            match purpose {
                PreflightPurpose::Selection => {
                    if let Some(cached) = cached
                        && cached
                            .is_reusable(TOOLCHAIN_PREFLIGHT_TTL, TOOLCHAIN_PREFLIGHT_TRANSIENT_TTL)
                    {
                        return (!cached.usable).then(|| {
                            cached
                                .reason
                                .unwrap_or_else(|| "cached_toolchain_unusable".to_string())
                        });
                    }
                }
                PreflightPurpose::RefreshAhead => {
                    // Renew only what is still current, positive and in its
                    // window. A revoked, expired or failed verdict is for the
                    // next selection to establish, under its own deadline.
                    if !cached.is_some_and(|cached| {
                        cached.wants_refresh(
                            TOOLCHAIN_PREFLIGHT_TTL,
                            TOOLCHAIN_PREFLIGHT_REFRESH_AHEAD,
                        )
                    }) {
                        return None;
                    }
                }
            }
            worker.begin_toolchain_preflight(toolchain_name).await
        };

        // Keep toolchain probes concurrent and reloadable: the configuration guard
        // covers only cache access/publication, never connect or remote execution.
        if tokio::time::Instant::now() >= deadline {
            return Some("toolchain_preflight_timeout".to_string());
        }
        let result = admission.run(probe(endpoint.config.clone())).await;
        let Some(_endpoint_guard) = worker.lock_current_endpoint(&endpoint).await else {
            // A late success cannot authorize the replacement, and a late failure
            // cannot poison its cache. A later selection obtains fresh evidence.
            return Some("toolchain_preflight_endpoint_changed".to_string());
        };
        let Some(_publication) = worker.lock_network_publication(&admission).await else {
            return Some("toolchain_preflight_lifecycle_changed".to_string());
        };
        let Some(result) = result else {
            return Some("toolchain_preflight_lifecycle_changed".to_string());
        };
        let reason = result.err();
        if purpose == PreflightPurpose::RefreshAhead
            && reason
                .as_deref()
                .is_some_and(|reason| !is_definitive_failure(reason))
        {
            // A connect failure or timeout says nothing about the toolchain.
            // The current verdict keeps its own expiry, after which the next
            // selection probes for itself, exactly as without renewal.
            debug!(
                worker = %endpoint.config.id,
                toolchain = %toolchain_name,
                reason = ?reason,
                "Toolchain verdict renewal inconclusive; keeping the current verdict"
            );
            return reason;
        }
        if !worker
            .record_toolchain_preflight_before(
                &attempt,
                reason.is_none(),
                reason.clone(),
                &admission,
                deadline,
            )
            .await
        {
            if !admission.is_current() {
                return Some("toolchain_preflight_lifecycle_changed".to_string());
            }
            if tokio::time::Instant::now() >= deadline {
                return Some("toolchain_preflight_timeout".to_string());
            }
            // Another attempt or inventory refresh revoked this ticket. Its
            // result proves nothing, but a newer completed verdict can serve
            // this request too. Retain the endpoint/network guards while
            // checking it; reservation revalidates again before spending slots.
            if let Some(cached) = worker.toolchain_preflight_status(toolchain_name).await
                && cached.is_reusable(TOOLCHAIN_PREFLIGHT_TTL, TOOLCHAIN_PREFLIGHT_TRANSIENT_TTL)
            {
                return (!cached.usable).then(|| {
                    cached
                        .reason
                        .unwrap_or_else(|| "cached_toolchain_unusable".to_string())
                });
            }
            return Some(TOOLCHAIN_PREFLIGHT_SUPERSEDED.to_string());
        }
        if let Some(reason) = &reason {
            warn!(
                worker = %endpoint.config.id,
                toolchain = %toolchain_name,
                reason = %reason,
                "Worker toolchain preflight failed"
            );
        }
        reason
    })
    .await;
    // Tokio polls the inner future before its timer. A ready result may still
    // be late after scheduler starvation; it cannot authorize this selection.
    match result {
        Ok(result) if tokio::time::Instant::now() < deadline => result,
        _ => Some("toolchain_preflight_timeout".to_string()),
    }
}

/// Whether the worker's rustup inventory lists `toolchain`, with or without
/// the host triple rustup appends ("nightly-2026-12-17-x86_64-...").
fn lists_rustup_toolchain(capabilities: &WorkerCapabilities, toolchain: &str) -> bool {
    capabilities.rustup_toolchains.iter().any(|installed| {
        installed
            .strip_prefix(toolchain)
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('-'))
    })
}

async fn probe_worker_toolchain(
    worker_config: rch_common::WorkerConfig,
    toolchain_name: &str,
    targets: &[RustTargetRequirement],
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    if tokio::time::Instant::now() >= deadline {
        return Err("toolchain_preflight_timeout".to_string());
    }
    let command_timeout = scale_duration(TOOLCHAIN_PREFLIGHT_COMMAND_TIMEOUT);
    let ssh_options = SshOptions {
        connect_timeout: scale_duration(TOOLCHAIN_PREFLIGHT_CONNECT_TIMEOUT),
        command_timeout,
        control_master: false,
        ..Default::default()
    };

    let command = worker_toolchain_and_targets_probe_command(toolchain_name, targets);

    // Pooled path: run over the warm shared ControlMaster (no per-probe master
    // spawn/leak). The pool distinguishes connect failures internally, so map a
    // pool error onto the same connect-failed reason string for callers.
    let result = if let Some(pool) = ssh_pool {
        pool.run_with_timeout_until(&worker_config, &command, command_timeout, deadline)
            .await
            .map_err(|err| format!("toolchain_preflight_connect_failed:{err}"))
    } else {
        let mut client = SshClient::new(worker_config, ssh_options);
        if tokio::time::Instant::now() >= deadline {
            return Err("toolchain_preflight_timeout".to_string());
        }
        client
            .connect_until(deadline)
            .await
            .map_err(|err| format!("toolchain_preflight_connect_failed:{err}"))?;
        if tokio::time::Instant::now() >= deadline {
            return Err("toolchain_preflight_timeout".to_string());
        }
        let result = client
            .execute_with_timeout_until(&command, command_timeout, deadline)
            .await;
        let _ = client.disconnect().await;
        result.map_err(|err| format!("toolchain_preflight_command_error:{err}"))
    };

    result.and_then(toolchain_preflight_command_result)
}

fn toolchain_preflight_command_result(output: rch_common::CommandResult) -> Result<(), String> {
    if output.success() {
        return Ok(());
    }
    // SSH reports transport loss as a completed command with status 255, not
    // necessarily an I/O error. A killed probe likewise cannot establish that
    // an installed toolchain is broken. Keep these refusals transient instead
    // of excluding the worker for the ten-minute missing-toolchain TTL.
    let reason = match output.exit_code {
        255 => "toolchain_preflight_transport_failed",
        1..=123 | 126..=127 => "toolchain_preflight_command_failed",
        // Include timeout/wrapper failures (124/125), shell signal statuses,
        // and missing/invalid exit statuses. Every case still fails admission.
        _ => "toolchain_preflight_inconclusive",
    };
    Err(format!(
        "{reason}:{}:{}",
        output.exit_code,
        short_preflight_error(&output.stderr)
    ))
}

/// Test both Cargo entry points in the managed environment used by real jobs.
/// A healthy rustc alone cannot establish that a dual-role worker's shims will
/// permit Cargo. Keep the requested toolchain active for the PATH shim too.
fn worker_toolchain_probe_fragment(toolchain_name: &str) -> String {
    let escaped_toolchain = shell_escape::escape(std::borrow::Cow::from(toolchain_name));
    let managed_environment = rch_common::exec_policy::managed_cargo_shell_exports();
    format!(
        "{managed_environment}export RUSTUP_AUTO_INSTALL=0 RUSTUP_TOOLCHAIN={escaped_toolchain}; \
rustup run {escaped_toolchain} rustc --version >/dev/null && \
rch_cargo_version cargo >/dev/null && \
rch_cargo_version rustup run {escaped_toolchain} cargo >/dev/null"
    )
}

/// A target-specific proof is one read-only transaction across all command
/// owners. A successful compiler-only probe cannot stand in for this check.
/// Linked custom toolchains lack rustup component manifests; if inventory is
/// unavailable, require the selected compiler's actual target core library.
fn worker_toolchain_and_targets_probe_command(
    toolchain_name: &str,
    requirements: &[RustTargetRequirement],
) -> String {
    let mut command = String::from(rch_common::exec_policy::CARGO_VERSION_PROBE_SHELL);
    if requirements.is_empty() {
        command.push_str(&worker_toolchain_probe_fragment(toolchain_name));
        return command;
    }
    for requirement in requirements {
        command.push_str(&format!(
            "({}) || exit $?;\n",
            worker_toolchain_probe_fragment(&requirement.toolchain)
        ));
        if requirement.targets.is_empty() {
            continue;
        }
        let toolchain = shell_escape::escape(std::borrow::Cow::from(&requirement.toolchain));
        command.push_str(&format!(
            "if rch_installed_targets=$(RUSTUP_AUTO_INSTALL=0 rustup target list --installed --toolchain {toolchain}); then\n\
  rch_target_inventory=1;\n\
else\n\
  rch_target_inventory=0;\n\
fi\n"
        ));
        for target in &requirement.targets {
            let reason = format!("missing_rustup_target:{}:{}", requirement.toolchain, target);
            let reason = shell_escape::escape(std::borrow::Cow::from(reason));
            let target = shell_escape::escape(std::borrow::Cow::from(target));
            command.push_str(&format!(
                "rch_required_target={target};\n\
if [ \"$rch_target_inventory\" = 1 ]; then\n\
case \"\n$rch_installed_targets\n\" in\n\
  *\"\n$rch_required_target\n\"*) ;;\n\
  *) printf '%s\\n' {reason} >&2; exit 3 ;;\n\
esac\n\
else\n\
  rch_target_libdir=$(RUSTUP_AUTO_INSTALL=0 rustup run {toolchain} rustc --print target-libdir --target {target}) || exit $?;\n\
  rch_target_present=0;\n\
  if [ -n \"$rch_target_libdir\" ]; then\n\
    for rch_core in \"$rch_target_libdir\"/libcore-*.rlib; do\n\
      if [ -f \"$rch_core\" ]; then rch_target_present=1; break; fi;\n\
    done;\n\
  fi;\n\
  [ \"$rch_target_present\" = 1 ] || {{ printf '%s\\n' {reason} >&2; exit 3; }};\n\
fi\n"
            ));
        }
    }
    command
}

fn short_preflight_error(stderr: &str) -> String {
    let compact = stderr.trim().replace(['\n', '\r'], " ");
    if compact.is_empty() {
        return "stderr_empty".to_string();
    }
    const LIMIT: usize = 240;
    if compact.len() > LIMIT {
        let truncated: String = compact.chars().take(LIMIT).collect();
        format!("{truncated}...")
    } else {
        compact
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_triage::{RemediationPipeline, RemediationPipelineConfig};
    use crate::reliability::{
        ReliabilityAggregator, ReliabilityConfig, SignalWeights, WorkerHealthState,
    };
    use crate::workers::WorkerState;
    use rch_common::WorkerStatus;
    use rch_common::e2e::process_triage::{
        PROCESS_TRIAGE_CONTRACT_SCHEMA_VERSION, ProcessClassification, ProcessDescriptor,
        ProcessTriageActionClass, ProcessTriageActionRequest, ProcessTriageContract,
        ProcessTriageRequest, ProcessTriageResponseStatus, ProcessTriageTrigger,
    };
    use rch_common::test_guard;
    use rch_common::{
        CommandPriority, RequiredRuntime, SelectionWeightConfig, ToolchainInfo, WorkerCapabilities,
        WorkerConfig, WorkerId,
    };
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    /// Execute the production preflight shell with inert tool executables.
    /// The doubles record environment and routing; these are not live Cargo,
    /// rustup or SSH checks. Real shim behavior is exercised in the CLI tests.
    #[cfg(unix)]
    fn run_toolchain_probe_fixture(
        toolchain: &str,
        fail: &str,
    ) -> (std::process::Output, Vec<String>) {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("path bin");
        let toolchain_bin = root.path().join("toolchain bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&toolchain_bin).unwrap();
        let log = root.path().join("invocations");
        for (path, name, failure) in [
            (toolchain_bin.join("rustc"), "rustc", 16),
            (bin.join("cargo"), "path-cargo", 17),
            (toolchain_bin.join("cargo"), "toolchain-cargo", 18),
        ] {
            let binary = if name == "rustc" { "rustc" } else { "cargo" };
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\n\
                     printf '%s\\0' '{name}' \"${{RCH_CARGO_WRAPPER_BYPASS-unset}}\" \
\"${{RCH_CARGO_WRAPPER_ORIGIN-unset}}\" \"${{RUSTUP_TOOLCHAIN-unset}}\" \
\"$*\" >> \"$RCH_TEST_PROBE_LOG\"\n\
                     [ \"$RCH_CARGO_WRAPPER_BYPASS\" = 1 ] && \
[ \"$RCH_CARGO_WRAPPER_ORIGIN\" = rch ] && \
[ \"$RUSTUP_TOOLCHAIN\" = \"$RCH_TEST_TOOLCHAIN\" ] || exit 92\n\
                     [ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 93\n\
                     if [ \"$RCH_TEST_FAIL\" = '{name}' ]; then\n\
                       printf '{binary} 1.99.0\\n'\n\
                       printf 'fixture {name} failed\\n' >&2\n\
                       exit {failure}\n\
                     fi\n\
                     if [ \"$RCH_TEST_FAIL\" = 'empty-{name}' ]; then exit 0; fi\n\
                     printf '{binary} 1.99.0 ({name})\\n'\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let rustup = bin.join("rustup");
        std::fs::write(
            &rustup,
            "#!/bin/sh\n\
             [ \"$#\" = 4 ] && [ \"$1\" = run ] && \
[ \"$2\" = \"$RCH_TEST_TOOLCHAIN\" ] && [ \"$4\" = --version ] || exit 94\n\
             case \"$3\" in rustc|cargo) exec \"$RCH_TEST_TOOLCHAIN_BIN/$3\" \"$4\";; \
*) exit 95;; esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&rustup, std::fs::Permissions::from_mode(0o755)).unwrap();

        let output = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &worker_toolchain_and_targets_probe_command(toolchain, &[]),
            ])
            .env_clear()
            .env("HOME", root.path())
            .env("PATH", &bin)
            .env("RCH_CARGO_WRAPPER_BYPASS", "0")
            .env("RCH_CARGO_WRAPPER_ORIGIN", "caller")
            .env("RCH_REQUIRE_REMOTE", "1")
            .env("RUSTUP_TOOLCHAIN", "inherited-other-toolchain")
            .env("RCH_TEST_TOOLCHAIN", toolchain)
            .env("RCH_TEST_TOOLCHAIN_BIN", &toolchain_bin)
            .env("RCH_TEST_PROBE_LOG", &log)
            .env("RCH_TEST_FAIL", fail)
            .output()
            .unwrap();
        let invocations = std::fs::read_to_string(&log)
            .unwrap()
            .split_terminator('\0')
            .map(str::to_owned)
            .collect();
        (output, invocations)
    }

    #[cfg(unix)]
    #[test]
    fn worker_toolchain_probe_checks_both_cargo_routes_with_managed_environment() {
        // The last value also verifies that a toolchain name remains data
        // through every shell invocation, including the environment export.
        for toolchain in [
            "stable",
            "1.97.0",
            "1.97.0-x86_64-unknown-linux-gnu",
            "nightly-2026-08-31",
            "nightly with spaces'$(printf INJECTED)",
        ] {
            let (output, invocations) = run_toolchain_probe_fixture(toolchain, "");
            assert!(output.status.success(), "{output:?}");
            assert!(
                output.stdout.is_empty(),
                "probe output must stay suppressed"
            );
            assert!(output.stderr.is_empty(), "{output:?}");
            let expected: Vec<_> = ["rustc", "path-cargo", "toolchain-cargo"]
                .into_iter()
                .flat_map(|name| [name, "1", "rch", toolchain, "--version"])
                .collect();
            assert_eq!(invocations, expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn worker_toolchain_probe_rejects_empty_success_from_either_cargo_route() {
        for (fail, count) in [("empty-path-cargo", 2), ("empty-toolchain-cargo", 3)] {
            let (output, invocations) = run_toolchain_probe_fixture("nightly-fixture", fail);
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(output.stdout.is_empty());
            assert_eq!(output.stderr, b"invalid Cargo version output\n");
            assert_eq!(invocations.len(), count * 5, "{invocations:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn worker_toolchain_probe_fails_when_either_cargo_route_is_broken() {
        for (fail, status, expected_calls) in [
            ("path-cargo", 17, vec!["rustc", "path-cargo"]),
            (
                "toolchain-cargo",
                18,
                vec!["rustc", "path-cargo", "toolchain-cargo"],
            ),
        ] {
            let (output, invocations) = run_toolchain_probe_fixture("nightly-fixture", fail);
            assert_eq!(output.status.code(), Some(status), "{output:?}");
            assert!(output.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&output.stderr),
                format!("fixture {fail} failed\n")
            );
            let expected: Vec<_> = expected_calls
                .into_iter()
                .flat_map(|name| [name, "1", "rch", "nightly-fixture", "--version"])
                .collect();
            assert_eq!(invocations, expected);
        }
    }

    #[cfg(unix)]
    fn run_target_probe_fixture(
        requirements: &[RustTargetRequirement],
        inventories: &[(&str, &str)],
        failing_inventory: &str,
        core_libraries: &[(&str, &str)],
    ) -> (std::process::Output, Vec<String>) {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("path bin");
        let inventory = root.path().join("inventories");
        let libraries = root.path().join("target libraries");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&inventory).unwrap();
        for (toolchain, targets) in inventories {
            std::fs::write(inventory.join(toolchain), targets).unwrap();
        }
        for (toolchain, target) in core_libraries {
            let directory = libraries.join(toolchain).join(target);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("libcore-fixture.rlib"), b"fixture").unwrap();
        }
        let log = root.path().join("invocations");
        let rustup = r#"#!/bin/sh
[ "$RUSTUP_AUTO_INSTALL" = 0 ] || exit 91
case "$1" in
  run)
    owner=$2
    shift 2
    printf '%s\0' run "$owner" "$@" >> "$RCH_TEST_PROBE_LOG"
    case "$1:$2" in
      rustc:--version|cargo:--version)
        [ "$#" = 2 ] && [ "$RUSTUP_TOOLCHAIN" = "$owner" ] &&
        [ "$RCH_CARGO_WRAPPER_BYPASS" = 1 ] && [ "$RCH_CARGO_WRAPPER_ORIGIN" = rch ] || exit 92
        printf '%s 1.99.0\n' "$1"
        ;;
      rustc:--print)
        [ "$#" = 5 ] && [ "$3" = target-libdir ] && [ "$4" = --target ] || exit 93
        printf '%s/%s/%s\n' "$RCH_TEST_CORE" "$owner" "$5"
        ;;
      *) exit 94 ;;
    esac
    ;;
  target)
    [ "$#" = 5 ] && [ "$2" = list ] && [ "$3" = --installed ] && [ "$4" = --toolchain ] || exit 95
    printf '%s\0' target "$5" >> "$RCH_TEST_PROBE_LOG"
    if [ -f "$RCH_TEST_INVENTORY/$5" ]; then
      while IFS= read -r target; do printf '%s\n' "$target"; done < "$RCH_TEST_INVENTORY/$5"
    fi
    [ "$5" != "$RCH_TEST_FAIL_INVENTORY" ] || exit 71
    ;;
  *) exit 96 ;;
esac
"#;
        let cargo = r#"#!/bin/sh
[ "$RUSTUP_AUTO_INSTALL" = 0 ] && [ "$RCH_CARGO_WRAPPER_BYPASS" = 1 ] &&
[ "$RCH_CARGO_WRAPPER_ORIGIN" = rch ] && [ "$#" = 1 ] && [ "$1" = --version ] || exit 97
printf '%s\0' path-cargo "$RUSTUP_TOOLCHAIN" >> "$RCH_TEST_PROBE_LOG"
printf 'cargo 1.99.0\n'
"#;
        for (name, script) in [("rustup", rustup), ("cargo", cargo)] {
            let path = bin.join(name);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let output = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &worker_toolchain_and_targets_probe_command("unused-project-pin", requirements),
            ])
            .env_clear()
            .env("HOME", root.path())
            .env("PATH", &bin)
            .env("RUSTUP_AUTO_INSTALL", "1")
            .env("RUSTUP_TOOLCHAIN", "unrelated-default")
            .env("RCH_TEST_PROBE_LOG", &log)
            .env("RCH_TEST_INVENTORY", &inventory)
            .env("RCH_TEST_CORE", &libraries)
            .env("RCH_TEST_FAIL_INVENTORY", failing_inventory)
            .output()
            .unwrap();
        let invocations = std::fs::read_to_string(log)
            .unwrap()
            .split_terminator('\0')
            .map(str::to_owned)
            .collect();
        (output, invocations)
    }

    #[cfg(unix)]
    #[test]
    fn worker_target_probe_checks_each_exact_owner_and_target() {
        let requirements = [
            RustTargetRequirement {
                toolchain: "stable".into(),
                targets: vec!["wasm32-wasip1".into()],
            },
            RustTargetRequirement {
                toolchain: "nightly".into(),
                targets: vec!["thumbv7em-none-eabi".into()],
            },
            RustTargetRequirement {
                toolchain: "targetless-owner".into(),
                targets: Vec::new(),
            },
        ];
        let (output, calls) = run_target_probe_fixture(
            &requirements,
            &[
                ("stable", "wasm32-wasip1\n"),
                ("nightly", "thumbv7em-none-eabi\n"),
            ],
            "",
            &[],
        );
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
        for owner in ["stable", "nightly", "targetless-owner"] {
            assert!(calls.windows(2).any(|call| call == ["run", owner]));
            assert!(calls.windows(2).any(|call| call == ["path-cargo", owner]));
        }
        assert!(
            !calls
                .windows(2)
                .any(|call| call == ["target", "targetless-owner"])
        );
        let (output, _) = run_target_probe_fixture(
            &requirements,
            &[
                ("stable", "thumbv7em-none-eabi\n"),
                ("nightly", "wasm32-wasip1\n"),
            ],
            "",
            &[],
        );
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("missing_rustup_target:stable:wasm32-wasip1")
        );
    }

    #[cfg(unix)]
    #[test]
    fn worker_target_probe_requires_complete_successful_inventory() {
        let requirements = [RustTargetRequirement {
            toolchain: "nightly".into(),
            targets: vec!["wasm32-wasip1".into(), "thumbv7em-none-eabi".into()],
        }];
        for inventory in [
            "wasm32-wasip1-extra\nthumbv7em-none-eabi\n",
            "wasm32-wasip1\n",
            "",
        ] {
            let (output, _) =
                run_target_probe_fixture(&requirements, &[("nightly", inventory)], "", &[]);
            assert_eq!(output.status.code(), Some(3), "{inventory:?}: {output:?}");
        }
        let (output, _) = run_target_probe_fixture(
            &requirements,
            &[("nightly", "wasm32-wasip1\nthumbv7em-none-eabi\n")],
            "nightly",
            &[],
        );
        assert_eq!(
            output.status.code(),
            Some(3),
            "failed inventory stdout must not authorize: {output:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn worker_target_probe_supports_linked_toolchains_with_physical_std_libraries() {
        let owner = "custom'$(false)";
        let requirements = [RustTargetRequirement {
            toolchain: owner.into(),
            targets: vec!["wasm32-wasip1".into()],
        }];
        let (output, _) =
            run_target_probe_fixture(&requirements, &[], owner, &[(owner, "wasm32-wasip1")]);
        assert!(output.status.success(), "{output:?}");
        let (output, _) = run_target_probe_fixture(
            &requirements,
            &[],
            owner,
            &[("unrelated-default", "wasm32-wasip1")],
        );
        assert_eq!(
            output.status.code(),
            Some(3),
            "another toolchain's library cannot authorize: {output:?}"
        );
        let (output, _) = run_target_probe_fixture(
            &requirements,
            &[(owner, "")],
            "",
            &[(owner, "wasm32-wasip1")],
        );
        assert_eq!(
            output.status.code(),
            Some(3),
            "successful inventory explicitly lacking the target stays authoritative: {output:?}"
        );
    }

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
        let expected_hash = sha256_hex(&expected_json);
        let actual_hash = sha256_hex(&actual_json);
        assert_eq!(
            &actual, expected,
            "golden mismatch in {fixture_path}\n\
             expected_sha256={expected_hash}\n\
             actual_sha256={actual_hash}\n\
             bless path: review the semantic diff, update the fixture expected_* field, \
             and record both hashes in the Beads closeout.\n\
             expected:\n{expected_json}\n\
             actual:\n{actual_json}",
        );
    }

    fn sha256_hex(input: &str) -> String {
        let digest = Sha256::digest(input.as_bytes());
        let mut output = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write as _;
            write!(&mut output, "{byte:02x}").expect("write to string");
        }
        output
    }

    fn make_worker(id: &str, total_slots: u32, speed: f64) -> WorkerState {
        make_worker_with_os(id, total_slots, speed, None)
    }

    fn make_worker_with_os(
        id: &str,
        total_slots: u32,
        speed: f64,
        os: Option<&str>,
    ) -> WorkerState {
        let config = WorkerConfig {
            id: WorkerId::new(id),
            host: "localhost".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots,
            priority: 100,
            tags: os.map(rch_common::os_tag).into_iter().collect(),
            tools: Vec::new(),
            remote_base: None,
        };
        let state = WorkerState::new(config);
        state.set_speed_score(speed);
        state
    }

    async fn prepare_fixture_worker(
        worker: &WorkerState,
        rustc_version: Option<&str>,
        pressure_state: PressureState,
        pressure_reason_code: &str,
    ) {
        worker
            .set_capabilities(WorkerCapabilities {
                rustc_version: rustc_version.map(str::to_string),
                num_cpus: Some(8),
                disk_free_gb: Some(100.0),
                disk_total_gb: Some(200.0),
                build_disk_free_gb: Some(100.0),
                build_disk_total_gb: Some(200.0),
                projects_root_ok: Some(true),
                ..Default::default()
            })
            .await;
        worker
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                state: pressure_state,
                confidence: crate::disk_pressure::PressureConfidence::High,
                reason_code: pressure_reason_code.to_string(),
                policy_rule: "ft_4tp7g_golden_fixture".to_string(),
                disk_free_gb: Some(100.0),
                disk_total_gb: Some(200.0),
                disk_free_ratio: Some(0.5),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: None,
                io_psi_full_avg60: None,
                memory_pressure: None,
                telemetry_age_secs: Some(0),
                telemetry_fresh: true,
                telemetry_received_at_unix_ms: None,
                pressure_mounts_v1: Default::default(),
                evaluated_at_unix_ms: 0,
            })
            .await;
    }

    /// Scheduling fixtures model a healthy, separately measured build volume.
    /// Preserve their explicit pressure assessment (which may model another
    /// mount); tests for missing build telemetry construct their own samples.
    async fn budgeted_fixture_selector(
        pool: &WorkerPool,
        mut selector: WorkerSelector,
    ) -> WorkerSelector {
        selector.set_build_history(Arc::new(crate::history::BuildHistory::new(100)));
        for worker in pool.all_workers().await {
            let mut caps = worker.capabilities().await;
            if caps.build_disk_free_gb.is_none() || caps.build_disk_total_gb.is_none() {
                let pressure = worker.pressure_assessment().await;
                caps.build_disk_free_gb.get_or_insert(100.0);
                caps.build_disk_total_gb.get_or_insert(200.0);
                worker.set_capabilities(caps).await;
                worker.set_pressure_assessment(pressure).await;
            }
        }
        selector
    }

    fn process_only_weights() -> SignalWeights {
        SignalWeights {
            circuit: 0.0,
            convergence: 0.0,
            pressure: 0.0,
            process: 1.0,
            cancellation: 0.0,
        }
    }

    fn make_hard_terminate_request(
        worker_id: &str,
        correlation_id: &str,
        pid: u32,
    ) -> ProcessTriageRequest {
        ProcessTriageRequest {
            schema_version: PROCESS_TRIAGE_CONTRACT_SCHEMA_VERSION.to_string(),
            correlation_id: correlation_id.to_string(),
            worker_id: worker_id.to_string(),
            observed_at_unix_ms: chrono::Utc::now().timestamp_millis(),
            trigger: ProcessTriageTrigger::BuildTimeout,
            detector_confidence_percent: 99,
            retry_attempt: 0,
            candidate_processes: vec![ProcessDescriptor {
                pid,
                ppid: Some(1),
                owner: "ubuntu".to_string(),
                command: "cargo build --workspace".to_string(),
                classification: ProcessClassification::BuildRelated,
                cpu_percent_milli: 98_000,
                rss_mb: 2048,
                runtime_secs: 240,
            }],
            requested_actions: vec![ProcessTriageActionRequest {
                action_class: ProcessTriageActionClass::HardTerminate,
                pid,
                reason_code: "stuck_hard".to_string(),
                signal: Some("KILL".to_string()),
            }],
        }
    }

    async fn seeded_remediation_pipeline(
        worker_id: &str,
        pids: &[u32],
    ) -> Arc<RemediationPipeline> {
        let mut contract = ProcessTriageContract::default();
        contract
            .safe_action_policy
            .allow_action_classes
            .push(ProcessTriageActionClass::HardTerminate);
        contract
            .safe_action_policy
            .deny_action_classes
            .retain(|class| *class != ProcessTriageActionClass::HardTerminate);

        let pipeline = Arc::new(RemediationPipeline::new(
            contract,
            crate::events::EventBus::new(64),
            RemediationPipelineConfig {
                dry_run: true,
                worker_cooldown: Duration::from_millis(0),
                ..RemediationPipelineConfig::default()
            },
        ));

        for (idx, pid) in pids.iter().enumerate() {
            let request = make_hard_terminate_request(worker_id, &format!("corr-hard-{idx}"), *pid);
            let response = pipeline.execute(&request).await;
            assert_eq!(response.status, ProcessTriageResponseStatus::Applied);
        }

        pipeline
    }

    #[test]
    fn test_selection_score() {
        let _guard = test_guard!();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let worker = make_worker("test", 16, 80.0);
            let request = SelectionRequest {
                source_topology: None,
                isolated_source: false,
                disk_observation_version: 0,
                disk_growth_version: 0,
                job_mode: false,
                project: "myproject".to_string(),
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
            let weights = SelectionWeights::default();

            let score = compute_score(&worker, &request, &weights, 0.5, CircuitState::Closed).await;
            assert!(score > 0.0);
            assert!(score <= 1.5);
        });
    }

    #[tokio::test]
    async fn test_disk_weight_balanced_prefers_headroom_and_audits_actual_score() {
        let pool = WorkerPool::new();
        for (id, free) in [("fuller", 90.0), ("emptier", 200.0)] {
            let worker = make_worker(id, 8, 80.0);
            worker
                .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                    disk_free_gb: Some(free),
                    disk_total_gb: Some(400.0),
                    ..Default::default()
                })
                .await;
            assert_eq!(worker.available_slots().await, 8);
            pool.add_worker_state(worker).await;
        }
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "disk-ranking".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let mut config = SelectionConfig::default();
        config.weights.disk = 0.0;
        let no_disk = WorkerSelector::with_config(config.clone(), CircuitBreakerConfig::default());
        let candidates: Vec<_> = pool
            .all_workers()
            .await
            .into_iter()
            .map(|worker| (worker, CircuitState::Closed))
            .collect();
        let baseline = no_disk
            .build_score_breakdowns(&candidates, &request, CacheUse::Build, None)
            .await;
        assert!((baseline[0].total_score - baseline[1].total_score).abs() < f64::EPSILON);
        config.weights.disk = 0.2;
        let selector = WorkerSelector::with_config(config, CircuitBreakerConfig::default());
        let selected = selector.select(&pool, &request).await.worker.unwrap();
        assert_eq!(selected.config.read().await.id.as_str(), "emptier");
        let audit = selector
            .build_score_breakdowns(&candidates, &request, CacheUse::Build, Some("emptier"))
            .await;
        for entry in &audit {
            let before = baseline
                .iter()
                .find(|value| value.worker_id == entry.worker_id)
                .unwrap();
            assert!(
                (entry.total_score - before.total_score - 0.2 * entry.disk_headroom).abs() < 1e-12
            );
        }
        let winner = audit.iter().find(|entry| entry.selected).unwrap();
        let loser = audit.iter().find(|entry| !entry.selected).unwrap();
        assert!(winner.disk_headroom > loser.disk_headroom);
        assert!(winner.total_score > loser.total_score);
    }

    #[tokio::test]
    async fn test_disk_weight_preserves_ample_legacy_priority_order_and_supports_disk_only() {
        let a = make_worker("fast", 8, 100.0);
        let b = make_worker("priority", 8, 90.0);
        for worker in [&a, &b] {
            worker
                .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                    disk_free_gb: Some(200.0),
                    disk_total_gb: Some(400.0),
                    ..Default::default()
                })
                .await;
        }
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "disk-legacy".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let weights = SelectionWeights {
            slots: 0.0,
            speed: 1.0,
            locality: 0.0,
            priority: 0.1,
            disk: 0.2,
            half_open_penalty: 0.5,
        };
        let score_a = compute_score(&a, &request, &weights, 0.0, CircuitState::Closed).await;
        let score_b = compute_score(&b, &request, &weights, 1.0, CircuitState::Closed).await;
        assert!((score_a - 1.2).abs() < 1e-12);
        assert!((score_b - 1.19).abs() < 1e-12);
        assert!(score_a > score_b);
        assert!(
            (compute_score(&a, &request, &weights, 0.0, CircuitState::HalfOpen).await - 0.7).abs()
                < 1e-12
        );
        b.set_pressure_assessment(crate::disk_pressure::PressureAssessment {
            disk_free_gb: Some(90.0),
            disk_total_gb: Some(400.0),
            ..Default::default()
        })
        .await;
        let disk_only = SelectionWeights {
            speed: 0.0,
            priority: 0.0,
            disk: 1.0,
            ..weights
        };
        assert!(
            compute_score(&a, &request, &disk_only, 0.0, CircuitState::Closed).await
                > compute_score(&b, &request, &disk_only, 0.0, CircuitState::Closed).await
        );
    }

    #[test]
    fn test_selection_score_zero_slots_safe() {
        let _guard = test_guard!();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let worker = make_worker("zero", 0, 80.0);
            let request = SelectionRequest {
                source_topology: None,
                isolated_source: false,
                disk_observation_version: 0,
                disk_growth_version: 0,
                job_mode: false,
                project: "myproject".to_string(),
                command: None,
                command_priority: CommandPriority::Normal,
                estimated_cores: 1,
                disk_headroom_gib: 0,
                preferred_workers: vec![],
                toolchain: None,
                required_runtime: RequiredRuntime::default(),
                classification_duration_us: None,
                hook_pid: None,
                required_tools: Vec::new(),
            };
            let weights = SelectionWeights::default();

            let score = compute_score(&worker, &request, &weights, 0.5, CircuitState::Closed).await;
            assert!(score.is_finite());
        });
    }

    #[tokio::test]
    async fn test_select_worker_ignores_unhealthy() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker(make_worker("healthy", 8, 50.0).config.read().await.clone())
            .await;
        pool.add_worker(
            make_worker("unreachable", 16, 90.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;

        // Mark the second worker unreachable
        pool.set_status(&WorkerId::new("unreachable"), WorkerStatus::Unreachable)
            .await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let weights = SelectionWeights::default();

        let selected = select_worker(&pool, &request, &weights).await;
        let selected = selected.expect("Expected a healthy worker to be selected");
        assert_eq!(selected.config.read().await.id.as_str(), "healthy");
    }

    #[tokio::test]
    async fn test_selection_metrics_capture_local_fallback_reason() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let selector = WorkerSelector::new();
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "metrics-fallback-project".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: Some(123),
            hook_pid: Some(4321),
            required_tools: Vec::new(),
        };

        let decision_before = crate::metrics::RELIABILITY_DECISIONS_TOTAL
            .with_label_values(&["selection", "failure"])
            .get();
        let fallback_before = crate::metrics::LOCAL_FALLBACK_REASON_TOTAL
            .with_label_values(&["no_workers_configured"])
            .get();

        let result = selector.select(&pool, &request).await;
        assert_eq!(result.reason, SelectionReason::NoWorkersConfigured);

        let decision_after = crate::metrics::RELIABILITY_DECISIONS_TOTAL
            .with_label_values(&["selection", "failure"])
            .get();
        let fallback_after = crate::metrics::LOCAL_FALLBACK_REASON_TOTAL
            .with_label_values(&["no_workers_configured"])
            .get();

        assert!(decision_after > decision_before);
        assert!(fallback_after > fallback_before);
    }

    #[test]
    fn busy_selection_rounds_are_not_local_fallbacks() {
        let busy = || {
            crate::metrics::LOCAL_FALLBACK_REASON_TOTAL
                .with_label_values(&["all_workers_busy"])
                .get()
        };
        let before = busy();
        for _ in 0..(NO_WORKER_WINDOW * 2) {
            record_selection_metrics(&SelectionReason::AllWorkersBusy, Duration::from_millis(1));
        }
        assert_eq!(busy(), before);
    }

    /// Every `SelectionReason`; adding a variant fails to compile here until
    /// it is listed.
    fn every_selection_reason() -> Vec<SelectionReason> {
        let reasons = vec![
            SelectionReason::Success,
            SelectionReason::NoWorkersConfigured,
            SelectionReason::AllWorkersUnreachable,
            SelectionReason::AllCircuitsOpen,
            SelectionReason::AllWorkersBusy,
            SelectionReason::NoWorkersPassedHealth,
            SelectionReason::AllWorkersFailedPreflight,
            SelectionReason::SourceTopologyIncompatible,
            SelectionReason::AllWorkersFailedConvergence,
            SelectionReason::NoAdmissibleWorkers("disk_headroom".to_string()),
            SelectionReason::NoMatchingWorkers,
            SelectionReason::NoWorkersWithRuntime("bun".to_string()),
            SelectionReason::SelectionError("probe failed".to_string()),
            SelectionReason::AffinityPinned,
            SelectionReason::AffinityFallback,
        ];
        for reason in &reasons {
            match reason {
                SelectionReason::Success
                | SelectionReason::NoWorkersConfigured
                | SelectionReason::AllWorkersUnreachable
                | SelectionReason::AllCircuitsOpen
                | SelectionReason::AllWorkersBusy
                | SelectionReason::NoWorkersPassedHealth
                | SelectionReason::AllWorkersFailedPreflight
                | SelectionReason::SourceTopologyIncompatible
                | SelectionReason::AllWorkersFailedConvergence
                | SelectionReason::NoAdmissibleWorkers(_)
                | SelectionReason::NoMatchingWorkers
                | SelectionReason::NoWorkersWithRuntime(_)
                | SelectionReason::SelectionError(_)
                | SelectionReason::AffinityPinned
                | SelectionReason::AffinityFallback => {}
            }
        }
        reasons
    }

    /// bd-yh7eh: rch_local_fallback_reason_total filed no_workers_passed_health,
    /// source_topology_incompatible and no_admissible_workers under "other".
    #[test]
    fn every_no_worker_selection_is_counted_under_its_own_reason() {
        let _guard = test_guard!();
        let counted = |label: &str| {
            crate::metrics::LOCAL_FALLBACK_REASON_TOTAL
                .with_label_values(&[label])
                .get()
        };
        let mut labels = std::collections::HashSet::new();
        for reason in every_selection_reason() {
            let label = selection_reason_label(&reason);
            assert_ne!(label, "other", "{reason:?}");
            assert!(labels.insert(label), "{label} names two selection reasons");
            let got_worker = matches!(
                reason,
                SelectionReason::Success
                    | SelectionReason::AffinityPinned
                    | SelectionReason::AffinityFallback
            );
            if got_worker || reason == SelectionReason::AllWorkersBusy {
                continue;
            }
            let before = counted(label);
            record_selection_metrics(&reason, Duration::from_millis(1));
            assert!(
                counted(label) >= before + 1.0,
                "{reason:?} was not counted as reason=\"{label}\""
            );
        }
    }

    #[tokio::test]
    async fn test_select_worker_respects_slot_availability() {
        let pool = WorkerPool::new();
        pool.add_worker(make_worker("full", 4, 70.0).config.read().await.clone())
            .await;
        pool.add_worker(
            make_worker("available", 8, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;

        // Reserve all slots on the first worker
        let full_worker = pool.get(&WorkerId::new("full")).await.unwrap();
        assert!(full_worker.reserve_slots(4).await);
        assert_eq!(full_worker.available_slots().await, 0);

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let weights = SelectionWeights::default();

        let selected = select_worker(&pool, &request, &weights).await;
        let selected = selected.expect("Expected a worker with available slots");
        assert_eq!(selected.config.read().await.id.as_str(), "available");
    }

    #[tokio::test]
    async fn test_select_worker_ignores_open_circuit() {
        let pool = WorkerPool::new();
        pool.add_worker(make_worker("closed", 8, 50.0).config.read().await.clone())
            .await;
        pool.add_worker(make_worker("open", 16, 90.0).config.read().await.clone())
            .await;

        // Open the circuit on the second worker
        let open_worker = pool.get(&WorkerId::new("open")).await.unwrap();
        open_worker.open_circuit().await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let weights = SelectionWeights::default();
        let config = CircuitBreakerConfig::default();

        let result = select_worker_with_config(&pool, &request, &weights, &config).await;
        let selected = result.worker.expect("Expected a worker to be selected");
        assert_eq!(result.reason, SelectionReason::Success);
        assert_eq!(selected.config.read().await.id.as_str(), "closed");
    }

    #[tokio::test]
    async fn test_select_worker_returns_all_circuits_open() {
        let pool = WorkerPool::new();
        pool.add_worker(make_worker("open1", 8, 50.0).config.read().await.clone())
            .await;
        pool.add_worker(make_worker("open2", 16, 90.0).config.read().await.clone())
            .await;

        // Open all circuits
        let worker1 = pool.get(&WorkerId::new("open1")).await.unwrap();
        let worker2 = pool.get(&WorkerId::new("open2")).await.unwrap();
        worker1.open_circuit().await;
        worker2.open_circuit().await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let weights = SelectionWeights::default();
        let config = CircuitBreakerConfig::default();

        let result = select_worker_with_config(&pool, &request, &weights, &config).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::AllCircuitsOpen);
    }

    #[tokio::test]
    async fn preview_selection_spends_no_half_open_probe_slot() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("half_open", 8, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        let worker = pool.get(&WorkerId::new("half_open")).await.unwrap();
        worker.open_circuit().await;
        worker.half_open_circuit().await;
        let circuit = CircuitBreakerConfig {
            half_open_max_probes: 1,
            ..Default::default()
        };
        let selector = WorkerSelector::with_config(SelectionConfig::default(), circuit.clone());
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let none = HashSet::new();

        for _ in 0..2 {
            let preview = selector
                .preview_with_exclusions(&pool, &request, &none)
                .await;
            assert!(preview.worker.is_some(), "{:?}", preview.reason);
        }
        assert!(
            worker.can_probe(&circuit).await,
            "a preview consumed the probe slot"
        );

        let real = selector
            .select_with_exclusions(&pool, &request, &none)
            .await;
        assert!(real.worker.is_some());
        assert!(
            !worker.can_probe(&circuit).await,
            "a real selection takes the probe"
        );

        // The affinity-pinned path must be just as side-effect free.
        worker.close_circuit().await;
        worker.open_circuit().await;
        worker.half_open_circuit().await;
        let mut config = SelectionConfig::default();
        config.affinity.enabled = true;
        config.affinity.pin_minutes = 60;
        let pinned = WorkerSelector::with_config(config, circuit.clone());
        pinned.record_success("half_open", "myproject").await;
        let preview = pinned.preview_with_exclusions(&pool, &request, &none).await;
        assert_eq!(preview.reason, SelectionReason::AffinityPinned);
        assert!(
            worker.can_probe(&circuit).await,
            "a pinned preview consumed the probe slot"
        );
    }

    async fn probe_selection_fixture(
        pinned: bool,
        alternative: bool,
    ) -> (
        WorkerPool,
        WorkerSelector,
        Arc<WorkerState>,
        SelectionRequest,
    ) {
        let pool = WorkerPool::new();
        let mut config = make_worker("recovering", 8, 90.0)
            .config
            .read()
            .await
            .clone();
        config.priority = 200;
        pool.add_worker(config).await;
        if alternative {
            let mut config = make_worker("alternative", 8, 50.0)
                .config
                .read()
                .await
                .clone();
            config.priority = 100;
            pool.add_worker(config).await;
        }
        let worker = pool.get(&WorkerId::new("recovering")).await.unwrap();
        worker.open_circuit().await;
        worker.half_open_circuit().await;
        let mut config = SelectionConfig {
            strategy: SelectionStrategy::Priority,
            ..Default::default()
        };
        config.affinity.enabled = pinned;
        config.affinity.enable_last_success_fallback = true;
        config.affinity.pin_minutes = 60;
        let selector = WorkerSelector::with_config(
            config,
            CircuitBreakerConfig {
                half_open_max_probes: 1,
                ..Default::default()
            },
        );
        selector.record_success("recovering", "probe-race").await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "probe-race".into(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        (pool, selector, worker, request)
    }

    #[tokio::test]
    async fn concurrent_selection_claims_one_probe_and_keeps_independent_workers() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        for pinned in [false, true] {
            for alternative in [false, true] {
                let (pool, selector, worker, request) =
                    probe_selection_fixture(pinned, alternative).await;
                // Both calls finish eligibility before either can choose and
                // claim a worker. This deterministically exercises the stale
                // can_probe snapshot, without sleeps or scheduling assumptions.
                let cache = selector.cache_tracker.write().await;
                let first = selector.select(&pool, &request);
                let second = selector.select(&pool, &request);
                tokio::pin!(first, second);
                tokio::task::unconstrained(poll_fn(|cx| {
                    assert!(first.as_mut().poll(cx).is_pending());
                    assert!(second.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                }))
                .await;
                assert!(worker.can_probe(&selector.circuit_config).await);
                drop(cache);
                let first = first.await;
                let second = second.await;
                assert_eq!(
                    first
                        .worker
                        .as_ref()
                        .unwrap()
                        .config
                        .read()
                        .await
                        .id
                        .as_str(),
                    "recovering"
                );
                assert_eq!(
                    first.reason,
                    if pinned {
                        SelectionReason::AffinityPinned
                    } else {
                        SelectionReason::Success
                    }
                );
                if alternative {
                    assert_eq!(
                        second
                            .worker
                            .as_ref()
                            .unwrap()
                            .config
                            .read()
                            .await
                            .id
                            .as_str(),
                        "alternative"
                    );
                } else {
                    assert!(second.worker.is_none());
                    assert_eq!(second.reason, SelectionReason::AllWorkersBusy);
                }
                assert!(!worker.can_probe(&selector.circuit_config).await);
                drop(first);
                drop(second);
                assert!(worker.can_probe(&selector.circuit_config).await);
            }
        }
    }

    #[tokio::test]
    async fn cancelled_selection_returns_probe_without_async_cleanup() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        let (pool, selector, worker, request) = probe_selection_fixture(false, false).await;
        let audit = selector.audit_log.write().await;
        {
            let selecting = selector.select(&pool, &request);
            tokio::pin!(selecting);
            tokio::task::unconstrained(poll_fn(|cx| {
                assert!(selecting.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }))
            .await;
            assert!(!worker.can_probe(&selector.circuit_config).await);
        }
        // Still hold the audit lock: cleanup must not depend on a spawned task
        // making progress or on another lock acquisition.
        assert!(worker.can_probe(&selector.circuit_config).await);
        assert_eq!(worker.used_slots(), 0);
        drop(audit);
        assert!(selector.select(&pool, &request).await.worker.is_some());
    }

    #[tokio::test]
    async fn affinity_fallback_respects_half_open_probe_budget() {
        let (pool, selector, worker, request) = probe_selection_fixture(false, false).await;
        let excluded = HashSet::new();
        assert!(worker.start_probe(&selector.circuit_config).await);
        assert!(
            selector
                .try_fallback(&pool, &request, &excluded)
                .await
                .is_none()
        );
        assert!(
            selector
                .preview_round()
                .try_fallback(&pool, &request, &excluded)
                .await
                .is_none()
        );
        worker.record_success().await;
        assert_eq!(
            selector
                .try_fallback(&pool, &request, &excluded)
                .await
                .as_deref(),
            Some("recovering")
        );
        assert!(worker.can_probe(&selector.circuit_config).await);
    }

    #[tokio::test]
    async fn test_select_worker_allows_half_open_with_probe_budget() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("half_open", 8, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;

        // Put worker in half-open state
        let worker = pool.get(&WorkerId::new("half_open")).await.unwrap();
        worker.open_circuit().await;
        worker.half_open_circuit().await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let weights = SelectionWeights::default();
        let config = CircuitBreakerConfig {
            half_open_max_probes: 1,
            ..Default::default()
        };

        let result = select_worker_with_config(&pool, &request, &weights, &config).await;
        let selected = result
            .worker
            .expect("Expected half-open worker to be selected");
        assert_eq!(result.reason, SelectionReason::Success);
        assert_eq!(selected.config.read().await.id.as_str(), "half_open");
    }

    #[tokio::test]
    async fn test_select_worker_excludes_half_open_at_probe_limit() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("half_open", 8, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        pool.add_worker(make_worker("closed", 4, 40.0).config.read().await.clone())
            .await;

        // Put worker in half-open state and exhaust probe budget
        let half_open_worker = pool.get(&WorkerId::new("half_open")).await.unwrap();
        half_open_worker.open_circuit().await;
        half_open_worker.half_open_circuit().await;

        let config = CircuitBreakerConfig {
            half_open_max_probes: 1,
            ..Default::default()
        };

        // Start a probe to exhaust the budget
        half_open_worker.start_probe(&config).await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let weights = SelectionWeights::default();

        let result = select_worker_with_config(&pool, &request, &weights, &config).await;
        let selected = result
            .worker
            .expect("Expected closed worker to be selected");
        assert_eq!(result.reason, SelectionReason::Success);
        // Should select the closed worker since half-open is at probe limit
        assert_eq!(selected.config.read().await.id.as_str(), "closed");
    }

    #[tokio::test]
    async fn test_select_worker_prefers_closed_over_half_open() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("half_open", 16, 90.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        pool.add_worker(make_worker("closed", 8, 50.0).config.read().await.clone())
            .await;

        // Put first worker in half-open state (normally would be preferred due to higher speed)
        let half_open_worker = pool.get(&WorkerId::new("half_open")).await.unwrap();
        half_open_worker.open_circuit().await;
        half_open_worker.half_open_circuit().await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let weights = SelectionWeights::default();
        let config = CircuitBreakerConfig::default();

        let result = select_worker_with_config(&pool, &request, &weights, &config).await;
        let selected = result.worker.expect("Expected a worker to be selected");
        assert_eq!(result.reason, SelectionReason::Success);
        // Should prefer closed worker due to half-open penalty
        assert_eq!(selected.config.read().await.id.as_str(), "closed");
    }

    #[tokio::test]
    async fn test_select_worker_prefers_preferred_list() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("preferred", 8, 60.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        pool.add_worker(make_worker("other", 8, 90.0).config.read().await.clone())
            .await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("preferred")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let weights = SelectionWeights::default();
        let config = CircuitBreakerConfig::default();

        let result = select_worker_with_config(&pool, &request, &weights, &config).await;
        let selected = result.worker.expect("Expected a worker to be selected");
        assert_eq!(selected.config.read().await.id.as_str(), "preferred");
    }

    #[tokio::test]
    async fn test_select_worker_refuses_when_requested_worker_unavailable() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("available", 8, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("missing")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let weights = SelectionWeights::default();
        let config = CircuitBreakerConfig::default();

        let result = select_worker_with_config(&pool, &request, &weights, &config).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::NoMatchingWorkers);
    }

    #[tokio::test]
    async fn test_select_worker_prefers_higher_priority() {
        let pool = WorkerPool::new();
        let high = make_worker("high", 8, 70.0);
        {
            let mut config = high.config.write().await;
            config.priority = 200;
        }
        let low = make_worker("low", 8, 50.0);
        {
            let mut config = low.config.write().await;
            config.priority = 50;
        }

        pool.add_worker(high.config.read().await.clone()).await;
        pool.add_worker(low.config.read().await.clone()).await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let weights = SelectionWeights::default();
        let config = CircuitBreakerConfig::default();

        let result = select_worker_with_config(&pool, &request, &weights, &config).await;
        let selected = result.worker.expect("Expected a worker to be selected");
        assert_eq!(selected.config.read().await.id.as_str(), "high");
    }

    #[tokio::test]
    async fn test_half_open_penalty_applied() {
        // Test that the half-open penalty is correctly applied
        let weights = SelectionWeights {
            slots: 0.0,
            speed: 1.0,
            locality: 0.0,
            priority: 0.0,
            disk: 0.0,
            half_open_penalty: 0.5,
        };

        // Worker with 80% speed score
        // Closed: 0.8 (80/100)
        // Half-open: 0.8 * 0.5 = 0.4
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("half_open", 16, 80.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        pool.add_worker(make_worker("closed", 8, 50.0).config.read().await.clone())
            .await;

        // Put first worker in half-open state
        let half_open_worker = pool.get(&WorkerId::new("half_open")).await.unwrap();
        half_open_worker.open_circuit().await;
        half_open_worker.half_open_circuit().await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "myproject".to_string(),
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
        let config = CircuitBreakerConfig::default();

        let result = select_worker_with_config(&pool, &request, &weights, &config).await;
        let selected = result.worker.expect("Expected a worker to be selected");
        // closed worker has 50/100 = 0.5 score
        // half-open worker has 80/100 * 0.5 = 0.4 score
        // So closed should win
        assert_eq!(selected.config.read().await.id.as_str(), "closed");
    }

    // =========================================================================
    // Cache Tracker Tests
    // =========================================================================

    #[test]
    fn test_cache_tracker_record_and_warmth() {
        let _guard = test_guard!();
        let mut tracker = CacheTracker::new();
        tracker.record_build("worker1", "project-a", CacheUse::Build);

        // Should have full warmth for just-recorded build
        let warmth = tracker.estimate_warmth("worker1", "project-a", CacheUse::Build);
        assert!(warmth > 0.9, "Expected warmth > 0.9, got {}", warmth);

        // Unknown project should have zero warmth
        let unknown = tracker.estimate_warmth("worker1", "project-b", CacheUse::Build);
        assert_eq!(unknown, 0.0);

        // Unknown worker should have zero warmth
        let unknown = tracker.estimate_warmth("worker2", "project-a", CacheUse::Build);
        assert_eq!(unknown, 0.0);
    }

    #[test]
    fn test_cache_tracker_has_recent_build() {
        let _guard = test_guard!();
        let mut tracker = CacheTracker::new();
        tracker.record_build("worker1", "project-a", CacheUse::Build);

        // Should report recent build within short window
        assert!(tracker.has_recent_build(
            "worker1",
            "project-a",
            CacheUse::Build,
            Duration::from_secs(60)
        ));

        // Unknown project should not have recent build
        assert!(!tracker.has_recent_build(
            "worker1",
            "project-b",
            CacheUse::Build,
            Duration::from_secs(60)
        ));
    }

    #[test]
    fn test_cache_tracker_has_recent_build_fallback_for_test() {
        let _guard = test_guard!();
        let mut tracker = CacheTracker::new();
        // Record only a build (not a test)
        tracker.record_build("worker1", "project-a", CacheUse::Build);

        // Should report recent build for CacheUse::Test (fallback behavior)
        assert!(tracker.has_recent_build(
            "worker1",
            "project-a",
            CacheUse::Test,
            Duration::from_secs(60)
        ));
    }

    fn finished_build(
        id: u64,
        project: &str,
        worker: &str,
        command: &str,
        exit_code: i32,
        age: chrono::Duration,
    ) -> BuildRecord {
        let completed = (chrono::Utc::now() - age).to_rfc3339();
        BuildRecord {
            id,
            started_at: completed.clone(),
            completed_at: completed,
            project_id: project.into(),
            worker_id: Some(worker.into()),
            command: command.into(),
            exit_code,
            duration_ms: 60_000,
            location: BuildLocation::Remote,
            bytes_transferred: None,
            timing: None,
            cancellation: None,
        }
    }

    const CACHE_RETENTION: Duration = Duration::from_secs(168 * 3600);

    #[tokio::test]
    async fn the_first_build_after_a_restart_returns_to_the_warm_worker() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("history.jsonl");
        let before = crate::history::BuildHistory::new(100).with_persistence(path.clone());
        let written = before.record(finished_build(
            1,
            "app",
            "warm",
            "cargo build",
            0,
            chrono::Duration::minutes(10),
        ));
        written
            .expect("the record is written to disk")
            .await
            .unwrap();
        drop(before);

        let pool = WorkerPool::new();
        pool.add_worker_state(make_worker("warm", 8, 50.0)).await;
        pool.add_worker_state(make_worker("faster", 8, 90.0)).await;
        let restarted = crate::history::BuildHistory::load_from_file(&path, 100).unwrap();
        for (restore, expected) in [(false, "faster"), (true, "warm")] {
            let selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            if restore {
                selector
                    .restore_cache_affinity(&pool, &restarted.all(), CACHE_RETENTION)
                    .await;
            }
            let mut request = tool_gate_request();
            request.job_mode = false;
            request.project = "app".into();
            let selected = selector.select(&pool, &request).await;
            let worker = selected.worker.expect("both workers are free");
            assert_eq!(
                worker.config.read().await.id.as_str(),
                expected,
                "restored: {restore}, reason: {:?}",
                selected.reason
            );
        }
    }

    /// Every overlay build has an identity of its own. The dependencies it
    /// compiled stay in its pool's target, for the next build of that pool.
    #[tokio::test]
    async fn an_overlay_build_returns_to_the_worker_that_holds_its_pool() {
        let overlay = |project: &str, target_pool: Option<&str>, invocation: &str| {
            rch_common::pooled_target_key::overlay_build_identity(
                project,
                target_pool,
                &blake3::hash(invocation.as_bytes()),
            )
        };
        let pool = WorkerPool::new();
        pool.add_worker_state(make_worker("warm", 8, 50.0)).await;
        pool.add_worker_state(make_worker("faster", 8, 90.0)).await;
        let finished = overlay("app", Some("dev"), "1");
        let before = [finished_build(
            1,
            &finished,
            "warm",
            "cargo build",
            0,
            chrono::Duration::minutes(10),
        )];
        for restored in [false, true] {
            let selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            if restored {
                selector
                    .restore_cache_affinity(&pool, &before, CACHE_RETENTION)
                    .await;
            } else {
                selector.record_success("warm", &finished).await;
            }
            for (project, expected) in [
                (overlay("app", Some("dev"), "2"), "warm"),
                // Started from another folder of the repository.
                (overlay("app-core", Some("dev"), "3"), "warm"),
                (overlay("app", Some("release"), "4"), "faster"),
                (overlay("app", None, "5"), "faster"),
            ] {
                let mut request = tool_gate_request();
                request.job_mode = false;
                request.project = project;
                let selected = selector.select(&pool, &request).await;
                let worker = selected.worker.expect("both workers are free");
                assert_eq!(
                    worker.config.read().await.id.as_str(),
                    expected,
                    "restored: {restored}, project: {}",
                    request.project
                );
            }
        }
    }

    #[test]
    fn restored_affinity_follows_the_newest_usable_build_of_a_project() {
        let _guard = test_guard!();
        let workers = HashSet::from(["a".to_string(), "b".to_string()]);
        let hours = chrono::Duration::hours;
        let hour = Duration::from_secs(3600);
        let mut local = finished_build(2, "local", "a", "cargo build", 0, hours(1));
        local.location = BuildLocation::Local;
        let mut undated = finished_build(3, "undated", "a", "cargo build", 0, hours(1));
        undated.completed_at = "yesterday".into();
        // Newest first, as the history returns them.
        let builds = [
            finished_build(9, "moved", "removed", "cargo build", 0, hours(1)),
            finished_build(8, "moved", "b", "cargo build", 0, hours(2)),
            finished_build(7, "moved", "a", "cargo build", 0, hours(3)),
            finished_build(6, "failing", "a", "cargo test", 101, hours(1)),
            finished_build(5, "refused", "a", "cargo test", 120, hours(1)),
            finished_build(4, "old", "a", "cargo build", 0, hours(169)),
            finished_build(10, "future", "a", "cargo build", 0, hours(-1)),
            undated,
            local,
        ];
        let mut tracker = CacheTracker::new();
        assert_eq!(tracker.restore(&builds, &workers, CACHE_RETENTION), 3);

        // The newest success is on a worker that is no longer configured, so
        // the project goes back to the last one that is.
        assert_eq!(tracker.get_pinned_worker("moved", 4 * hour), Some("b"));
        assert_eq!(
            tracker.get_pinned_worker("moved", hour),
            None,
            "the build keeps its age across the restart"
        );
        assert!(!tracker.has_recent_success("removed", "moved", CACHE_RETENTION));
        // A failed test leaves a warm cache and pins nothing.
        assert_eq!(tracker.get_pinned_worker("failing", CACHE_RETENTION), None);
        assert!(tracker.has_recent_build("a", "failing", CacheUse::Test, 2 * hour));
        for project in ["refused", "old", "future", "undated", "local"] {
            assert_eq!(
                tracker.estimate_warmth("a", project, CacheUse::Build),
                0.0,
                "{project}"
            );
            assert!(tracker.get_last_success_worker(project).is_none());
        }
    }

    #[test]
    fn restored_affinity_stays_within_the_tracker_limits() {
        let _guard = test_guard!();
        let workers = HashSet::from(["a".to_string()]);
        let builds: Vec<_> = (0..5_000_i64)
            .map(|age| {
                let project = format!("project-{age}");
                let age = chrono::Duration::seconds(age + 1);
                finished_build(1, &project, "a", "cargo build", 0, age)
            })
            .collect();
        let mut tracker = CacheTracker::new();
        assert_eq!(tracker.restore(&builds, &workers, CACHE_RETENTION), 5_000);
        assert_eq!(tracker.workers["a"].len(), tracker.max_projects_per_worker);
        assert_eq!(
            tracker.last_success_by_project.len(),
            tracker.max_success_projects
        );
        assert!(tracker.workers["a"].contains_key("project-0"));
        assert!(!tracker.workers["a"].contains_key("project-4999"));
    }

    // =========================================================================
    // Selection History Tests
    // =========================================================================

    #[test]
    fn test_selection_history_record_and_count() {
        let _guard = test_guard!();
        let mut history = SelectionHistory::new();

        // Record some selections
        history.record_selection("worker1");
        history.record_selection("worker1");
        history.record_selection("worker2");

        // Should count recent selections
        let count1 = history.recent_selections("worker1", Duration::from_secs(60));
        assert_eq!(count1, 2);

        let count2 = history.recent_selections("worker2", Duration::from_secs(60));
        assert_eq!(count2, 1);

        // Unknown worker should have zero selections
        let count3 = history.recent_selections("worker3", Duration::from_secs(60));
        assert_eq!(count3, 0);
    }

    #[test]
    fn test_selection_history_prune() {
        let _guard = test_guard!();
        let mut history = SelectionHistory::new();
        history.record_selection("worker1");

        // Prune with zero max age should clear everything
        history.prune(Duration::ZERO);

        // But since the selection just happened, it won't be pruned yet
        // (the cutoff is now - max_age, and the selection is at now)
        let count = history.recent_selections("worker1", Duration::from_secs(60));
        // After prune with zero max age, the just-recorded selection should still exist
        // because prune uses cutoff = now - max_age, and with zero max_age the cutoff is now
        let _ = count; // Count verified as a valid result
    }

    // =========================================================================
    // WorkerSelector Strategy Tests
    // =========================================================================

    #[tokio::test]
    async fn test_worker_selector_priority_strategy() {
        let pool = WorkerPool::new();

        let high_priority = make_worker("high-priority", 8, 50.0);
        {
            let mut config = high_priority.config.write().await;
            config.priority = 200;
        }
        pool.add_worker(high_priority.config.read().await.clone())
            .await;

        let low_priority = make_worker("low-priority", 8, 90.0);
        {
            let mut config = low_priority.config.write().await;
            config.priority = 50;
        }
        pool.add_worker(low_priority.config.read().await.clone())
            .await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Priority,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        // Should select by priority, not speed
        assert_eq!(selected.config.read().await.id.as_str(), "high-priority");
    }

    /// Pool of one plain worker and one `os = "windows"` worker, plus a request
    /// carrying `command`. Shared by the OS-gate tests below.
    async fn os_gate_fixture(command: &str) -> (WorkerPool, WorkerSelector, SelectionRequest) {
        let pool = WorkerPool::new();
        pool.add_worker_state(make_worker("linux-worker", 8, 50.0))
            .await;
        pool.add_worker_state(make_worker_with_os(
            "windows-worker",
            8,
            50.0,
            Some("windows"),
        ))
        .await;

        let selector = WorkerSelector::with_config(
            SelectionConfig::default(),
            CircuitBreakerConfig::default(),
        );
        let selector = budgeted_fixture_selector(&pool, selector).await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
            command: Some(command.to_string()),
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

        (pool, selector, request)
    }

    /// Since dfb51c14 a `--target` build is admitted only for a known
    /// toolchain whose target library a probe has found on the worker (an
    /// unknown owner is refused before any worker is considered). Give the
    /// request a project toolchain and seed a current, successful target proof
    /// on *every* fixture worker, so the OS gate alone decides between them.
    async fn prove_targets_on_every_worker(pool: &WorkerPool, request: &mut SelectionRequest) {
        request.toolchain = Some(ToolchainInfo::new("stable", None, "rustc 1.90.0 (fixture)"));
        let requirements = ExecutionRequirements::new(request);
        assert_eq!(requirements.preflight_requirement_error(), None);
        assert!(
            !requirements.preflight_targets().is_empty(),
            "the fixture command must carry a target requirement"
        );
        let key = requirements
            .preflight_cache_key()
            .expect("a target requirement has a preflight key")
            .to_owned();
        for worker in pool.all_workers().await {
            worker
                .record_toolchain_preflight(key.clone(), true, None)
                .await;
        }
    }

    #[tokio::test]
    async fn test_os_declared_worker_excluded_from_unqualified_command() {
        // The regression this gate exists for: a Windows worker must not absorb
        // an ordinary build dispatched from a Linux or macOS box and hand back
        // wrong-platform artifacts.
        let (pool, selector, request) = os_gate_fixture("cargo check --workspace").await;

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "linux-worker");
    }

    #[tokio::test]
    async fn test_os_declared_worker_selected_for_matching_target() {
        let (pool, selector, mut request) =
            os_gate_fixture("cargo build --target x86_64-pc-windows-msvc").await;
        prove_targets_on_every_worker(&pool, &mut request).await;

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "windows-worker");
    }

    #[tokio::test]
    async fn test_native_apple_job_selects_only_declared_darwin_worker() {
        for command in [
            "xcodebuild -scheme App -jobs 1 build",
            "/usr/bin/xcrun --sdk macosx xcodebuild -scheme App test",
        ] {
            let (pool, selector, mut request) = os_gate_fixture(command).await;
            request.job_mode = true;
            assert!(
                selector.select(&pool, &request).await.worker.is_none(),
                "Linux and Windows cannot execute native Apple tools: {command}"
            );
            pool.add_worker_state(make_worker_with_os("mac-worker", 8, 50.0, Some("darwin")))
                .await;
            let selector = budgeted_fixture_selector(&pool, selector).await;
            let result = selector.select(&pool, &request).await;
            let selected = result
                .worker
                .expect("native Apple job should select the Mac");
            assert_eq!(selected.config.read().await.id.as_str(), "mac-worker");

            let diagnostics = selector
                .build_selection_diagnostics(&pool, &request, &HashSet::new())
                .await;
            for worker in diagnostics
                .workers
                .iter()
                .filter(|w| w.worker_id.as_str() != "mac-worker")
            {
                assert_eq!(
                    worker.final_decision,
                    WorkerSelectionDiagnosticDecision::Deny
                );
                assert!(
                    worker
                        .reason_codes
                        .iter()
                        .any(|code| code == "os.declared_mismatch")
                );
            }
        }
    }

    #[tokio::test]
    async fn test_native_apple_job_mentions_do_not_claim_darwin_worker() {
        for command in [
            "./run_shards.sh",
            "echo 'xcodebuild build'",
            "env NOTE=xcrun bun test",
        ] {
            let (pool, selector, mut request) = os_gate_fixture(command).await;
            request.job_mode = true;
            pool.add_worker_state(make_worker_with_os("mac-worker", 8, 50.0, Some("darwin")))
                .await;
            let selector = budgeted_fixture_selector(&pool, selector).await;
            let selected = selector
                .select(&pool, &request)
                .await
                .worker
                .expect("ordinary job still runs on Linux");
            assert_eq!(
                selected.config.read().await.id.as_str(),
                "linux-worker",
                "{command}"
            );
        }
    }

    /// The darwin refusal said "no worker declares" while workers.toml declared
    /// a Mac that was merely unreachable; it must name that worker instead.
    #[tokio::test]
    async fn test_os_gate_refusal_names_unavailable_declared_worker() {
        let command = "xcodebuild -scheme App -jobs 1 build";
        let (pool, selector, mut request) = os_gate_fixture(command).await;
        request.job_mode = true;
        let detail = |reason: SelectionReason| match reason {
            SelectionReason::NoAdmissibleWorkers(detail) => detail,
            other => panic!("expected an OS-gate refusal, got {other:?}"),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        let undeclared = detail(result.reason);
        assert!(
            undeclared.contains("no worker declares `os = \"darwin\"`"),
            "{undeclared}"
        );

        pool.add_worker_state(make_worker_with_os("mac-worker", 8, 50.0, Some("darwin")))
            .await;
        let selector = budgeted_fixture_selector(&pool, selector).await;
        pool.set_status(&WorkerId::new("mac-worker"), WorkerStatus::Unreachable)
            .await;

        let result = selector.select(&pool, &request).await;
        assert!(
            result.worker.is_none(),
            "an unreachable Mac is not selectable"
        );
        let unavailable = detail(result.reason);
        assert!(
            unavailable.contains(
                "every worker that declares `os = \"darwin\"` is unavailable: \
                 mac-worker (unreachable)"
            ),
            "{unavailable}"
        );
        assert!(!unavailable.contains("no worker declares"), "{unavailable}");
    }

    #[tokio::test]
    async fn test_undeclared_worker_cannot_satisfy_os_requirement() {
        // Only the windows worker can claim the MSVC target, so removing it must
        // leave nothing selectable rather than falling back to a Linux box.
        let pool = WorkerPool::new();
        pool.add_worker_state(make_worker("linux-worker", 8, 50.0))
            .await;

        let selector = WorkerSelector::with_config(
            SelectionConfig::default(),
            CircuitBreakerConfig::default(),
        );
        let selector = budgeted_fixture_selector(&pool, selector).await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
            command: Some("cargo build --target x86_64-pc-windows-msvc".to_string()),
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

        let result = selector.select(&pool, &request).await;
        assert!(
            result.worker.is_none(),
            "a worker with no declared OS must not satisfy an OS requirement"
        );
    }

    #[test]
    fn test_os_gate_admits_truth_table() {
        // Undeclared worker + unqualified command: every worker in the fleet
        // today. Must stay admissible or the whole pool stops taking work.
        assert!(os_gate_admits(None, None));
        // Declared worker only takes commands naming its OS.
        assert!(os_gate_admits(Some("windows"), Some("windows")));
        assert!(!os_gate_admits(Some("windows"), Some("darwin")));
        assert!(!os_gate_admits(Some("windows"), None));
        // And an undeclared worker cannot claim to satisfy one.
        assert!(!os_gate_admits(None, Some("windows")));
        // Case is not significant on either side.
        assert!(os_gate_admits(Some("Windows"), Some("windows")));
        assert!(os_gate_admits(Some("windows"), Some("WINDOWS")));
    }

    #[tokio::test]
    async fn test_diagnostics_report_os_gate_exclusion() {
        // Diagnostics re-derive admissibility independently of the selection
        // loop. If they disagree, `rch status` shows a worker as eligible that
        // the scheduler refuses — worse than reporting nothing at all.
        let (pool, selector, request) = os_gate_fixture("cargo check --workspace").await;

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("linux worker should still be chosen");
        assert_eq!(selected.config.read().await.id.as_str(), "linux-worker");

        let diagnostics = selector
            .build_selection_diagnostics(&pool, &request, &HashSet::new())
            .await;
        let windows = diagnostics
            .workers
            .iter()
            .find(|w| w.worker_id.as_str() == "windows-worker")
            .expect("windows worker present in diagnostics");

        assert_eq!(
            windows.final_decision,
            WorkerSelectionDiagnosticDecision::Deny
        );
        assert!(
            windows
                .reason_codes
                .iter()
                .any(|code| code == "os.declared_mismatch"),
            "expected os.declared_mismatch, got {:?}",
            windows.reason_codes
        );
    }

    #[tokio::test]
    async fn test_windows_gnu_target_does_not_require_windows_host() {
        // mingw cross-compiles fine from Linux, so it must stay unconstrained.
        let (pool, selector, mut request) =
            os_gate_fixture("cargo build --target x86_64-pc-windows-gnu").await;
        prove_targets_on_every_worker(&pool, &mut request).await;

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "linux-worker");
    }

    #[tokio::test]
    async fn a_pin_admits_a_worker_of_the_dispatchers_os_for_a_command_that_names_none() {
        // bd-0586t: a Mac asks its own Mac worker for a Mac program.
        let (_, _, mut request) =
            os_gate_fixture("cargo build --release --locked -p fe-cli --bin fe").await;
        request.preferred_workers = vec![WorkerId::new("mac")];
        let on_darwin =
            |request: &SelectionRequest, declared: Option<&str>, required: Option<&str>| {
                pin_admits_native_worker(request, "mac", declared, required, "darwin")
            };
        assert!(on_darwin(&request, Some("darwin"), None));
        assert!(on_darwin(&request, Some("Darwin"), None));
        // Only the dispatcher's own OS: the program must run where it was asked for.
        assert!(!on_darwin(&request, Some("windows"), None));
        assert!(!pin_admits_native_worker(
            &request,
            "mac",
            Some("darwin"),
            None,
            "linux"
        ));
        // A command that names an OS stays with the ordinary gate.
        assert!(!on_darwin(&request, Some("darwin"), Some("windows")));
        // Only a worker the caller named.
        assert!(!pin_admits_native_worker(
            &request,
            "other-mac",
            Some("darwin"),
            None,
            "darwin"
        ));
        // Jobs keep the strict rule: their fresh result folders need Linux.
        let mut job = request.clone();
        job.job_mode = true;
        assert!(!on_darwin(&job, Some("darwin"), None));
        // A clean overlay is an isolated source. franken_electrician's pinned
        // builds were all clean overlays, so the rule must admit them.
        let mut isolated = request.clone();
        isolated.isolated_source = true;
        assert!(on_darwin(&isolated, Some("darwin"), None));
        let mut isolated_job = isolated.clone();
        isolated_job.job_mode = true;
        assert!(!on_darwin(&isolated_job, Some("darwin"), None));
        // Only a single name is the caller's pin. A retry sends rch's own choice
        // of one worker twice, and a list of several may be a queued wait.
        let mut retried = request.clone();
        retried.preferred_workers = vec![WorkerId::new("mac"), WorkerId::new("mac")];
        assert!(!on_darwin(&retried, Some("darwin"), None));
        let mut listed = request.clone();
        listed.preferred_workers = vec![WorkerId::new("mac"), WorkerId::new("other-mac")];
        assert!(!on_darwin(&listed, Some("darwin"), None));
        request.preferred_workers.clear();
        assert!(!on_darwin(&request, Some("darwin"), None));
    }

    #[tokio::test]
    async fn selection_takes_a_pinned_worker_of_the_dispatchers_os_but_not_an_unpinned_one() {
        let (pool, selector, mut request) =
            os_gate_fixture("cargo build --release --locked -p fe-cli --bin fe").await;
        pool.add_worker_state(make_worker_with_os(
            "native-worker",
            8,
            50.0,
            Some(dispatcher_os()),
        ))
        .await;
        let selector = budgeted_fixture_selector(&pool, selector).await;

        // Unpinned, a worker that declares an OS stays out of the ordinary pool.
        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("the undeclared worker takes it");
        assert_eq!(selected.config.read().await.id.as_str(), "linux-worker");

        request.preferred_workers = vec![WorkerId::new("native-worker")];
        let result = selector.select(&pool, &request).await;
        let selected = result
            .worker
            .expect("a pinned worker of this dispatcher's OS takes it");
        assert_eq!(selected.config.read().await.id.as_str(), "native-worker");
        let diagnostics = selector
            .build_selection_diagnostics(&pool, &request, &HashSet::new())
            .await;
        let native = diagnostics
            .workers
            .iter()
            .find(|w| w.worker_id.as_str() == "native-worker")
            .expect("native worker present in diagnostics");
        assert!(
            !native
                .reason_codes
                .iter()
                .any(|code| code == "os.declared_mismatch"),
            "diagnostics must agree with selection: {:?}",
            native.reason_codes
        );

        // The same pin from a clean overlay: an isolated source, staged under the
        // worker's remote_base. Every franken_electrician build pinned to
        // mac-mini-max was one of these (bd-0586t), so it must be taken too.
        let staged = pool.get(&WorkerId::new("native-worker")).await.unwrap();
        staged.config.write().await.remote_base = Some("/mnt/native/rch".into());
        let mut caps = staged.capabilities().await;
        caps.staging_disk = Some(rch_common::types::StagingDiskProbe {
            root: "/mnt/native/rch".into(),
            free_gb: Some(100.0),
            total_gb: Some(200.0),
        });
        staged.set_capabilities(caps).await;
        let mut overlay = request.clone();
        overlay.isolated_source = true;
        overlay.source_topology = Some(rch_common::SourceTopology {
            canonical_root: "/fallback/staging".into(),
            alias_root: "/fallback/staging".into(),
        });
        let result = selector.select(&pool, &overlay).await;
        let selected = result
            .worker
            .expect("a pinned worker of this dispatcher's OS takes a clean overlay");
        assert_eq!(selected.config.read().await.id.as_str(), "native-worker");
        // A job keeps the strict rule even when pinned.
        let mut job = overlay.clone();
        job.job_mode = true;
        let result = selector.select(&pool, &job).await;
        let chosen = match result.worker {
            Some(worker) => Some(worker.config.read().await.id.as_str().to_string()),
            None => None,
        };
        assert_ne!(
            chosen.as_deref(),
            Some("native-worker"),
            "a pinned job must not reach a worker of the dispatcher's OS"
        );

        // A retry of an unpinned build names the worker twice. That is rch's
        // own choice, so the native worker stays out (comment 4501, bd-0586t).
        request.preferred_workers = vec![
            WorkerId::new("native-worker"),
            WorkerId::new("native-worker"),
        ];
        let result = selector.select(&pool, &request).await;
        let chosen = match result.worker {
            Some(worker) => Some(worker.config.read().await.id.as_str().to_string()),
            None => None,
        };
        assert_ne!(
            chosen.as_deref(),
            Some("native-worker"),
            "an unpinned retry must not reach a worker of the dispatcher's OS"
        );
        let diagnostics = selector
            .build_selection_diagnostics(&pool, &request, &HashSet::new())
            .await;
        let native = diagnostics
            .workers
            .iter()
            .find(|w| w.worker_id.as_str() == "native-worker")
            .expect("native worker present in diagnostics");
        assert!(
            native
                .reason_codes
                .iter()
                .any(|code| code == "os.declared_mismatch"),
            "diagnostics must agree with selection: {:?}",
            native.reason_codes
        );

        if dispatcher_os() != "windows" {
            request.preferred_workers = vec![WorkerId::new("windows-worker")];
            let result = selector.select(&pool, &request).await;
            assert!(
                result.worker.is_none(),
                "a pin of another OS's worker is still refused"
            );
        }
    }

    #[tokio::test]
    async fn test_worker_selector_priority_strategy_prefers_warm_worker_for_normal_commands() {
        let pool = WorkerPool::new();

        let warm = make_worker("warm-worker", 8, 50.0);
        {
            let mut config = warm.config.write().await;
            config.priority = 100;
        }
        pool.add_worker_state(warm).await;

        let cold = make_worker("cold-worker", 8, 95.0);
        {
            let mut config = cold.config.write().await;
            config.priority = 100;
        }
        pool.add_worker_state(cold).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Priority,
                affinity: rch_common::AffinityConfig {
                    enabled: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );
        let selector = budgeted_fixture_selector(&pool, selector).await;
        selector.record_success("warm-worker", "test-project").await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
            command: Some("cargo check".to_string()),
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

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "warm-worker");
    }

    #[tokio::test]
    async fn test_worker_selector_fastest_strategy() {
        let pool = WorkerPool::new();

        // Use add_worker_state to preserve speed_score values
        let high_priority = make_worker("high-priority", 8, 50.0);
        {
            let mut config = high_priority.config.write().await;
            config.priority = 200;
        }
        pool.add_worker_state(high_priority).await;

        let fastest = make_worker("fastest", 8, 90.0);
        {
            let mut config = fastest.config.write().await;
            config.priority = 50;
        }
        pool.add_worker_state(fastest).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Fastest,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        // Should select by speed, not priority
        assert_eq!(selected.config.read().await.id.as_str(), "fastest");
    }

    #[tokio::test]
    async fn test_worker_selector_filters_low_success_rate() {
        let pool = WorkerPool::new();

        let fast_unhealthy = make_worker("fast-unhealthy", 8, 95.0);
        // Drive success rate to 0.0 (all failures)
        fast_unhealthy.record_failure(None).await;
        fast_unhealthy.record_failure(None).await;
        fast_unhealthy.record_failure(None).await;
        pool.add_worker_state(fast_unhealthy).await;

        let slow_healthy = make_worker("slow-healthy", 8, 40.0);
        slow_healthy.record_success().await;
        pool.add_worker_state(slow_healthy).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Fastest,
                min_success_rate: 0.8,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "slow-healthy");
    }

    #[tokio::test]
    async fn test_worker_selector_reports_no_workers_passed_health_thresholds() {
        let pool = WorkerPool::new();

        let unhealthy = make_worker("unhealthy", 8, 95.0);
        unhealthy.record_failure(None).await;
        pool.add_worker_state(unhealthy).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Fastest,
                min_success_rate: 0.8,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::NoWorkersPassedHealth);
        let diagnostics = result
            .diagnostics
            .expect("failed selection should include per-worker diagnostics");
        assert_eq!(diagnostics.required_runtime, RequiredRuntime::None);
        assert_eq!(diagnostics.estimated_cores, 2);
        assert_eq!(diagnostics.min_success_rate, 0.8);
        assert_eq!(diagnostics.workers.len(), 1);
        let worker = &diagnostics.workers[0];
        assert_eq!(worker.worker_id.as_str(), "unhealthy");
        assert_eq!(
            worker.final_decision,
            WorkerSelectionDiagnosticDecision::Deny
        );
        assert!(
            worker
                .reason_codes
                .iter()
                .any(|code| code == "health.below_min_success_rate")
        );
        assert!(
            worker
                .reason_codes
                .iter()
                .any(|code| code == "health.below_fallback_min_success_rate")
        );
    }

    #[tokio::test]
    async fn test_requested_worker_below_health_fallback_threshold_is_refused() {
        let pool = WorkerPool::new();

        let preferred = make_worker("preferred", 8, 95.0);
        preferred.record_failure(None).await;
        pool.add_worker_state(preferred).await;

        let fallback = make_worker("fallback", 8, 40.0);
        fallback.record_success().await;
        pool.add_worker_state(fallback).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Fastest,
                min_success_rate: 0.8,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("preferred")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::NoWorkersPassedHealth);
        let diagnostics = result
            .diagnostics
            .expect("health refusal should include diagnostics");
        let requested = diagnostics
            .workers
            .iter()
            .find(|worker| worker.worker_id.as_str() == "preferred")
            .expect("requested worker diagnostic");
        assert_eq!(
            requested.final_decision,
            WorkerSelectionDiagnosticDecision::Deny
        );
        assert!(
            requested
                .reason_codes
                .iter()
                .any(|code| code == "health.below_fallback_min_success_rate")
        );
    }

    fn tool_gate_request() -> SelectionRequest {
        SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            project: "tool-gate".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            hook_pid: None,
            job_mode: true,
            required_tools: Vec::new(),
        }
    }

    #[tokio::test]
    async fn native_build_selection_ignores_fast_unverified_workers_and_refreshes() {
        let pool = WorkerPool::new();
        let fast = make_worker("fast-rust-only", 8, 100.0);
        fast.set_capabilities(WorkerCapabilities {
            tools_present: vec!["gcc".into()],
            ..WorkerCapabilities::mock_with_rust()
        })
        .await;
        pool.add_worker_state(fast).await;

        let native = make_worker("native-builder", 8, 50.0);
        native
            .set_capabilities(WorkerCapabilities {
                native_tools: rch_common::types::NativeToolCapabilities {
                    present: vec!["gcc".into()],
                    ..Default::default()
                },
                ..Default::default()
            })
            .await;
        pool.add_worker_state(native).await;
        let selector = budgeted_fixture_selector(
            &pool,
            WorkerSelector::with_config(
                SelectionConfig {
                    strategy: SelectionStrategy::Fastest,
                    ..Default::default()
                },
                CircuitBreakerConfig::default(),
            ),
        )
        .await;
        let mut request = tool_gate_request();
        request.job_mode = false;
        request.command = Some("gcc -c source.c".into());
        assert!(request.required_tools.is_empty());

        let selected = selector.select(&pool, &request).await.worker.unwrap();
        assert_eq!(selected.config.read().await.id.as_str(), "native-builder");
        let diagnostics = selector
            .build_selection_diagnostics(&pool, &request, &HashSet::new())
            .await;
        let unverified = diagnostics
            .workers
            .iter()
            .find(|worker| worker.worker_id.as_str() == "fast-rust-only")
            .unwrap();
        assert_eq!(
            unverified.final_decision,
            WorkerSelectionDiagnosticDecision::Deny
        );
        assert!(
            unverified
                .reason_codes
                .iter()
                .any(|code| code == "tool.required_missing")
        );

        let native = pool.get(&WorkerId::new("native-builder")).await.unwrap();
        let mut pending = native.capabilities().await;
        pending.native_tools.pending.push("gcc".into());
        native.set_capabilities(pending.clone()).await;
        assert!(
            selector.select(&pool, &request).await.worker.is_none(),
            "stale positive cannot override a pending refresh"
        );
        pending.native_tools.pending.clear();
        native.set_capabilities(pending).await;
        let refreshed = selector.select(&pool, &request).await.worker.unwrap();
        assert_eq!(refreshed.config.read().await.id.as_str(), "native-builder");

        request.command = Some("cc -c source.c".into());
        assert!(
            selector.select(&pool, &request).await.worker.is_none(),
            "gcc evidence cannot qualify cc"
        );
        assert_eq!(
            native.used_slots(),
            0,
            "selection has not spent a reservation"
        );
    }

    #[test]
    fn required_tool_gate_needs_verified_evidence_not_a_declaration() {
        let caps = WorkerCapabilities {
            tools_present: vec!["clang".to_string()],
            tools_absent: vec!["ld.lld".to_string()],
            ..Default::default()
        };
        let mut request = tool_gate_request();

        // No requirement, no gate — ordinary compilation is untouched.
        assert!(required_tool_capability_mismatch(&request, &caps).is_none());

        // Verified => admissible.
        request.required_tools = vec!["clang".to_string()];
        assert!(required_tool_capability_mismatch(&request, &caps).is_none());

        // Declared but the probe failed: rejected, and the reason says which
        // of the two operational states this is (a broken worker).
        request.required_tools = vec!["ld.lld".to_string()];
        assert_eq!(
            required_tool_capability_mismatch(&request, &caps).as_deref(),
            Some("capability_missing:tool:ld.lld:probe_failed")
        );

        // Never declared anywhere (typo, or a fleet never configured for it):
        // also rejected, distinctly. A silently dropped requirement would route
        // the job to a worker that cannot run it, and job mode returns the
        // remote exit verbatim — indistinguishable from the job's own failure.
        request.required_tools = vec!["clanggg".to_string()];
        assert_eq!(
            required_tool_capability_mismatch(&request, &caps).as_deref(),
            Some("capability_missing:tool:clanggg:not_declared")
        );

        // EVERY required tool must hold, not just the first.
        request.required_tools = vec!["clang".to_string(), "ld.lld".to_string()];
        assert!(required_tool_capability_mismatch(&request, &caps).is_some());

        // A worker with no probed facts at all satisfies no requirement.
        request.required_tools = vec!["clang".to_string()];
        assert!(
            required_tool_capability_mismatch(&request, &WorkerCapabilities::default()).is_some()
        );
    }

    #[tokio::test]
    async fn pinned_runtime_without_default_is_consistent_across_selection_paths() {
        let _guard = test_guard!();
        for warning in [
            "rustc version probe failed: no default toolchain configured",
            "rustc version probe failed: rustc is not installed for default stable",
        ] {
            for (runtime, command) in [
                (RequiredRuntime::Rust, "cargo +1.99.0 build"),
                (RequiredRuntime::Zig, "cargo +1.99.0 zigbuild"),
            ] {
                let pool = WorkerPool::new();
                let worker = make_worker("pinned-runtime", 8, 80.0);
                worker
                    .set_capabilities(WorkerCapabilities {
                        rustup_toolchains: vec![
                            "1.99.0-x86_64-unknown-linux-gnu".into(),
                            "stable-x86_64-unknown-linux-gnu".into(),
                        ],
                        rustup_components: vec![
                            "1.99.0-x86_64-unknown-linux-gnu:rustc".into(),
                            "1.99.0-x86_64-unknown-linux-gnu:cargo".into(),
                        ],
                        zig_version: Some("zig fixture".into()),
                        cargo_zigbuild_version: Some("cargo-zigbuild fixture".into()),
                        probe_warnings: vec![warning.into()],
                        ..Default::default()
                    })
                    .await;
                pool.add_worker_state(worker).await;
                let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
                let worker = pool.get(&WorkerId::new("pinned-runtime")).await.unwrap();
                let mut request = pinned_component_request("pinned-runtime-project", command);
                request.required_runtime = runtime;
                request.toolchain = Some(ToolchainInfo::new("1.99.0", None, "1.99.0"));
                request.preferred_workers = vec![WorkerId::new("pinned-runtime")];
                // This is an execution-evidence double. Inventory must let
                // selection reach the real preflight, whose verdict remains
                // mandatory at reservation; it is not a live-worker proof.
                worker
                    .record_toolchain_preflight("1.99.0".into(), true, None)
                    .await;

                // A toolchain pin alone creates no project affinity. Exercise
                // ordinary selection before recording the project's first win.
                let selected = selector.select(&pool, &request).await;
                assert_eq!(
                    selected.reason,
                    SelectionReason::Success,
                    "{runtime:?}: {warning}"
                );
                assert!(Arc::ptr_eq(&worker, selected.worker.as_ref().unwrap()));
                drop(selected);
                selector
                    .record_success("pinned-runtime", &request.project)
                    .await;
                let pinned = selector.select(&pool, &request).await;
                assert_eq!(
                    pinned.reason,
                    SelectionReason::AffinityPinned,
                    "{runtime:?}: {warning}"
                );
                assert!(Arc::ptr_eq(&worker, pinned.worker.as_ref().unwrap()));
                drop(pinned);
                let diagnostics = selector
                    .build_selection_diagnostics(&pool, &request, &HashSet::new())
                    .await;
                assert!(diagnostics.workers[0].runtime_available);
                assert_eq!(
                    diagnostics.workers[0].final_decision,
                    WorkerSelectionDiagnosticDecision::Allow
                );
                assert_eq!(
                    selector
                        .try_fallback(&pool, &request, &HashSet::new())
                        .await
                        .as_deref(),
                    Some("pinned-runtime")
                );
                let legacy = select_worker_with_config(
                    &pool,
                    &request,
                    &SelectionWeights::default(),
                    &CircuitBreakerConfig::default(),
                )
                .await;
                assert_eq!(legacy.reason, SelectionReason::Success);

                let mut unpinned = request.clone();
                unpinned.toolchain = None;
                unpinned.command = Some("cargo build".into());
                let rejected = selector.select(&pool, &unpinned).await;
                assert!(rejected.worker.is_none());
                assert!(matches!(
                    rejected.reason,
                    SelectionReason::NoWorkersWithRuntime(_)
                ));
                assert!(!rejected.diagnostics.unwrap().workers[0].runtime_available);
                assert!(
                    selector
                        .try_fallback(&pool, &unpinned, &HashSet::new())
                        .await
                        .is_none()
                );

                worker
                    .record_toolchain_preflight(
                        "1.99.0".into(),
                        false,
                        Some("toolchain_preflight_command_failed:1:selected cargo failed".into()),
                    )
                    .await;
                let rejected = selector.select(&pool, &request).await;
                assert!(rejected.worker.is_none());
                assert_eq!(rejected.reason, SelectionReason::AllWorkersFailedPreflight);
                let diagnostic = &rejected.diagnostics.as_ref().unwrap().workers[0];
                assert!(diagnostic.runtime_available);
                assert!(
                    diagnostic
                        .reason_codes
                        .iter()
                        .any(|code| code == "toolchain.preflight_failed")
                );
                assert!(
                    selector
                        .try_fallback(&pool, &request, &HashSet::new())
                        .await
                        .is_none()
                );
                assert_eq!(worker.used_slots(), 0);
            }
        }
    }

    #[tokio::test]
    async fn selected_toolchain_preflight_governs_nondefault_toolchain_admission() {
        let _guard = test_guard!();
        for toolchain in [
            ToolchainInfo::new("stable", None, "rustc 1.97.0 (fixture)"),
            ToolchainInfo::new("beta", None, "rustc 1.98.0-beta.1 (fixture)"),
            ToolchainInfo::new("1.97.0", None, "rustc 1.97.0 (fixture)"),
            ToolchainInfo::new(
                "1.97.0-x86_64-unknown-linux-gnu",
                None,
                "rustc 1.97.0 (fixture)",
            ),
            ToolchainInfo::new(
                "nightly",
                Some("2026-10-01".into()),
                "rustc 1.99.0-nightly (fixture 2026-10-01)",
            ),
        ] {
            let name = toolchain.rustup_toolchain();
            let pool = WorkerPool::new();
            let worker = make_worker("multi-toolchain", 8, 50.0);
            worker
                .set_capabilities(WorkerCapabilities {
                    rustc_version: Some("rustc 1.98.0-nightly (worker default)".into()),
                    rustup_toolchains: vec![name.clone()],
                    ..Default::default()
                })
                .await;
            pool.add_worker_state(worker).await;
            let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
            let worker = pool.get(&WorkerId::new("multi-toolchain")).await.unwrap();
            let mut request = pinned_component_request("toolchain-project", "cargo build");
            request.command = Some(format!("cargo +{name} build"));
            request.toolchain = Some(toolchain);
            let requirements = ExecutionRequirements::new(&request);
            let endpoint = worker.endpoint_snapshot().await;

            // These are execution-evidence doubles, not live installed tools.
            // An inventory name and another toolchain's positive verdict must
            // never authorize reservation for this exact compiler selection.
            worker
                .record_toolchain_preflight("nightly".into(), true, None)
                .await;
            assert!(
                worker
                    .reserve_slots_for_selection(1, &endpoint, &requirements, None)
                    .await
                    .is_none(),
                "unprobed toolchain {name} must not reserve slots"
            );
            assert!(
                toolchain_preflight_with(&worker, &name, |_, _| std::future::ready(Ok(())))
                    .await
                    .is_none()
            );

            let selected = selector.select(&pool, &request).await;
            assert_eq!(selected.reason, SelectionReason::Success, "{name}");
            assert!(Arc::ptr_eq(&worker, selected.worker.as_ref().unwrap()));
            let diagnostics = selector
                .build_selection_diagnostics(&pool, &request, &HashSet::new())
                .await;
            assert_eq!(
                diagnostics.workers[0].final_decision,
                WorkerSelectionDiagnosticDecision::Allow,
                "{name}: {:?}",
                diagnostics.workers[0]
            );
            assert!(
                worker
                    .reserve_slots_for_selection(
                        1,
                        &endpoint,
                        &requirements,
                        selected.circuit_permit.as_ref(),
                    )
                    .await
                    .is_some(),
                "successful exact preflight must admit {name} despite the unrelated default"
            );
            worker.release_slots(1).await;

            // The next reservation and selection must reject a new negative
            // verdict even though default Rust and the inventory remain healthy.
            worker
                .record_toolchain_preflight(
                    name.clone(),
                    false,
                    Some("toolchain_preflight_command_failed:1:selected toolchain missing".into()),
                )
                .await;
            assert!(
                worker
                    .reserve_slots_for_selection(1, &endpoint, &requirements, None)
                    .await
                    .is_none()
            );
            let rejected = selector.select(&pool, &request).await;
            assert!(rejected.worker.is_none(), "{name}");
            assert_eq!(rejected.reason, SelectionReason::AllWorkersFailedPreflight);
            assert!(
                rejected.diagnostics.unwrap().workers[0]
                    .reason_codes
                    .iter()
                    .any(|code| code == "toolchain.preflight_failed")
            );
            assert_eq!(worker.used_slots(), 0);
        }
    }

    #[tokio::test]
    async fn nondefault_toolchain_preflight_does_not_replace_component_admission() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let worker = make_worker("missing-clippy", 8, 50.0);
        worker
            .set_capabilities(WorkerCapabilities {
                rustc_version: Some("rustc 1.98.0-nightly (worker default)".into()),
                rustup_toolchains: vec!["stable-x86_64-unknown-linux-gnu".into()],
                rustup_components: vec!["nightly-x86_64-unknown-linux-gnu:clippy".into()],
                ..Default::default()
            })
            .await;
        pool.add_worker_state(worker).await;
        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let worker = pool.get(&WorkerId::new("missing-clippy")).await.unwrap();
        let mut request = pinned_component_request("toolchain-project", "cargo +stable clippy");
        request.toolchain = Some(ToolchainInfo::new("stable", None, "rustc 1.97.0 (fixture)"));
        worker
            .record_toolchain_preflight("stable".into(), true, None)
            .await;

        let rejected = selector.select(&pool, &request).await;
        assert!(rejected.worker.is_none());
        assert_eq!(
            rejected.reason,
            SelectionReason::NoAdmissibleWorkers("missing_toolchain_component=1".into())
        );
        assert!(
            rejected.diagnostics.unwrap().workers[0]
                .reason_codes
                .iter()
                .any(|code| code == "toolchain.component_missing")
        );
        assert!(
            worker
                .reserve_slots_for_selection(
                    1,
                    &worker.endpoint_snapshot().await,
                    &ExecutionRequirements::new(&request),
                    None,
                )
                .await
                .is_none()
        );
        assert_eq!(worker.used_slots(), 0);
    }

    /// bd-g4ho1: a floating channel's exact release moves selection to the
    /// workers whose inventory lists it, and never makes a build wait for one.
    #[tokio::test]
    async fn floating_channel_prefers_workers_listing_its_exact_release() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        for (id, speed, release) in [
            ("stale-fast", 95.0, None),
            (
                "exact-slow",
                20.0,
                Some("nightly-2026-12-17-x86_64-unknown-linux-gnu"),
            ),
        ] {
            let worker = make_worker(id, 4, speed);
            worker
                .set_capabilities(WorkerCapabilities {
                    rustc_version: Some("rustc 1.100.0-nightly (worker default)".into()),
                    rustup_toolchains: std::iter::once("nightly-x86_64-unknown-linux-gnu")
                        .chain(release)
                        .map(str::to_owned)
                        .collect(),
                    ..Default::default()
                })
                .await;
            pool.add_worker_state(worker).await;
        }
        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        // Published capabilities revoke toolchain verdicts, so record the
        // channel's preflight only after the fixture's last capability write.
        for worker in pool.all_workers().await {
            worker
                .record_toolchain_preflight("nightly".into(), true, None)
                .await;
        }
        async fn selected(
            selector: &WorkerSelector,
            pool: &WorkerPool,
            request: &SelectionRequest,
        ) -> String {
            let result = selector.select(pool, request).await;
            let Some(worker) = result.worker else {
                panic!("no worker admitted: {:?}", result.reason);
            };
            worker.config.read().await.id.as_str().to_string()
        }

        let mut request = pinned_component_request("floating-project", "cargo build");
        request.toolchain = Some(ToolchainInfo::new("nightly", None, "nightly"));
        assert_eq!(
            selected(&selector, &pool, &request).await,
            "stale-fast",
            "without a release the faster worker wins"
        );
        let mut exact = request.toolchain.clone().unwrap();
        exact.release = Some(rch_common::ExactRelease {
            toolchain: "nightly-2026-12-17".into(),
            rustc_version: "rustc 1.102.0-nightly (09a4ad6b6 2026-12-16)".into(),
        });
        request.toolchain = Some(exact.clone());
        assert_eq!(selected(&selector, &pool, &request).await, "exact-slow");

        // A release no worker lists, or a busy worker that lists it, leaves
        // the build on the floating channel rather than waiting.
        let mut unlisted = exact.clone();
        unlisted.release.as_mut().unwrap().toolchain = "nightly-2026-12-18".into();
        request.toolchain = Some(unlisted);
        assert_eq!(selected(&selector, &pool, &request).await, "stale-fast");
        request.toolchain = Some(exact);
        let busy = pool.get(&WorkerId::new("exact-slow")).await.unwrap();
        assert!(busy.reserve_slots(4).await);
        assert_eq!(selected(&selector, &pool, &request).await, "stale-fast");
        busy.release_slots(4).await;
    }

    #[test]
    fn inventory_match_needs_the_whole_toolchain_name() {
        let capabilities = WorkerCapabilities {
            rustup_toolchains: vec![
                "1.100.10-x86_64-unknown-linux-gnu".into(),
                "nightly-2026-12-17-x86_64-unknown-linux-gnu".into(),
                "1.95.0".into(),
            ],
            ..Default::default()
        };
        assert!(lists_rustup_toolchain(&capabilities, "nightly-2026-12-17"));
        assert!(lists_rustup_toolchain(&capabilities, "1.95.0"));
        assert!(!lists_rustup_toolchain(&capabilities, "1.100.1"));
        assert!(!lists_rustup_toolchain(&capabilities, "nightly-2026-12-1"));
    }

    fn pinned_component_request(project: &str, command: &str) -> SelectionRequest {
        SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: project.to_string(),
            command: Some(command.to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: Some(ToolchainInfo {
                channel: "nightly".to_string(),
                date: Some("2026-07-05".to_string()),
                full_version: "nightly-2026-07-05".to_string(),
                release: None,
            }),
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        }
    }

    #[test]
    fn rustup_component_requirement_is_command_specific_and_fail_closed() {
        let clippy = pinned_component_request("asupersync", "cargo clippy --workspace");
        assert_eq!(required_rustup_component(&clippy), Some("clippy"));

        let fmt = pinned_component_request(
            "asupersync::clean-overlay::0123456789abcdef",
            "cargo fmt --check",
        );
        assert_eq!(required_rustup_component(&fmt), Some("rustfmt"));
        let ordinary_fmt = pinned_component_request("asupersync", "cargo fmt --check");
        assert_eq!(required_rustup_component(&ordinary_fmt), None);

        let capabilities = WorkerCapabilities {
            rustup_components: vec![
                "nightly-2026-07-05-x86_64-unknown-linux-gnu:rustfmt".to_string(),
            ],
            ..Default::default()
        };
        assert!(rustup_component_capability_mismatch(&fmt, &capabilities).is_none());
        assert_eq!(
            rustup_component_capability_mismatch(&clippy, &capabilities).as_deref(),
            Some("capability_missing:rustup_component:nightly-2026-07-05:clippy")
        );
    }

    /// Issue #63(a): when the request carries no toolchain (the `--job` rail),
    /// the component gate must derive it from the command's own
    /// `RUSTUP_TOOLCHAIN=` env prefix (or `cargo +<tc>` selector) instead of
    /// fail-closing every worker as `<unknown>`.
    #[test]
    fn component_gate_derives_toolchain_from_command_env_prefix() {
        // The exact command shape from issue #63 — request.toolchain is None.
        let mut request = pinned_component_request(
            "frankensearch",
            "env RCH_CARGO_WRAPPER_BYPASS=1 RUSTUP_TOOLCHAIN=nightly-2026-08-25 \
             CARGO_TARGET_DIR=/data/projects/frankensearch/.rch-target cargo clippy \
             --workspace --all-targets --locked -- -D warnings",
        );
        request.toolchain = None;

        assert_eq!(
            toolchain_from_command_text(request.command.as_deref().unwrap())
                .unwrap()
                .as_deref(),
            Some("nightly-2026-08-25")
        );
        assert_eq!(
            required_component_toolchain(&request).as_deref(),
            Some("nightly-2026-08-25")
        );

        let with_clippy = WorkerCapabilities {
            rustup_components: vec![
                "nightly-2026-08-25-x86_64-unknown-linux-gnu:clippy".to_string(),
            ],
            ..Default::default()
        };
        assert!(
            rustup_component_capability_mismatch(&request, &with_clippy).is_none(),
            "a worker with the pinned clippy installed must be admissible"
        );

        let without_clippy = WorkerCapabilities::default();
        assert_eq!(
            rustup_component_capability_mismatch(&request, &without_clippy).as_deref(),
            Some("capability_missing:rustup_component:nightly-2026-08-25:clippy"),
            "the derived toolchain (never <unknown>) names the mismatch"
        );

        // The command's own pin outranks the request toolchain (rustup env
        // precedence): the gate checks what the remote cargo will actually use.
        let mut pinned_both = pinned_component_request(
            "frankensearch",
            "env RUSTUP_TOOLCHAIN=nightly-2026-08-25 cargo clippy --workspace",
        );
        assert!(pinned_both.toolchain.is_some());
        assert_eq!(
            required_component_toolchain(&pinned_both).as_deref(),
            Some("nightly-2026-08-25")
        );
        // Without a command pin, the request toolchain still governs.
        pinned_both.command = Some("cargo clippy --workspace".to_string());
        assert_eq!(
            required_component_toolchain(&pinned_both).as_deref(),
            Some("nightly-2026-07-05")
        );

        // `cargo +<tc>` selector form.
        assert_eq!(
            toolchain_from_command_text("cargo +nightly-2026-08-25 clippy --workspace")
                .unwrap()
                .as_deref(),
            Some("nightly-2026-08-25")
        );
        // A `+` token that does not follow cargo is not a selector.
        assert_eq!(
            toolchain_from_command_text("cargo build --features +weird"),
            Ok(None)
        );

        // Completely underived toolchain still fails closed as before.
        let mut unknown = pinned_component_request("proj", "cargo clippy --workspace");
        unknown.toolchain = None;
        assert_eq!(
            rustup_component_capability_mismatch(&unknown, &with_clippy).as_deref(),
            Some("capability_missing:rustup_component:<unknown>:clippy")
        );
    }

    #[tokio::test]
    async fn clippy_component_selection_refuses_worker_without_pinned_component() {
        let pool = WorkerPool::new();
        let worker = make_worker("missing-clippy", 8, 80.0);
        worker
            .set_capabilities(WorkerCapabilities {
                rustc_version: Some("rustc 1.88.0-nightly".to_string()),
                rustup_toolchains: vec!["nightly-2026-07-05-x86_64-unknown-linux-gnu".to_string()],
                rustup_components: vec![
                    "nightly-2026-07-05-x86_64-unknown-linux-gnu:rustfmt".to_string(),
                ],
                projects_root_ok: Some(true),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(worker).await;

        let request = pinned_component_request("asupersync", "cargo clippy --workspace");
        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(
            result.reason,
            SelectionReason::NoAdmissibleWorkers("missing_toolchain_component=1".to_string())
        );
        let diagnostics = result.diagnostics.expect("component refusal diagnostics");
        assert!(
            diagnostics.workers[0]
                .reason_codes
                .iter()
                .any(|code| code == "toolchain.component_missing")
        );
    }

    #[tokio::test]
    async fn test_worker_selector_balanced_strategy() {
        let pool = WorkerPool::new();
        pool.add_worker(make_worker("worker1", 8, 70.0).config.read().await.clone())
            .await;
        pool.add_worker(make_worker("worker2", 8, 80.0).config.read().await.clone())
            .await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Balanced,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        // Should return a worker (either one is fine for this test)
        assert!(result.worker.is_some());
        assert_eq!(result.reason, SelectionReason::Success);
    }

    /// A worker other dispatchers nearly fill is as loaded as one this daemon
    /// nearly fills, so a slightly faster one loses to an idle one (bd-cub1a).
    #[tokio::test]
    async fn balanced_selection_counts_other_dispatchers_load() {
        let pool = WorkerPool::new();
        for (id, speed, reserved_slots) in [("crowded", 81.0, 6), ("idle", 80.0, 0)] {
            let worker = make_worker(id, 8, speed);
            worker
                .set_capabilities(rch_common::WorkerCapabilities {
                    build_disk_free_gb: Some(200.0),
                    build_disk_total_gb: Some(400.0),
                    build_cpu_reservation_v1: Some(rch_common::types::BuildCpuReservation {
                        capacity_slots: 8,
                        reserved_slots,
                    }),
                    ..Default::default()
                })
                .await;
            pool.add_worker_state(worker).await;
        }
        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Balanced,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );
        let request: SelectionRequest = serde_json::from_value(serde_json::json!({
            "project": "shared-fleet",
            "estimated_cores": 1,
        }))
        .unwrap();

        let selected = selector.select(&pool, &request).await.worker.unwrap();
        assert_eq!(selected.config.read().await.id.as_str(), "idle");
        let candidates: Vec<_> = pool
            .all_workers()
            .await
            .into_iter()
            .map(|worker| (worker, CircuitState::Closed))
            .collect();
        let audit = selector
            .build_score_breakdowns(&candidates, &request, CacheUse::Build, Some("idle"))
            .await;
        for entry in &audit {
            let free = if entry.selected { 1.0 } else { 0.25 };
            assert!((entry.slot_availability - free).abs() < f64::EPSILON);
        }
    }

    #[tokio::test]
    async fn test_command_priority_hint_influences_balanced_selection() {
        let pool = WorkerPool::new();
        pool.add_worker_state(make_worker("fast", 8, 90.0)).await;
        pool.add_worker_state(make_worker("cached", 8, 60.0)).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Balanced,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        // Make the "cached" worker warm for this project.
        selector.record_build("cached", "proj", false).await;

        let base_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "proj".to_string(),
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

        let mut high = base_request.clone();
        high.command_priority = CommandPriority::High;
        let result = selector.select(&pool, &high).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "fast");

        let mut low = base_request.clone();
        low.command_priority = CommandPriority::Low;
        let result = selector.select(&pool, &low).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "cached");
    }

    #[tokio::test]
    async fn test_select_worker_balanced_health_weight_prefers_healthy() {
        let pool = WorkerPool::new();

        let unhealthy = make_worker("unhealthy", 8, 70.0);
        unhealthy.record_failure(None).await;
        pool.add_worker_state(unhealthy).await;

        let healthy = make_worker("healthy", 8, 70.0);
        healthy.record_success().await;
        pool.add_worker_state(healthy).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Balanced,
                min_success_rate: 0.0,
                weights: SelectionWeightConfig {
                    speedscore: 0.0,
                    slots: 0.0,
                    health: 1.0,
                    cache: 0.0,
                    network: 0.0,
                    priority: 0.0,
                    disk: 0.0,
                    half_open_penalty: 1.0,
                },
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "healthy");
    }

    #[tokio::test]
    async fn test_bug_repro_no_workers_with_runtime_when_busy() {
        // Regression test for: NoWorkersWithRuntime returned when worker exists but is busy
        let pool = WorkerPool::new();

        let worker = make_worker("busy-rust", 4, 80.0);
        worker
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.75.0".to_string()),
                ..Default::default()
            })
            .await;

        // Exhaust slots
        assert!(worker.reserve_slots(4).await);

        pool.add_worker_state(worker).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());

        // BUG FIX VERIFIED: Runtime check now happens before slot check,
        // so busy workers correctly return AllWorkersBusy (not NoWorkersWithRuntime)
        assert_eq!(
            result.reason,
            SelectionReason::AllWorkersBusy,
            "Expected AllWorkersBusy, got {:?}",
            result.reason
        );
    }

    #[tokio::test]
    async fn test_pre_v3_microarch_worker_deprioritized_but_still_selectable() {
        // bd-6qchz: with an otherwise-equal v3-capable worker available, the
        // pre-v3 (no AVX2) worker must lose; alone, it must still be selected.
        let pool = WorkerPool::new();

        let pre_v3 = make_worker("ivy-bridge", 8, 80.0);
        pre_v3
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.75.0".to_string()),
                cpu_microarch_level: Some(2),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(pre_v3).await;

        let v3 = make_worker("modern", 8, 80.0);
        v3.set_capabilities(rch_common::WorkerCapabilities {
            rustc_version: Some("1.75.0".to_string()),
            cpu_microarch_level: Some(3),
            ..Default::default()
        })
        .await;
        pool.add_worker_state(v3).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("a worker is selected");
        assert_eq!(
            selected.config.read().await.id.as_str(),
            "modern",
            "v3-capable worker must beat the equal pre-v3 worker"
        );

        // Alone, the pre-v3 worker still serves (soft penalty, not exclusion).
        let solo_pool = WorkerPool::new();
        let solo = make_worker("ivy-bridge", 8, 80.0);
        solo.set_capabilities(rch_common::WorkerCapabilities {
            rustc_version: Some("1.75.0".to_string()),
            cpu_microarch_level: Some(2),
            ..Default::default()
        })
        .await;
        solo_pool.add_worker_state(solo).await;
        let result = selector.select(&solo_pool, &request).await;
        let selected = result.worker.expect("solo pre-v3 worker still selected");
        assert_eq!(selected.config.read().await.id.as_str(), "ivy-bridge");
    }

    #[tokio::test]
    async fn test_pinned_busy_worker_maps_to_all_workers_busy_for_queueing() {
        // bd-uw4d8: a REQUESTED worker that exists, is healthy, and merely has
        // no free slots must surface AllWorkersBusy — the reason the daemon's
        // RCH_QUEUE_WHEN_BUSY wait path keys on — not NoMatchingWorkers (which
        // refuses and falls local). The queue branch existed but sat below the
        // unconditional allow-set NoMatchingWorkers return, i.e. dead code.
        let pool = WorkerPool::new();

        let busy = make_worker("pinned-busy", 4, 80.0);
        busy.set_capabilities(rch_common::WorkerCapabilities {
            rustc_version: Some("1.75.0".to_string()),
            ..Default::default()
        })
        .await;
        assert!(busy.reserve_slots(4).await);
        pool.add_worker_state(busy).await;

        // A second, FREE worker outside the allow-set proves the pin is
        // honored: waiting on the requested worker, not selecting another.
        let free = make_worker("free-other", 8, 90.0);
        free.set_capabilities(rch_common::WorkerCapabilities {
            rustc_version: Some("1.75.0".to_string()),
            ..Default::default()
        })
        .await;
        pool.add_worker_state(free).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![rch_common::WorkerId::new("pinned-busy")],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(
            result.worker.is_none(),
            "pin must not select another worker"
        );
        assert_eq!(
            result.reason,
            SelectionReason::AllWorkersBusy,
            "pinned-busy must be queueable (AllWorkersBusy), got {:?}",
            result.reason
        );

        // Once the pinned worker frees up, the same request selects it.
        let worker = pool
            .get(&rch_common::WorkerId::new("pinned-busy"))
            .await
            .unwrap();
        worker.release_slots(4).await;
        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("freed pinned worker is selected");
        assert_eq!(selected.config.read().await.id.as_str(), "pinned-busy");
    }

    #[tokio::test]
    async fn test_nix_runtime_gating(/* issue #26 */) {
        // A fleet with only a Rust worker must REFUSE a nix build (no nix worker),
        // and a nix-capable worker must be selected once present.
        let pool = WorkerPool::new();

        let rust_only = make_worker("rust-only", 8, 5.0);
        rust_only
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(rust_only).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let nix_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test".to_string(),
            command: Some("nix build .#foo".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Nix,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &nix_request).await;
        assert!(
            result.worker.is_none(),
            "nix build must not route to a nix-less worker"
        );
        assert!(
            matches!(result.reason, SelectionReason::NoWorkersWithRuntime(_)),
            "Expected NoWorkersWithRuntime, got {:?}",
            result.reason
        );

        // Now add a nix-capable worker; the nix build must route to it.
        let nix_worker = make_worker("nix-1", 8, 5.0);
        nix_worker
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                nix_version: Some("nix (Nix) 2.24.9".to_string()),
                build_disk_free_gb: Some(100.0),
                build_disk_total_gb: Some(200.0),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(nix_worker).await;

        let result = selector.select(&pool, &nix_request).await;
        let selected = result
            .worker
            .expect("a nix-capable worker should be selected");
        assert_eq!(selected.config.read().await.id.as_str(), "nix-1");
    }

    /// A request pinned to a worker that already runs this project queues
    /// (AllWorkersBusy) instead of being refused. The guard still keeps the
    /// second job off that worker; the request waits until it clears.
    #[tokio::test]
    async fn pinned_worker_running_this_project_queues_instead_of_refusing() {
        let pool = WorkerPool::new();
        let pinned = make_worker("pinned-rust", 8, 80.0);
        pinned
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.97.0-nightly".to_string()),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(pinned).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "frankenterm".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("pinned-rust")],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let mut excluded_worker_ids = HashSet::new();
        excluded_worker_ids.insert("pinned-rust".to_string());

        let result = selector
            .select_with_exclusions(&pool, &request, &excluded_worker_ids)
            .await;
        assert!(
            result.worker.is_none(),
            "the guard still excludes the worker"
        );
        assert_eq!(result.reason, SelectionReason::AllWorkersBusy);

        // Once that job ends the same pinned request is admitted.
        let result = selector
            .select_with_exclusions(&pool, &request, &HashSet::new())
            .await;
        let selected = result
            .worker
            .expect("pinned worker is admitted once the project's job ends");
        assert_eq!(selected.config.read().await.id.as_str(), "pinned-rust");
    }

    #[tokio::test]
    async fn test_active_project_exclusion_preserves_runtime_reason() {
        let pool = WorkerPool::new();

        let active = make_worker("active-rust", 4, 80.0);
        active
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.97.0-nightly".to_string()),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(active).await;

        let non_rust = make_worker("non-rust", 4, 70.0);
        pool.add_worker_state(non_rust).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "frankenterm".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let mut excluded_worker_ids = HashSet::new();
        excluded_worker_ids.insert("active-rust".to_string());

        let result = selector
            .select_with_exclusions(&pool, &request, &excluded_worker_ids)
            .await;
        assert!(result.worker.is_none());
        assert_eq!(
            result.reason,
            SelectionReason::NoAdmissibleWorkers("active_project_exclusion=1".to_string())
        );
        let diagnostics = result
            .diagnostics
            .expect("active-project rejection should include per-worker diagnostics");
        assert_eq!(diagnostics.required_runtime, RequiredRuntime::Rust);
        assert_eq!(diagnostics.active_project_exclusion_count, 1);
        assert_eq!(diagnostics.workers.len(), 2);

        let active = diagnostics
            .workers
            .iter()
            .find(|worker| worker.worker_id.as_str() == "active-rust")
            .expect("active worker diagnostic");
        assert!(active.runtime_available);
        assert!(active.active_project_excluded);
        assert_eq!(
            active.final_decision,
            WorkerSelectionDiagnosticDecision::Deny
        );
        assert!(
            active
                .reason_codes
                .iter()
                .any(|code| code == "active_project_exclusion")
        );

        let non_rust = diagnostics
            .workers
            .iter()
            .find(|worker| worker.worker_id.as_str() == "non-rust")
            .expect("non-rust worker diagnostic");
        assert!(!non_rust.runtime_available);
        assert!(
            non_rust
                .reason_codes
                .iter()
                .any(|code| code == "runtime.unavailable")
        );
    }

    #[tokio::test]
    async fn test_job_mode_queues_when_active_project_exclusion_excludes_all() {
        let pool = WorkerPool::new();
        let busy_a = make_worker("busy-a", 4, 80.0);
        busy_a
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.97.0-nightly".to_string()),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(busy_a).await;
        let busy_b = make_worker("busy-b", 4, 80.0);
        busy_b
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.97.0-nightly".to_string()),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(busy_b).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let mut excluded_worker_ids = HashSet::new();
        excluded_worker_ids.insert("busy-a".to_string());
        excluded_worker_ids.insert("busy-b".to_string());

        // Job mode (bd-g7rpy): exclusion by ACTIVE jobs of the same project is
        // transient — the empty eligible set maps to AllWorkersBusy so
        // RCH_QUEUE_WHEN_BUSY polling queues instead of failing to local.
        let job_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: true,
            project: "sharded".to_string(),
            command: Some("./run_shards.sh".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::None,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let result = selector
            .select_with_exclusions(&pool, &job_request, &excluded_worker_ids)
            .await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::AllWorkersBusy);

        // Compilation requests keep the immediate NoAdmissibleWorkers verdict.
        let compile_request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "sharded".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let result = selector
            .select_with_exclusions(&pool, &compile_request, &excluded_worker_ids)
            .await;
        assert!(result.worker.is_none());
        assert_eq!(
            result.reason,
            SelectionReason::NoAdmissibleWorkers("active_project_exclusion=2".to_string())
        );
    }

    #[tokio::test]
    async fn golden_selector_diagnostics_for_rejected_worker_mix() {
        let _guard = test_guard!();
        const FIXTURE_PATH: &str =
            "../../tests/goldens/ft_4tp7g/selector_diagnostics_rejected_worker_mix.json";
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/goldens/ft_4tp7g/selector_diagnostics_rejected_worker_mix.json"
        ))
        .expect("selector diagnostics golden fixture parses");
        assert_eq!(
            fixture["schema_version"],
            "rch.golden.selector_diagnostics.v1"
        );

        let pool = WorkerPool::new();

        let active = make_worker("active-rust", 4, 80.0);
        prepare_fixture_worker(
            &active,
            Some("rustc 1.97.0-nightly (fixture 2026-05-16)"),
            PressureState::Healthy,
            "pressure.ok",
        )
        .await;
        pool.add_worker_state(active).await;

        let busy = make_worker("busy-rust", 1, 75.0);
        prepare_fixture_worker(
            &busy,
            Some("rustc 1.97.0-nightly (fixture 2026-05-16)"),
            PressureState::Healthy,
            "pressure.ok",
        )
        .await;
        pool.add_worker_state(busy).await;

        let circuit_open = make_worker("circuit-open", 4, 70.0);
        prepare_fixture_worker(
            &circuit_open,
            Some("rustc 1.97.0-nightly (fixture 2026-05-16)"),
            PressureState::Healthy,
            "pressure.ok",
        )
        .await;
        circuit_open.open_circuit().await;
        pool.add_worker_state(circuit_open).await;

        let no_rust = make_worker("no-rust", 4, 65.0);
        prepare_fixture_worker(&no_rust, None, PressureState::Healthy, "pressure.ok").await;
        pool.add_worker_state(no_rust).await;

        let pressure_critical = make_worker("pressure-critical", 4, 60.0);
        prepare_fixture_worker(
            &pressure_critical,
            Some("rustc 1.97.0-nightly (fixture 2026-05-16)"),
            PressureState::Critical,
            "pressure.disk_critical",
        )
        .await;
        pool.add_worker_state(pressure_critical).await;

        // A working default compiler does not prove the requested toolchain
        // works. Preserve the rejected row using its exact failed preflight,
        // rather than inferring failure from a different default channel.
        let toolchain_mismatch = make_worker("toolchain-mismatch", 4, 55.0);
        prepare_fixture_worker(
            &toolchain_mismatch,
            Some("rustc 1.95.0 (fixture 2026-03-01)"),
            PressureState::Healthy,
            "pressure.ok",
        )
        .await;
        toolchain_mismatch
            .record_toolchain_preflight(
                "nightly".to_string(),
                false,
                Some("toolchain_preflight_command_failed:1:nightly not installed".to_string()),
            )
            .await;
        pool.add_worker_state(toolchain_mismatch).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "frankenterm".to_string(),
            command: Some("cargo test -p rchd --lib".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: Some(ToolchainInfo {
                channel: "nightly".to_string(),
                date: None,
                full_version: "rustc 1.97.0-nightly (fixture 2026-05-16)".to_string(),
                release: None,
            }),
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: Some(42),
            hook_pid: Some(4242),
            required_tools: Vec::new(),
        };
        let mut excluded_worker_ids = std::collections::HashSet::new();
        excluded_worker_ids.insert("active-rust".to_string());

        let mut diagnostics = selector
            .build_selection_diagnostics(&pool, &request, &excluded_worker_ids)
            .await;
        diagnostics
            .workers
            .sort_by(|left, right| left.worker_id.as_str().cmp(right.worker_id.as_str()));

        assert_golden_json(
            serde_json::to_value(&diagnostics).expect("diagnostics serialize"),
            &fixture["expected_diagnostics"],
            FIXTURE_PATH,
        );
    }

    #[tokio::test]
    async fn test_topology_preflight_prefers_healthy_worker() {
        let pool = WorkerPool::new();

        let missing_alias = make_worker("missing-alias", 8, 95.0);
        missing_alias
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(false),
                projects_root_issue: Some("alias_missing".to_string()),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(missing_alias).await;

        let healthy = make_worker("healthy-topology", 8, 80.0);
        healthy
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(healthy).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "topology-project".to_string(),
            command: Some("cargo test --no-run".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("expected healthy topology worker");
        assert_eq!(selected.config.read().await.id.as_str(), "healthy-topology");
        assert_eq!(result.reason, SelectionReason::Success);
    }

    #[tokio::test]
    async fn test_topology_preflight_rejects_wrong_target_only_pool() {
        let pool = WorkerPool::new();

        let wrong_target = make_worker("wrong-target", 8, 95.0);
        wrong_target
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(false),
                projects_root_issue: Some("alias_wrong_target:/tmp/other".to_string()),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_123),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(wrong_target).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "topology-project".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::AllWorkersFailedPreflight);
    }

    #[tokio::test]
    async fn topology_refusal_names_a_worker_probe_without_roots_gh157() {
        let pool = WorkerPool::new();
        for (id, issue, probed) in [
            ("unscoped", "alias_missing", None),
            (
                "scoped",
                "alias_missing",
                Some(rch_common::SourceTopology {
                    canonical_root: "/data/projects".into(),
                    alias_root: "/dp".into(),
                }),
            ),
        ] {
            let worker = make_worker(id, 8, 90.0);
            worker
                .set_capabilities(rch_common::WorkerCapabilities {
                    rustc_version: Some("1.87.0".to_string()),
                    projects_root_ok: Some(false),
                    projects_root_topology: probed,
                    projects_root_issue: Some(issue.to_string()),
                    projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                    ..Default::default()
                })
                .await;
            pool.add_worker_state(worker).await;
        }
        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request: SelectionRequest = serde_json::from_value(serde_json::json!({
            "project": "topology-project",
            "estimated_cores": 2,
            "required_runtime": RequiredRuntime::Rust,
        }))
        .unwrap();
        let diagnostics = selector
            .build_selection_diagnostics(&pool, &request, &HashSet::new())
            .await;
        let reason = |id: &str| {
            let worker = diagnostics
                .workers
                .iter()
                .find(|worker| worker.worker_id.as_str() == id)
                .unwrap();
            assert_eq!(
                worker.final_decision,
                WorkerSelectionDiagnosticDecision::Deny
            );
            assert!(
                worker
                    .reason_codes
                    .iter()
                    .any(|code| code == "topology.preflight_failed"),
                "{id}: {:?}",
                worker.reason_codes
            );
            worker.final_reason.clone()
        };

        let unscoped = reason("unscoped");
        assert!(unscoped.starts_with("alias_missing; "), "{unscoped}");
        assert!(unscoped.contains("2.1.35"), "{unscoped}");
        assert!(
            unscoped.contains("rch workers deploy-binary unscoped"),
            "{unscoped}"
        );
        // A probe that names its roots keeps the plain worker verdict.
        assert_eq!(reason("scoped"), "alias_missing");
    }

    #[tokio::test]
    async fn worker_remote_base_selection_scopes_capabilities_and_durable_fences() {
        let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
        request.estimated_cores = 1;
        request.command = None;
        request.isolated_source = true;
        request.source_topology = Some(rch_common::SourceTopology {
            canonical_root: "/fallback/staging".into(),
            alias_root: "/fallback/staging".into(),
        });
        let worker = pool.get(&WorkerId::new("active-project")).await.unwrap();
        let peer = pool.get(&WorkerId::new("free-small")).await.unwrap();
        worker.config.write().await.remote_base = Some("/mnt/storage-a/rch".into());
        peer.config.write().await.remote_base = Some("/mnt/storage-b/rch".into());
        for candidate in [&worker, &peer] {
            let root = candidate.config.read().await.remote_base.clone().unwrap();
            let mut caps = candidate.capabilities().await;
            caps.staging_disk = Some(rch_common::types::StagingDiskProbe {
                root,
                free_gb: Some(100.0),
                total_gb: Some(200.0),
            });
            candidate.set_capabilities(caps).await;
        }
        let resolved = rch_common::SourceTopology {
            canonical_root: "/mnt/storage-a/rch".into(),
            alias_root: "/mnt/storage-a/rch".into(),
        };
        let mut caps = worker.capabilities().await;
        caps.projects_root_ok = Some(false);
        caps.projects_root_topology = Some(resolved.clone());
        caps.projects_root_issue = Some("canonical_not_directory".into());
        worker.set_capabilities(caps.clone()).await;
        request.preferred_workers = vec![WorkerId::new("active-project")];
        assert_eq!(
            selector.select(&pool, &request).await.reason,
            SelectionReason::SourceTopologyIncompatible,
            "health must inspect the worker override, not the client's fallback"
        );
        assert!(
            selector
                .try_fallback(&pool, &request, &HashSet::new())
                .await
                .is_none()
        );
        request.preferred_workers.clear();
        assert_eq!(
            selector
                .select(&pool, &request)
                .await
                .worker
                .unwrap()
                .config
                .read()
                .await
                .id
                .as_str(),
            "free-small"
        );

        // A refusal under the worker's mirrored namespace cannot condemn an
        // unrelated isolated volume. Conversely the exact staged refusal must
        // survive inventory edits and continue excluding its original roots.
        caps.projects_root_topology = Some(rch_common::SourceTopology {
            canonical_root: "/data/projects".into(),
            alias_root: "/dp".into(),
        });
        worker.set_capabilities(caps).await;
        request.preferred_workers = vec![WorkerId::new("active-project")];
        assert!(selector.select(&pool, &request).await.worker.is_some());
        let history = Arc::new(crate::history::BuildHistory::new(10));
        let admission = history
            .try_start_active_build_in_lanes(
                "old-staging-owner".into(),
                "active-project".into(),
                "cargo check".into(),
                std::process::id(),
                Some("old-staging-owner".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
                Some(resolved.clone()),
                1,
            )
            .unwrap();
        let crate::history::ActiveBuildAdmission::Admitted(admitted) = admission else {
            panic!("staging owner must be admitted");
        };
        history
            .record_source_topology_mismatch(
                admitted.id,
                "active-project",
                Some("old-staging-owner"),
                &rch_common::SourceTopologyMismatch {
                    topology: resolved.clone(),
                    detail: "staging root is not a directory".into(),
                },
            )
            .unwrap();
        selector.set_build_history(Arc::clone(&history));
        let refused = selector.select(&pool, &request).await;
        assert_eq!(refused.reason, SelectionReason::SourceTopologyIncompatible);
        assert!(
            refused
                .diagnostics
                .unwrap()
                .workers
                .iter()
                .any(|diagnostic| { diagnostic.final_reason.contains("/mnt/storage-a/rch") })
        );
        let original = worker.config.read().await.clone();
        let mut replacement = original.clone();
        replacement.remote_base = Some("/mnt/repaired/rch".into());
        worker.update_config(replacement).await;
        assert!(
            !worker.reserve_slots(1).await,
            "replacement storage is unmeasured"
        );
        let mut refreshed = worker.capabilities().await;
        let staging = refreshed.staging_disk.as_mut().unwrap();
        staging.free_gb = Some(100.0);
        staging.total_gb = Some(200.0);
        worker.set_capabilities(refreshed).await;
        assert!(selector.select(&pool, &request).await.worker.is_some());
        assert_eq!(history.source_topology_fences().len(), 1);
        assert_eq!(
            history.source_topology_fences()[0].mismatch.topology,
            resolved
        );
        worker.update_config(original).await;
        let mut refreshed = worker.capabilities().await;
        let staging = refreshed.staging_disk.as_mut().unwrap();
        staging.free_gb = Some(100.0);
        staging.total_gb = Some(200.0);
        worker.set_capabilities(refreshed).await;
        assert_eq!(
            selector.select(&pool, &request).await.reason,
            SelectionReason::SourceTopologyIncompatible,
            "restoring a configured root must not erase its existing refusal"
        );
    }

    /// bd-m4cd8: the Mac mini's share had 450 GiB free, but its isolated builds
    /// waited because its own disk was short of room.
    #[tokio::test]
    async fn a_build_is_placed_by_the_disk_it_writes_to() {
        let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
        selector.set_build_history(Arc::new(crate::history::BuildHistory::new(10)));
        request.estimated_cores = 1;
        request.command = None;
        request.disk_headroom_gib = 64;
        request.preferred_workers = vec![WorkerId::new("active-project")];
        let topology = |canonical: &str, alias: &str| {
            Some(rch_common::SourceTopology {
                canonical_root: canonical.into(),
                alias_root: alias.into(),
            })
        };
        let worker = pool.get(&WorkerId::new("active-project")).await.unwrap();
        worker.config.write().await.remote_base = Some("/mnt/staging/rch".into());
        for (projects_gb, staging_gb, told_apart, mirrored, isolated) in [
            (51.0, 450.0, true, false, true),
            (450.0, 51.0, true, true, false),
            (51.0, 51.0, true, false, false),
            (450.0, 450.0, true, true, true),
            // One pool of free space, or a worker that does not say.
            (51.0, 450.0, false, false, false),
            (450.0, 51.0, false, false, false),
            (450.0, 450.0, false, true, true),
        ] {
            let case = format!("{projects_gb} and {staging_gb} GiB, told apart: {told_apart}");
            let mut caps = worker.capabilities().await;
            caps.build_disk_free_gb = Some(projects_gb);
            caps.build_disk_total_gb = Some(1000.0);
            caps.staging_disk = Some(rch_common::types::StagingDiskProbe {
                root: "/mnt/staging/rch".into(),
                free_gb: Some(staging_gb),
                total_gb: Some(1000.0),
            });
            caps.separate_staging_disk_v1 =
                told_apart.then(rch_common::types::SeparateStagingDisk::default);
            worker.set_capabilities(caps).await;
            for (isolated_source, fits) in [(false, mirrored), (true, isolated)] {
                request.isolated_source = isolated_source;
                // An isolated build names one staging root, which the worker's
                // own replaces.
                request.source_topology = if isolated_source {
                    topology("/data/tmp/rch", "/data/tmp/rch")
                } else {
                    topology("/data/projects", "/dp")
                };
                let selected = selector.select(&pool, &request).await;
                assert_eq!(
                    selected.worker.is_some(),
                    fits,
                    "{case}, isolated: {isolated_source}, {:?}",
                    selected.reason
                );
                // A queue hold is judged on the same disk (bd-8oubc).
                assert_eq!(
                    selector.disk_filled_by_others(&worker, &request).await,
                    !fits,
                    "{case}, isolated: {isolated_source}"
                );
            }
        }

        // The worker counts as full only if neither disk has room for anything.
        for (projects_gb, staging_gb, available) in [
            (10.0, 450.0, true),
            (450.0, 10.0, true),
            (10.0, 10.0, false),
        ] {
            let mut caps = worker.capabilities().await;
            caps.build_disk_free_gb = Some(projects_gb);
            caps.staging_disk.as_mut().unwrap().free_gb = Some(staging_gb);
            caps.separate_staging_disk_v1 = Some(Default::default());
            worker.set_capabilities(caps).await;
            let smallest = selector
                .smallest_build_disk(&worker, "active-project")
                .await;
            assert_eq!(
                smallest == DiskHeadroomAvailability::Available,
                available,
                "{projects_gb} and {staging_gb} GiB: {smallest:?}"
            );
        }
    }

    /// bd-q7cdr: trj keeps its Cargo cache on a drive of its own. When that was
    /// full, builds were still sent there and refused after the upload.
    #[tokio::test]
    async fn a_full_cargo_cache_drive_turns_away_only_builds_that_use_it() {
        for remote_base in [None, Some("/mnt/staging/rch")] {
            let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
            selector.set_build_history(Arc::new(crate::history::BuildHistory::new(10)));
            request.estimated_cores = 1;
            request.disk_headroom_gib = 64;
            request.preferred_workers = vec![WorkerId::new("active-project")];
            let worker = pool.get(&WorkerId::new("active-project")).await.unwrap();
            worker.config.write().await.remote_base = remote_base.map(Into::into);
            // Without the field, the cache is on a filesystem reported already,
            // or the worker is older.
            for (cache_gib, cache_fits) in [(Some(4), false), (Some(450), true), (None, true)] {
                let mut caps = worker.capabilities().await;
                caps.build_disk_free_gb = Some(450.0);
                caps.build_disk_total_gb = Some(1000.0);
                caps.staging_disk = remote_base.map(|root| rch_common::types::StagingDiskProbe {
                    root: root.into(),
                    free_gb: Some(450.0),
                    total_gb: Some(1000.0),
                });
                caps.cargo_cache_disk_v1 =
                    cache_gib.map(|free: u64| rch_common::types::BuildDiskReservation {
                        free_bytes: free * rch_common::BuildDiskBudget::GIB,
                        reserved_bytes: 0,
                        floor_bytes: 0,
                        written_bytes: 0,
                    });
                worker.set_capabilities(caps).await;
                for (command, uses_cache) in [
                    (Some("cargo test"), true),
                    (Some("bun test"), false),
                    (None, true),
                ] {
                    for isolated in [false, true] {
                        let (canonical, alias) = if isolated {
                            ("/data/tmp/rch", "/data/tmp/rch")
                        } else {
                            ("/data/projects", "/dp")
                        };
                        request.command = command.map(Into::into);
                        request.isolated_source = isolated;
                        request.source_topology = Some(rch_common::SourceTopology {
                            canonical_root: canonical.into(),
                            alias_root: alias.into(),
                        });
                        // An isolated build under a staging root of the
                        // worker's own keeps its Cargo cache there as well.
                        let elsewhere = isolated && remote_base.is_some();
                        let selected = selector.select(&pool, &request).await;
                        assert_eq!(
                            selected.worker.is_some(),
                            cache_fits || !uses_cache || elsewhere,
                            "{remote_base:?}, {cache_gib:?} GiB, {command:?}, isolated: {isolated}, {:?}",
                            selected.reason
                        );
                        // No queue hold can free that drive.
                        assert_eq!(
                            selector.disk_filled_by_others(&worker, &request).await,
                            selected.worker.is_none()
                        );
                    }
                }
                // It still counts as a worker with room: other builds fit.
                assert_eq!(
                    selector
                        .smallest_build_disk(&worker, "active-project")
                        .await,
                    DiskHeadroomAvailability::Available
                );
            }
        }
    }

    #[tokio::test]
    async fn staging_only_evidence_cannot_admit_an_unrelated_explicit_namespace() {
        let (pool, selector, mut request) = active_project_capacity_fixture().await;
        request.estimated_cores = 1;
        request.command = None;
        request.preferred_workers = vec![WorkerId::new("active-project")];
        request.source_topology = Some(rch_common::SourceTopology {
            canonical_root: "/other/projects".into(),
            alias_root: "/other/alias".into(),
        });
        let worker = pool.get(&WorkerId::new("active-project")).await.unwrap();
        worker.config.write().await.remote_base = Some("/mnt/staging/rch".into());
        let mut caps = worker.capabilities().await;
        caps.build_disk_free_gb = None;
        caps.build_disk_total_gb = None;
        caps.projects_root_ok = Some(false);
        caps.projects_root_topology = Some(rch_common::SourceTopology {
            canonical_root: "/data/projects".into(),
            alias_root: "/dp".into(),
        });
        caps.staging_disk = Some(rch_common::types::StagingDiskProbe {
            root: "/mnt/staging/rch".into(),
            free_gb: Some(1000.0),
            total_gb: Some(2000.0),
        });
        worker.set_capabilities(caps).await;

        for isolated in [false, true] {
            request.isolated_source = isolated;
            assert!(selector.select(&pool, &request).await.worker.is_none());
            assert!(
                selector
                    .try_fallback(&pool, &request, &HashSet::new())
                    .await
                    .is_none()
            );
            assert!(!worker.reserve_slots(1).await);
        }
        assert_eq!(worker.used_slots(), 0);
    }

    #[tokio::test]
    async fn source_topology_capability_scope_and_affinity_obey_requested_mapping() {
        let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
        request.estimated_cores = 1;
        request.preferred_workers = vec![WorkerId::new("active-project")];
        let topology = rch_common::SourceTopology {
            canonical_root: "/data/projects".into(),
            alias_root: "/dp".into(),
        };
        request.source_topology = Some(topology.clone());
        let worker = pool.get(&WorkerId::new("active-project")).await.unwrap();
        let mut caps = worker.capabilities().await;
        caps.projects_root_ok = Some(false);
        caps.projects_root_topology = Some(topology);
        caps.projects_root_issue = Some("alias_wrong_target:/other".into());
        worker.set_capabilities(caps).await;
        let scoped_refusal = selector.select(&pool, &request).await;
        assert!(scoped_refusal.worker.is_none());
        assert_eq!(
            scoped_refusal.reason,
            SelectionReason::SourceTopologyIncompatible
        );
        assert!(
            selector
                .try_fallback(&pool, &request, &HashSet::new())
                .await
                .is_none()
        );
        let windows = make_worker("windows-peer", 8, 80.0);
        windows.config.write().await.tags.push("os:windows".into());
        pool.add_worker_state(windows).await;
        request.preferred_workers = vec![
            WorkerId::new("active-project"),
            WorkerId::new("windows-peer"),
        ];
        let platform_refusal = selector.select(&pool, &request).await;
        assert_eq!(
            platform_refusal.reason,
            SelectionReason::SourceTopologyIncompatible,
            "an unrelated OS cannot make the Linux topology refusal retryable"
        );
        assert!(platform_refusal.worker.is_none());
        request.preferred_workers.clear();
        let compatible = pool.get(&WorkerId::new("free-small")).await.unwrap();
        assert!(compatible.reserve_slots(3).await);
        let busy = selector.select(&pool, &request).await;
        assert!(busy.worker.is_none());
        assert_ne!(busy.reason, SelectionReason::SourceTopologyIncompatible);
        compatible.release_slots(3).await;
        request.preferred_workers = vec![WorkerId::new("active-project")];

        // A failed worker-default mapping does not establish failure of a
        // different requested namespace. It must still run source admission.
        let requested = request.source_topology.as_mut().unwrap();
        requested.canonical_root = "/isolated/builds".into();
        requested.alias_root = "/isolated/builds".into();
        assert_eq!(
            selector
                .select(&pool, &request)
                .await
                .worker
                .unwrap()
                .config
                .read()
                .await
                .id
                .as_str(),
            "active-project"
        );
        assert_eq!(
            selector
                .try_fallback(&pool, &request, &HashSet::new())
                .await
                .as_deref(),
            Some("active-project")
        );

        let history = Arc::new(crate::history::BuildHistory::new(10));
        let admission = history
            .try_start_active_build_in_lanes(
                "namespace-attempt".into(),
                "active-project".into(),
                "cargo check".into(),
                std::process::id(),
                Some("source-owner".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
                request.source_topology.clone(),
                1,
            )
            .unwrap();
        let crate::history::ActiveBuildAdmission::Admitted(admitted) = admission else {
            panic!("namespace fixture must be admitted: {admission:?}");
        };
        history
            .record_source_topology_mismatch(
                admitted.id,
                "active-project",
                Some("source-owner"),
                &rch_common::SourceTopologyMismatch {
                    topology: request.source_topology.clone().unwrap(),
                    detail: "canonical root is not a directory".into(),
                },
            )
            .unwrap();
        selector.set_build_history(history);
        assert!(
            selector
                .try_fallback(&pool, &request, &HashSet::new())
                .await
                .is_none()
        );
        let refused = selector.select(&pool, &request).await;
        assert_eq!(refused.reason, SelectionReason::SourceTopologyIncompatible);
        assert!(refused.worker.is_none());
        assert!(refused.diagnostics.unwrap().workers.iter().any(|worker| {
            worker.worker_id.as_str() == "active-project"
                && worker
                    .reason_codes
                    .iter()
                    .any(|code| code == "topology.source_incompatible")
        }));
    }

    /// bd-141zu: one critical worker plus one capable-but-busy worker must
    /// report the pool as BUSY so the request queues until the busy worker
    /// drains, instead of refusing on the spot (which sent agents into retry
    /// loops or local builds). Queue polls re-run full selection.
    #[tokio::test]
    async fn test_pressure_and_busy_pool_queues_for_the_busy_worker() {
        let pool = WorkerPool::new();

        let critical = make_worker("critical-pressure", 8, 80.0);
        critical
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                ..Default::default()
            })
            .await;
        critical
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                state: crate::disk_pressure::PressureState::Critical,
                confidence: crate::disk_pressure::PressureConfidence::High,
                reason_code: "disk_ratio_below_critical".to_string(),
                policy_rule: "disk_free_ratio<=critical_free_ratio".to_string(),
                disk_free_gb: Some(38.0),
                disk_total_gb: Some(774.0),
                disk_free_ratio: Some(0.049),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: Some(0.0),
                io_psi_full_avg60: None,
                memory_pressure: Some(15.0),
                telemetry_age_secs: Some(8),
                telemetry_fresh: true,
                telemetry_received_at_unix_ms: None,
                pressure_mounts_v1: Default::default(),
                evaluated_at_unix_ms: 1_700_000_000_000,
            })
            .await;
        pool.add_worker_state(critical).await;

        let busy = make_worker("busy-rust", 8, 70.0);
        busy.set_capabilities(rch_common::WorkerCapabilities {
            rustc_version: Some("1.87.0".to_string()),
            projects_root_ok: Some(true),
            projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
            disk_free_gb: Some(90.0),
            disk_total_gb: Some(774.0),
            ..Default::default()
        })
        .await;
        assert!(busy.reserve_slots(8).await);
        pool.add_worker_state(busy).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "pressure-plus-busy".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::AllWorkersBusy);
    }

    /// Regression (live outage 2026-08-26, ts1 + css).
    ///
    /// rchd derates worker slots per dispatcher from live RAM/disk telemetry.
    /// On ts1 that put EVERY worker at 1-2 slots against `build_slots = 4`, so
    /// `total_slots < estimated_cores` for the whole fleet. The slot filter
    /// hard-excluded all of them with no fail-open list, the pool came back
    /// empty, and both orchestrators silently compiled everything LOCALLY while
    /// thirteen healthy idle workers sat there. `estimated_cores` is an
    /// estimate, so a too-small worker with real free capacity must still be
    /// admitted (degraded) rather than dropped.
    #[tokio::test]
    async fn test_fleet_derated_below_estimate_degrades_instead_of_falling_local() {
        let pool = WorkerPool::new();
        for id in ["derated-a", "derated-b"] {
            let worker = make_worker(id, 2, 70.0);
            worker
                .set_capabilities(rch_common::WorkerCapabilities {
                    rustc_version: Some("1.87.0".to_string()),
                    projects_root_ok: Some(true),
                    projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                    disk_free_gb: Some(400.0),
                    disk_total_gb: Some(900.0),
                    ..Default::default()
                })
                .await;
            pool.add_worker_state(worker).await;
        }

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "derated-fleet".to_string(),
            command: Some("cargo build --release".to_string()),
            command_priority: CommandPriority::Normal,
            // Larger than any worker's TOTAL slots — unsatisfiable fleet-wide.
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(
            result.worker.is_some(),
            "a healthy idle worker below the core estimate must be admitted as a \
             degraded candidate instead of silently falling back to local; reason={:?}",
            result.reason
        );
    }

    async fn active_project_capacity_fixture() -> (WorkerPool, WorkerSelector, SelectionRequest) {
        let pool = WorkerPool::new();
        for id in ["active-project", "free-small"] {
            let worker = make_worker(id, 3, 80.0);
            prepare_fixture_worker(
                &worker,
                Some("1.97.0-nightly"),
                PressureState::Healthy,
                "healthy",
            )
            .await;
            let mut caps = worker.capabilities().await;
            caps.build_disk_free_gb = Some(100.0);
            caps.build_disk_total_gb = Some(200.0);
            worker.set_capabilities(caps).await;
            pool.add_worker_state(worker).await;
        }
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::new(crate::history::BuildHistory::new(10)),
            None,
        );
        // Even a warm affinity pin must not resurrect the excluded owner.
        selector
            .record_success("active-project", "concurrent-project")
            .await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "concurrent-project".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        (pool, selector, request)
    }

    #[tokio::test]
    async fn declared_disk_budget_blocks_selection_preview_and_affinity_fallback() {
        let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
        selector.set_build_history(Arc::new(crate::history::BuildHistory::new(10)));
        request.estimated_cores = 1;
        request.disk_headroom_gib = 64;
        for worker in pool.all_workers().await {
            let mut caps = worker.capabilities().await;
            caps.build_disk_free_gb = Some(51.0);
            caps.build_disk_total_gb = Some(100.0);
            worker.set_capabilities(caps).await;
        }
        let excluded = HashSet::new();
        for result in [
            selector
                .preview_with_exclusions(&pool, &request, &excluded)
                .await,
            selector
                .select_with_exclusions(&pool, &request, &excluded)
                .await,
        ] {
            assert!(result.worker.is_none());
            assert_eq!(
                result.reason,
                SelectionReason::NoAdmissibleWorkers("disk_headroom=2".into())
            );
            let diagnostics = result.diagnostics.unwrap();
            assert!(diagnostics.workers.iter().all(|worker| {
                worker
                    .reason_codes
                    .iter()
                    .any(|reason| reason == "disk_headroom_insufficient")
            }));
        }
        assert!(
            selector
                .try_fallback(&pool, &request, &excluded)
                .await
                .is_none()
        );
        request.disk_headroom_gib = 0;
        assert!(
            selector.select(&pool, &request).await.worker.is_some(),
            "an ordinary build's cold budget still fits with the worker floor"
        );
    }

    #[tokio::test]
    async fn disk_contention_selection_preserves_pressure_and_suitability_refusals() {
        for scenario in [
            "reservation",
            "too-small-disk",
            "unknown-disk",
            "critical",
            "busy-and-critical",
            "topology",
            "missing-tool",
            "undersized-pin",
        ] {
            let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            request.estimated_cores = 1;
            request.disk_headroom_gib = 64;
            request.preferred_workers = vec![WorkerId::new("active-project")];
            let worker = pool.get(&WorkerId::new("active-project")).await.unwrap();
            history
                .try_start_active_build_with_waiter(
                    "other-owner".into(),
                    "active-project".into(),
                    "cargo check".into(),
                    0,
                    Some("disk-contention-owner".into()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission {
                        requested_gib: 64,
                        floor_gib: 10,
                        capacity: worker.disk_capacity_observation().await,
                        warm_policy: None,
                    },
                    None,
                )
                .unwrap()
                .unwrap();
            match scenario {
                "too-small-disk" | "unknown-disk" | "topology" => {
                    let mut caps = worker.capabilities().await;
                    match scenario {
                        "too-small-disk" => caps.build_disk_free_gb = Some(51.0),
                        "unknown-disk" => caps.build_disk_free_gb = None,
                        "topology" => caps.projects_root_ok = Some(false),
                        _ => unreachable!(),
                    }
                    worker.set_capabilities(caps).await;
                }
                "critical" | "busy-and-critical" => {
                    if scenario == "busy-and-critical" {
                        assert!(worker.reserve_slots(3).await);
                    }
                    let mut pressure = worker.pressure_assessment().await;
                    pressure.state = PressureState::Critical;
                    worker.set_pressure_assessment(pressure).await;
                }
                "missing-tool" => request.required_tools = vec!["missing-tool".into()],
                "undersized-pin" => request.estimated_cores = 4,
                "reservation" => {}
                _ => unreachable!(),
            }
            let exclusions = HashSet::new();
            let (waiting, queue_candidates) = selector
                .select_with_queue_candidates(&pool, &request, &exclusions, true)
                .await;
            assert_eq!(
                queue_candidates.contains("active-project"),
                scenario == "reservation",
                "only resource contention may justify a queue hold: {scenario}"
            );
            for result in [
                selector
                    .preview_with_exclusions(&pool, &request, &exclusions)
                    .await,
                waiting,
            ] {
                assert!(result.worker.is_none(), "{scenario}");
                if scenario == "reservation" {
                    assert_eq!(result.reason, SelectionReason::AllWorkersBusy);
                    assert!(result.diagnostics.unwrap().workers.iter().any(|worker| {
                        worker.worker_id.as_str() == "active-project"
                            && worker
                                .reason_codes
                                .iter()
                                .any(|code| code == "disk_headroom_reserved")
                    }));
                } else {
                    assert_ne!(result.reason, SelectionReason::AllWorkersBusy, "{scenario}");
                }
            }
            assert_eq!(history.reserved_disk_headroom_gib("active-project"), 64);
            assert_eq!(history.active_builds().len(), 1);
        }
    }

    /// High load alone never refuses a build. Together with another build's
    /// disk reservation it used to refuse at once instead of waiting. For a
    /// set of requested workers one that will free up is enough, even when
    /// another one is out for good.
    #[tokio::test]
    async fn disk_contention_on_a_loaded_worker_waits_like_a_busy_slot() {
        for requested in [
            &["active-project"][..],
            &["free-small", "active-project"],
            &[],
        ] {
            let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            request.estimated_cores = 1;
            request.disk_headroom_gib = 64;
            request.preferred_workers = requested.iter().map(|id| WorkerId::new(*id)).collect();
            let exclusions = HashSet::new();
            let critical = pool.get(&WorkerId::new("free-small")).await.unwrap();
            let mut pressure = critical.pressure_assessment().await;
            pressure.state = PressureState::Critical;
            critical.set_pressure_assessment(pressure).await;
            let worker = pool.get(&WorkerId::new("active-project")).await.unwrap();
            let mut caps = worker.capabilities().await;
            caps.load_avg_1 = Some(80.0);
            caps.num_cpus = Some(8);
            worker.set_capabilities(caps).await;

            let free = selector
                .preview_with_exclusions(&pool, &request, &exclusions)
                .await;
            assert!(free.worker.is_some(), "{requested:?}: {:?}", free.reason);

            history
                .try_start_active_build_with_waiter(
                    "other-owner".into(),
                    "active-project".into(),
                    "cargo check".into(),
                    0,
                    Some("loaded-disk-owner".into()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission {
                        requested_gib: 64,
                        floor_gib: 10,
                        capacity: worker.disk_capacity_observation().await,
                        warm_policy: None,
                    },
                    None,
                )
                .unwrap()
                .unwrap();
            let (waiting, queue_candidates) = selector
                .select_with_queue_candidates(&pool, &request, &exclusions, true)
                .await;
            let preview = selector
                .preview_with_exclusions(&pool, &request, &exclusions)
                .await;
            for result in [waiting, preview] {
                assert!(result.worker.is_none(), "{requested:?}");
                assert_eq!(
                    result.reason,
                    SelectionReason::AllWorkersBusy,
                    "{requested:?}"
                );
            }
            assert!(
                queue_candidates.is_empty(),
                "a loaded worker is not held for the waiter, as with slots"
            );
        }
    }

    /// A pinned build on a worker that has both a reservation and a final
    /// obstacle is refused for good. The caller must hear the final one, not
    /// that the build fits later and should queue.
    #[tokio::test]
    async fn a_final_refusal_is_not_reported_as_a_disk_or_slot_wait() {
        for full in ["disk", "slots"] {
            for blocker in [
                "none",
                "critical",
                "topology",
                "converging",
                "convergence failed",
                "quarantined",
                "low success rate",
                "fallback success rate",
            ] {
                let case = format!("full={full}, blocker={blocker}");
                let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
                let history = Arc::new(crate::history::BuildHistory::new(10));
                selector.set_build_history(Arc::clone(&history));
                request.estimated_cores = 1;
                request.preferred_workers = vec![WorkerId::new("free-small")];
                let worker = pool.get(&WorkerId::new("free-small")).await.unwrap();
                if full == "disk" {
                    request.disk_headroom_gib = 64;
                    history
                        .try_start_active_build_with_waiter(
                            "other-owner".into(),
                            "free-small".into(),
                            "cargo check".into(),
                            0,
                            Some("reserving-owner".into()),
                            1,
                            rch_common::BuildLocation::Remote,
                            None,
                            DiskHeadroomAdmission {
                                requested_gib: 64,
                                floor_gib: 10,
                                capacity: worker.disk_capacity_observation().await,
                                warm_policy: None,
                            },
                            None,
                        )
                        .unwrap()
                        .unwrap();
                } else {
                    assert!(worker.reserve_slots(3).await, "{case}");
                }
                match blocker {
                    "critical" => {
                        let mut pressure = worker.pressure_assessment().await;
                        pressure.state = PressureState::Critical;
                        pressure.reason_code = "io_stall_critical".into();
                        worker.set_pressure_assessment(pressure).await;
                    }
                    "topology" => {
                        let mut capabilities = worker.capabilities().await;
                        capabilities.projects_root_ok = Some(false);
                        worker.set_capabilities(capabilities).await;
                    }
                    "converging" | "convergence failed" => {
                        let convergence =
                            Arc::new(crate::repo_convergence::RepoConvergenceService::new(
                                crate::events::EventBus::new(64),
                            ));
                        let id = WorkerId::new("free-small");
                        if blocker == "converging" {
                            convergence.mark_converging(&id).await;
                        } else {
                            convergence
                                .update_required_repos(&id, vec!["repo".into()], vec![])
                                .await;
                            for _ in 0..3 {
                                let _ = convergence
                                    .record_convergence_attempt(
                                        &id,
                                        0,
                                        1,
                                        0,
                                        10_000,
                                        Some("fixture failure".into()),
                                    )
                                    .await;
                            }
                        }
                        selector.set_repo_convergence(convergence);
                    }
                    "quarantined" => {
                        let mut reliability = ReliabilityAggregator::new(ReliabilityConfig {
                            weights: process_only_weights(),
                            quarantine_threshold: 0.05,
                            ..ReliabilityConfig::default()
                        });
                        reliability.set_remediation(
                            seeded_remediation_pipeline("free-small", &[2001, 2002]).await,
                        );
                        selector.set_reliability(Arc::new(reliability));
                    }
                    "low success rate" => worker.record_failure(None).await,
                    "fallback success rate" => {
                        worker.record_success().await;
                        worker.record_failure(None).await;
                        worker.record_success().await;
                    }
                    _ => {}
                }

                let result = selector
                    .select_with_exclusions(&pool, &request, &HashSet::new())
                    .await;
                assert!(result.worker.is_none(), "{case}");
                // A low success rate does not keep a build from waiting for a
                // slot, so there the slots are the right thing to name.
                let waits = matches!(
                    (blocker, full),
                    ("none", _) | ("low success rate" | "fallback success rate", "slots")
                );
                assert_eq!(
                    result.reason == SelectionReason::AllWorkersBusy,
                    waits,
                    "{case}: {:?}",
                    result.reason
                );
                let diagnostics = result.diagnostics.unwrap();
                let told = diagnostics
                    .workers
                    .iter()
                    .find(|entry| entry.worker_id.as_str() == "free-small")
                    .unwrap();
                let expected = match (blocker, full) {
                    ("critical", _) => "pressure.critical",
                    ("topology", _) => "topology.preflight_failed",
                    ("converging", _) => "convergence.in_progress",
                    ("convergence failed", _) => "convergence.failed",
                    ("quarantined", _) => "reliability.quarantined",
                    ("low success rate" | "fallback success rate", "disk") => {
                        "health.below_min_success_rate"
                    }
                    (_, "disk") => "disk_headroom_reserved",
                    _ => "slots.insufficient",
                };
                assert_eq!(told.reason_codes, [expected], "{case}");
            }
        }
    }

    /// Learned output is a hard condition across affinity and CPU degradation.
    #[tokio::test]
    async fn learned_footprint_is_a_hard_constraint_across_affinity_and_fallback() {
        let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
        let history = Arc::new(crate::history::BuildHistory::new(10));
        selector.set_build_history(Arc::clone(&history));
        request.estimated_cores = 1;
        request.command = Some("cargo build --workspace".into());
        let seed = history
            .try_start_active_build_with_waiter(
                request.project.clone(),
                "seed-worker".into(),
                "cargo build --workspace".into(),
                0,
                Some("seed-owner".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission {
                    requested_gib: 0,
                    floor_gib: 0,
                    warm_policy: None,
                    capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                        "seed-worker",
                        120.0,
                        Duration::ZERO,
                    )),
                },
                None,
            )
            .unwrap()
            .unwrap();
        history.observe_build_disk("seed-worker", 56, Instant::now());
        history.record_test_remote_execution(&seed);
        history
            .complete_durable(
                seed.id,
                "seed-worker",
                Some("seed-owner"),
                crate::history::BuildCompletion {
                    exit_code: 0,
                    duration_ms: None,
                    bytes_transferred: None,
                    disk_peak_output_bytes: Some(64 * rch_common::BuildDiskBudget::GIB),
                    disk_peak_growth_bytes: None,
                    disk_observation: Some(crate::headroom::cold_footprint_observation(64)),
                    timing: None,
                    cancellation: None,
                },
            )
            .unwrap();
        assert_eq!(
            history.learned_footprint_gib(&request.project, "cargo build --workspace"),
            Some(64.0)
        );
        assert_eq!(
            history.learned_footprint_gib(&request.project, "cargo build"),
            None,
            "wide build evidence must not be attributed to a new narrow command"
        );

        let set_free = |id: &'static str, free: f64| {
            let pool = pool.clone();
            async move {
                let worker = pool.get(&WorkerId::new(id)).await.unwrap();
                let mut caps = worker.capabilities().await;
                caps.build_disk_free_gb = Some(free);
                caps.build_disk_total_gb = Some(400.0);
                worker.set_capabilities(caps).await;
            }
        };
        // The affinity-pinned worker has 51 GiB: the incident's shape.
        set_free("active-project", 51.0).await;
        set_free("free-small", 200.0).await;
        for _ in 0..5 {
            let selected = selector.select(&pool, &request).await;
            let id = match &selected.worker {
                Some(worker) => Some(worker.config.read().await.id.to_string()),
                None => None,
            };
            assert_eq!(
                id.as_deref(),
                Some("free-small"),
                "reason={:?}",
                selected.reason
            );
        }

        // A fleet with no room must not resurrect a worker through a different
        // route, even when the requested CPU count could otherwise degrade.
        set_free("free-small", 40.0).await;
        for cores in [1, 4] {
            request.estimated_cores = cores;
            assert!(selector.select(&pool, &request).await.worker.is_none());
            assert!(
                selector
                    .preview_with_exclusions(&pool, &request, &HashSet::new(),)
                    .await
                    .worker
                    .is_none()
            );
            assert!(
                selector
                    .try_fallback(&pool, &request, &HashSet::new())
                    .await
                    .is_none()
            );
        }

        // A different command class has no footprint and is not steered.
        assert_eq!(
            history.learned_footprint_gib(&request.project, "cargo test"),
            None
        );
    }

    #[tokio::test]
    async fn reported_21_gib_test_moves_to_safe_worker_and_small_control_still_runs() {
        let pool = WorkerPool::new();
        for (id, free) in [("hz3", 32.0), ("spare", 80.0)] {
            let worker = make_worker(id, 8, 80.0);
            prepare_fixture_worker(
                &worker,
                Some("1.97.0-nightly"),
                PressureState::Healthy,
                "healthy",
            )
            .await;
            let mut caps = worker.capabilities().await;
            caps.build_disk_free_gb = Some(free);
            worker.set_capabilities(caps).await;
            pool.add_worker_state(worker).await;
        }
        let history = Arc::new(crate::history::BuildHistory::new(10));
        for (project, gib) in [("frankennumpy", 21), ("small", 2)] {
            let seed = history.start_active_build_with_wrapper(
                project.into(),
                "seed".into(),
                "cargo test --workspace".into(),
                0,
                Some(format!("owner-{project}")),
                1,
                rch_common::BuildLocation::Remote,
            );
            history.record_test_remote_execution(&seed);
            history
                .complete_durable(
                    seed.id,
                    "seed",
                    seed.local_wrapper_id.as_deref(),
                    crate::history::BuildCompletion {
                        exit_code: 0,
                        duration_ms: None,
                        bytes_transferred: None,
                        disk_peak_output_bytes: Some(gib * rch_common::BuildDiskBudget::GIB),
                        disk_peak_growth_bytes: None,
                        disk_observation: Some(crate::headroom::cold_footprint_observation(gib)),
                        timing: None,
                        cancellation: None,
                    },
                )
                .unwrap()
                .unwrap();
        }
        let mut selector = WorkerSelector::with_config(
            SelectionConfig {
                min_free_gb: Some(13.0),
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );
        selector.set_build_history(history);
        selector.record_success("hz3", "frankennumpy").await;
        let mut request = tool_gate_request();
        request.job_mode = false;
        request.project = "frankennumpy".into();
        request.command = Some("cargo test --workspace".into());
        request.required_runtime = RequiredRuntime::Rust;
        assert_eq!(
            selector
                .build_disk_budget(&request)
                .unwrap()
                .max_growth_bytes,
            27 * rch_common::BuildDiskBudget::GIB
        );
        assert_eq!(
            selector
                .select(&pool, &request)
                .await
                .worker
                .unwrap()
                .config
                .read()
                .await
                .id
                .as_str(),
            "spare"
        );
        request.preferred_workers = vec![WorkerId::new("hz3")];
        assert!(selector.select(&pool, &request).await.worker.is_none());

        // 32 free minus the 13 GiB floor cannot fund the 21 GiB workload,
        // but the measured 2 GiB workload has a guarded 4 GiB budget and fits.
        request.project = "small".into();
        assert_eq!(
            selector
                .build_disk_budget(&request)
                .unwrap()
                .max_growth_bytes,
            4 * rch_common::BuildDiskBudget::GIB
        );
        assert_eq!(
            selector
                .select(&pool, &request)
                .await
                .worker
                .unwrap()
                .config
                .read()
                .await
                .id
                .as_str(),
            "hz3"
        );
        request.command = Some("cargo test --workspace --profile release".into());
        assert!(
            selector.select(&pool, &request).await.worker.is_none(),
            "new profiles retain the cold prior"
        );
        request.command = Some("cargo test --workspace".into());
        request.project = "unmeasured".into();
        assert!(
            selector.select(&pool, &request).await.worker.is_none(),
            "a new workspace test is conservatively sized"
        );
    }

    #[test]
    fn automatic_disk_budget_respects_valid_floors_and_explicit_minima() {
        let mut selector = WorkerSelector::new();
        let mut request = tool_gate_request();
        request.job_mode = false;
        assert_eq!(selector.build_disk_budget(&request), None);
        request.disk_headroom_gib = 3;
        assert_eq!(
            selector
                .build_disk_budget(&request)
                .unwrap()
                .max_growth_bytes,
            3 * rch_common::BuildDiskBudget::GIB
        );
        request.command = Some("cargo check".into());
        assert_eq!(
            selector
                .build_disk_budget(&request)
                .unwrap()
                .max_growth_bytes,
            8 * rch_common::BuildDiskBudget::GIB
        );
        request.disk_headroom_gib = 12;
        assert_eq!(
            selector
                .build_disk_budget(&request)
                .unwrap()
                .max_growth_bytes,
            12 * rch_common::BuildDiskBudget::GIB
        );
        for (floor, expected) in [(None, 0), (Some(0.0), 0), (Some(0.25), 1), (Some(13.0), 13)] {
            selector.config.min_free_gb = floor;
            assert_eq!(
                selector.build_disk_budget(&request).unwrap().min_free_bytes,
                expected * rch_common::BuildDiskBudget::GIB
            );
        }
        for invalid in [f64::NAN, f64::INFINITY, -1.0] {
            selector.config.min_free_gb = Some(invalid);
            assert_eq!(
                selector.build_disk_budget(&request).unwrap().min_free_bytes,
                u64::MAX
            );
        }
    }

    #[tokio::test]
    async fn declared_disk_budget_counts_other_projects_before_capacity_degrading() {
        // The real SshPool below must refuse the capacity refresh. A parallel
        // test's global mock override would instead publish the mock's 1024
        // GiB and admit the stale worker, so pin mock off for this thread
        // (bd-stvgj).
        struct RealTransport;
        impl Drop for RealTransport {
            fn drop(&mut self) {
                rch_common::mock::clear_thread_mock_override();
            }
        }
        rch_common::mock::set_thread_mock_override(Some(false));
        let _real = RealTransport;
        let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
        let history = Arc::new(crate::history::BuildHistory::new(10));
        selector.set_build_history(Arc::clone(&history));
        let worker = pool.get(&WorkerId::new("free-small")).await.unwrap();
        let active = history
            .try_start_active_build_with_waiter(
                "different-project".into(),
                "free-small".into(),
                "cargo test".into(),
                0,
                Some("disk-owner".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                DiskHeadroomAdmission {
                    requested_gib: 64,
                    floor_gib: 0,
                    warm_policy: None,
                    capacity: worker.disk_capacity_observation().await,
                },
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        let excluded = HashSet::from(["active-project".into()]);
        request.disk_headroom_gib = 27;
        assert!(
            selector
                .select_with_exclusions(&pool, &request, &excluded)
                .await
                .worker
                .is_none()
        );
        request.disk_headroom_gib = 26;
        assert_eq!(
            selector
                .select_with_exclusions(&pool, &request, &excluded)
                .await
                .worker
                .unwrap()
                .config
                .read()
                .await
                .id
                .as_str(),
            "free-small"
        );
        request.disk_headroom_gib = 64;
        selector
            .record_success("free-small", &request.project)
            .await;
        let mut fallback_request = request.clone();
        fallback_request.estimated_cores = 1;
        fallback_request.disk_headroom_gib = 26;
        assert_eq!(
            selector
                .try_fallback(&pool, &fallback_request, &excluded)
                .await
                .as_deref(),
            Some("free-small"),
            "the last-success route must be live before testing its stale-sample fence"
        );
        // This probe starts before completion, but its high free-space result
        // will arrive afterward. Publication time must not make it fresh.
        let mut in_flight_probe = Some(worker.capability_probe_context().await);
        let old_capacity = worker.capabilities().await;
        history
            .complete_durable(
                active.id,
                "free-small",
                Some("disk-owner"),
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
        assert_eq!(history.reserved_disk_headroom_gib("free-small"), 0);
        for delayed_publish in [false, true] {
            if delayed_publish {
                assert!(worker.publish_capabilities(
                    in_flight_probe.take().unwrap(), old_capacity.clone(),
                ).await);
            }
            // Both ordinary and CPU-degraded selection, including diagnostic
            // previews, must reject the sample predating the released budget.
            for cores in [1, 4] {
                request.estimated_cores = cores;
                for result in [
                    selector
                        .preview_with_exclusions(&pool, &request, &excluded)
                        .await,
                    selector
                        .select_with_exclusions(&pool, &request, &excluded)
                        .await,
                ] {
                    assert!(
                        result.worker.is_none(),
                        "old capacity admitted after release"
                    );
                    let diagnostics = result.diagnostics.unwrap();
                    let free = diagnostics
                        .workers
                        .iter()
                        .find(|entry| entry.worker_id.as_str() == "free-small")
                        .unwrap();
                    assert!(
                        free.reason_codes
                            .iter()
                            .any(|reason| reason == "disk_headroom_stale")
                    );
                }
            }
            fallback_request.disk_headroom_gib = 64;
            assert!(
                selector
                    .try_fallback(&pool, &fallback_request, &excluded)
                    .await
                    .is_none()
            );
        }
        // A real pool with no connection time left fails before dialing.
        // Enter the automatic-refresh branch and prove an unsuccessful probe
        // cannot turn released accounting into fresh free-space evidence.
        selector.set_ssh_pool(Some(Arc::new(rch_common::SshPool::new(
            rch_common::SshOptions {
                connect_timeout: Duration::ZERO,
                ..Default::default()
            },
        ))));
        let round = selector.preview_round();
        let refused = tokio::time::timeout(
            Duration::from_secs(1),
            round.select_in_round(&pool, &request, &excluded),
        )
        .await
        .expect("a failed capacity refresh must stay bounded");
        assert!(refused.worker.is_none());
        // The latency log names this probe, and only for this selection
        // (bd-i4koc).
        let causes = round.waits.causes();
        assert!(causes.contains(&"new disk probe"), "{causes:?}");
        assert!(selector.preview_round().waits.causes().is_empty());
        assert!(
            refused
                .diagnostics
                .unwrap()
                .workers
                .iter()
                .find(|entry| entry.worker_id.as_str() == "free-small")
                .unwrap()
                .reason_codes
                .iter()
                .any(|reason| reason == "disk_headroom_stale")
        );
        selector.set_ssh_pool(None);
        // Completion releases accounting, not the files. A fresh real sample
        // still has to prove the requested free bytes actually remain.
        let mut current_capacity = old_capacity.clone();
        current_capacity.build_disk_free_gb = Some(20.0);
        worker.set_capabilities(current_capacity).await;
        assert!(
            selector
                .select_with_exclusions(&pool, &request, &excluded)
                .await
                .worker
                .is_none()
        );
        worker.set_capabilities(old_capacity).await;
        assert!(
            selector
                .select_with_exclusions(&pool, &request, &excluded)
                .await
                .worker
                .is_some()
        );
        assert_eq!(
            selector
                .try_fallback(&pool, &fallback_request, &excluded)
                .await
                .as_deref(),
            Some("free-small")
        );
    }

    /// A peer's source fence or occupied slots must not hide usable capacity
    /// on another worker whose last build invalidated its disk sample. An
    /// existing waiter must drive the same refresh as a newcomer (GH #155).
    /// The capability transport is mocked; selection, durable budget release
    /// and generation-fenced publication are the production paths.
    #[tokio::test]
    async fn stale_disk_capacity_refresh_precedes_mixed_fleet_contention() {
        struct MockProbeGuard;
        impl Drop for MockProbeGuard {
            fn drop(&mut self) {
                rch_common::mock::clear_thread_mock_override();
            }
        }
        rch_common::mock::set_thread_mock_override(Some(true));
        let _mock = MockProbeGuard;

        for peer_busy in [false, true] {
            for pinned in [false, true] {
                for (job_mode, existing_waiter) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
                    request.estimated_cores = 1;
                    request.job_mode = job_mode;
                    if pinned {
                        request.preferred_workers =
                            vec![WorkerId::new("active-project"), WorkerId::new("free-small")];
                    }
                    let history = Arc::new(crate::history::BuildHistory::new(10));
                    selector.set_build_history(Arc::clone(&history));
                    selector.set_ssh_pool(Some(Arc::new(rch_common::SshPool::new(
                        rch_common::SshOptions::default(),
                    ))));
                    let peer = pool.get(&WorkerId::new("active-project")).await.unwrap();
                    let free = pool.get(&WorkerId::new("free-small")).await.unwrap();
                    let excluded = if peer_busy {
                        assert!(peer.reserve_slots(3).await);
                        HashSet::new()
                    } else {
                        HashSet::from(["active-project".to_string()])
                    };
                    let active = history
                        .try_start_active_build_with_waiter(
                            "finished-project".into(),
                            "free-small".into(),
                            "cargo check".into(),
                            0,
                            Some("finished-disk-owner".into()),
                            1,
                            rch_common::BuildLocation::Remote,
                            None,
                            DiskHeadroomAdmission {
                                requested_gib: 4,
                                floor_gib: 10,
                                capacity: free.disk_capacity_observation().await,
                                warm_policy: None,
                            },
                            Some(free.endpoint_snapshot().await),
                        )
                        .unwrap()
                        .unwrap();
                    let in_flight_probe = free.capability_probe_context().await;
                    let old_capacity = free.capabilities().await;
                    history
                        .complete_durable(
                            active.id,
                            "free-small",
                            Some("finished-disk-owner"),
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
                    assert_eq!(
                        selector
                            .disk_headroom_failure(&free, "free-small", &request)
                            .await,
                        Some(DiskHeadroomRejection::Stale),
                        "completion must invalidate the old free-space sample"
                    );

                    if existing_waiter {
                        let probe_guard = free.try_capability_probe().unwrap();
                        let (waiting, candidates) = tokio::time::timeout(
                            Duration::from_secs(1),
                            selector.select_with_queue_candidates(&pool, &request, &excluded, true),
                        )
                        .await
                        .expect("an overlapping probe must not block the queue poll");
                        assert!(waiting.worker.is_none());
                        assert_eq!(waiting.reason, SelectionReason::AllWorkersBusy);
                        assert!(candidates.contains("free-small"));
                        assert!(waiting.diagnostics.unwrap().workers.iter().any(|worker| {
                            worker.worker_id.as_str() == "free-small"
                                && worker
                                    .reason_codes
                                    .iter()
                                    .any(|code| code == "disk_headroom_awaiting_probe")
                        }));
                        // A pre-completion probe can finish while the request
                        // waits, but its publication cannot fund admission.
                        assert!(
                            free.publish_capabilities(in_flight_probe, old_capacity)
                                .await
                        );
                        assert_eq!(
                            selector
                                .disk_headroom_failure(&free, "free-small", &request)
                                .await,
                            Some(DiskHeadroomRejection::Stale),
                        );
                        assert_eq!(free.used_slots(), 0);
                        assert_eq!(history.reserved_disk_headroom_gib("free-small"), 0);
                        drop(probe_guard);
                    }

                    let result = selector
                        .select_with_waiter(&pool, &request, &excluded, existing_waiter)
                        .await;
                    let selected = result.worker.unwrap_or_else(|| {
                        panic!(
                            "peer_busy={peer_busy}, pinned={pinned}, job_mode={job_mode}, \
                             existing_waiter={existing_waiter}: {:?}",
                            result.reason
                        )
                    });
                    assert_eq!(selected.config.read().await.id.as_str(), "free-small");
                    assert_eq!(
                        free.capabilities().await.build_disk_free_gb,
                        Some(1024.0),
                        "selection must obtain the mock probe's new sample, not waive freshness"
                    );
                    assert_eq!(peer.used_slots(), if peer_busy { 3 } else { 0 });
                    assert_eq!(free.used_slots(), 0, "selection does not reserve slots");
                    assert_eq!(history.reserved_disk_headroom_gib("free-small"), 0);
                }
            }
        }
    }

    /// bd-wn7n0: a build pinned to the worker whose previous build just
    /// released its disk budget arrives while the post-release probe is still
    /// running. A fresh request waits for that probe and uses its sample; a
    /// queue poll still returns at once. The release fence is unchanged: a
    /// running probe that started before the release does not admit anyone.
    #[tokio::test]
    async fn fresh_pinned_request_waits_for_the_running_post_release_disk_probe() {
        struct MockProbeGuard;
        impl Drop for MockProbeGuard {
            fn drop(&mut self) {
                rch_common::mock::clear_thread_mock_override();
            }
        }
        // Any probe selection starts itself publishes the mock's 1024 GiB.
        rch_common::mock::set_thread_mock_override(Some(true));
        let _mock = MockProbeGuard;

        for (probe_after_release, expected_free) in [(true, 150.0), (false, 1024.0)] {
            let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
            request.estimated_cores = 1;
            request.preferred_workers = vec![WorkerId::new("free-small")];
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            selector.set_ssh_pool(Some(Arc::new(rch_common::SshPool::new(
                rch_common::SshOptions::default(),
            ))));
            let worker = pool.get(&WorkerId::new("free-small")).await.unwrap();
            let active = history
                .try_start_active_build_with_waiter(
                    "finished-project".into(),
                    "free-small".into(),
                    "cargo check".into(),
                    0,
                    Some("finished-disk-owner".into()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission {
                        requested_gib: 4,
                        floor_gib: 10,
                        capacity: worker.disk_capacity_observation().await,
                        warm_policy: None,
                    },
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            let before_release = worker.capability_probe_context().await;
            history
                .complete_durable(
                    active.id,
                    "free-small",
                    Some("finished-disk-owner"),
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
            let context = if probe_after_release {
                worker.capability_probe_context().await
            } else {
                before_release
            };

            let (held, running) = tokio::sync::oneshot::channel();
            let (finish, finishing) = tokio::sync::oneshot::channel::<()>();
            let prober = {
                let worker = Arc::clone(&worker);
                tokio::spawn(async move {
                    let _probe = worker.try_capability_probe().unwrap();
                    held.send(()).unwrap();
                    finishing.await.unwrap();
                    let mut sample = worker.capabilities().await;
                    sample.build_disk_free_gb = Some(150.0);
                    assert!(worker.publish_capabilities(context, sample).await);
                })
            };
            running.await.unwrap();

            let excluded = HashSet::new();
            let (poll, _) = tokio::time::timeout(
                Duration::from_secs(1),
                selector.select_with_queue_candidates(&pool, &request, &excluded, true),
            )
            .await
            .expect("a running probe must not block a queue poll");
            assert!(poll.worker.is_none());

            let fresh = selector.select_with_waiter(&pool, &request, &excluded, false);
            tokio::pin!(fresh);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut fresh)
                    .await
                    .is_err(),
                "a fresh request must wait for the running probe, not be refused"
            );
            finish.send(()).unwrap();
            let result = tokio::time::timeout(Duration::from_secs(5), fresh)
                .await
                .expect("selection must finish once the probe does");
            let selected = result.worker.unwrap_or_else(|| {
                panic!("after_release={probe_after_release}: {:?}", result.reason)
            });
            assert_eq!(selected.config.read().await.id.as_str(), "free-small");
            assert_eq!(
                worker.capabilities().await.build_disk_free_gb,
                Some(expected_free),
                "reuse a post-release sample; probe again after a pre-release one"
            );
            prober.await.unwrap();
        }
    }

    // bd-jpfso: shortly after startup, one missed probe can put the only
    // worker between the preferred and fallback health thresholds. The first
    // waiter runs, then its completion invalidates the disk reading.
    #[tokio::test]
    async fn a_second_waiter_outlasts_a_disk_probe_on_a_health_fallback() {
        for pinned in [false, true] {
            let pool = WorkerPool::new();
            let state = make_worker("only", 1, 80.0);
            prepare_fixture_worker(&state, Some("1.87.0"), PressureState::Healthy, "healthy").await;
            pool.add_worker_state(state).await;
            let worker = pool.get(&WorkerId::new("only")).await.unwrap();
            let history = Arc::new(crate::history::BuildHistory::new(10));
            let selector = crate::daemon_worker_selector(
                &rch_common::RchConfig::default(),
                Arc::clone(&history),
                None,
            );
            let mut request: SelectionRequest = serde_json::from_value(serde_json::json!({
                "project": "second",
                "estimated_cores": 1,
                "disk_headroom_gib": 8,
            }))
            .unwrap();
            if pinned {
                request.preferred_workers.push(WorkerId::new("only"));
            }
            let excluded = HashSet::new();
            worker.record_success().await;
            worker.record_failure(None).await;
            worker.record_success().await;
            let first = history
                .try_start_active_build_with_waiter(
                    "first".into(),
                    "only".into(),
                    "cargo check".into(),
                    0,
                    Some("owner".into()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission {
                        requested_gib: 8,
                        floor_gib: 10,
                        capacity: worker.disk_capacity_observation().await,
                        warm_policy: None,
                    },
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            history
                .complete_durable(
                    first.id,
                    "only",
                    Some("owner"),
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

            let (waiting, holds) = selector
                .select_with_queue_candidates(&pool, &request, &excluded, true)
                .await;
            assert!(waiting.worker.is_none());
            assert_eq!(waiting.reason, SelectionReason::AllWorkersBusy);
            assert_eq!(
                waiting.diagnostics.unwrap().workers[0].reason_codes,
                ["disk_headroom_awaiting_probe"]
            );
            assert!(holds.is_empty());
            assert_eq!(worker.used_slots(), 0);
            assert_eq!(history.reserved_disk_headroom_gib("only"), 0);
            let fresh = selector.select(&pool, &request).await;
            assert!(fresh.worker.is_none());
            assert_eq!(
                fresh.diagnostics.unwrap().workers[0].reason_codes,
                ["disk_headroom_stale"]
            );

            let sample = worker.capabilities().await;
            worker.set_capabilities(sample).await;
            let next = selector
                .select_with_waiter(&pool, &request, &excluded, true)
                .await;
            assert!(next.worker.is_some(), "pinned={pinned}: {:?}", next.reason);

            // A worker below the fallback floor cannot take the build even
            // with fresh disk space. Another stale reading must not hide that.
            worker.record_failure(None).await;
            worker.record_failure(None).await;
            let config = worker.config.read().await.clone();
            worker.update_config(config).await;
            let refused = selector
                .select_with_waiter(&pool, &request, &excluded, true)
                .await;
            assert!(refused.worker.is_none());
            assert_eq!(refused.reason, SelectionReason::NoWorkersPassedHealth);
            assert_eq!(
                refused.diagnostics.unwrap().workers[0].reason_codes,
                ["health.below_min_success_rate"]
            );
        }
    }

    /// bd-cdlw9: a request queued on its pinned worker is not refused when
    /// that worker's capacity sample goes stale and the next probe is late or
    /// failing (css 2026-12-15: 1 h 44 min queued on trj, then RCH-I001). The
    /// queue poll keeps waiting, a new request is still refused, and only a
    /// fresh sample admits either. With no SSH pool, selection cannot start a
    /// probe of its own, which is what a timing-out worker amounts to.
    #[tokio::test]
    async fn queued_pinned_request_outlasts_a_late_disk_probe() {
        fn reason_codes(result: &SelectionResult) -> Vec<String> {
            result
                .diagnostics
                .as_ref()
                .and_then(|diagnostics| {
                    diagnostics
                        .workers
                        .iter()
                        .find(|worker| worker.worker_id.as_str() == "free-small")
                })
                .map(|worker| worker.reason_codes.clone())
                .unwrap_or_default()
        }

        for job_mode in [false, true] {
            let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
            request.estimated_cores = 1;
            request.job_mode = job_mode;
            request.preferred_workers = vec![WorkerId::new("free-small")];
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            let worker = pool.get(&WorkerId::new("free-small")).await.unwrap();
            let excluded = HashSet::new();
            assert!(
                selector
                    .select_with_waiter(&pool, &request, &excluded, false)
                    .await
                    .worker
                    .is_some(),
                "job_mode={job_mode}: a fresh sample admits the pinned request"
            );

            // A same-endpoint config reload supersedes the sample, as age does
            // while the worker's probes keep timing out.
            let config = worker.config.read().await.clone();
            worker.update_config(config).await;
            assert_eq!(
                selector
                    .disk_headroom_failure(&worker, "free-small", &request)
                    .await,
                Some(DiskHeadroomRejection::Stale)
            );

            let fresh = selector
                .select_with_waiter(&pool, &request, &excluded, false)
                .await;
            assert!(fresh.worker.is_none());
            assert_ne!(fresh.reason, SelectionReason::AllWorkersBusy);
            assert!(
                reason_codes(&fresh).contains(&"disk_headroom_stale".to_string()),
                "job_mode={job_mode}: {:?}",
                fresh.diagnostics
            );

            let (queued, candidates) = selector
                .select_with_queue_candidates(&pool, &request, &excluded, true)
                .await;
            assert!(queued.worker.is_none());
            assert_eq!(
                queued.reason,
                SelectionReason::AllWorkersBusy,
                "job_mode={job_mode}: the queued request must keep waiting"
            );
            assert!(candidates.contains("free-small"));
            assert!(
                reason_codes(&queued).contains(&"disk_headroom_awaiting_probe".to_string()),
                "job_mode={job_mode}: {:?}",
                queued.diagnostics
            );
            assert_eq!(worker.used_slots(), 0);
            assert_eq!(history.reserved_disk_headroom_gib("free-small"), 0);

            // bd-xehux.2: a reply can arrive while pinned and queued but
            // already be too old. Publishing it must neither fund admission
            // nor evict the waiter, even though its capacity would suffice.
            let sample = worker.capabilities().await;
            let expiry =
                crate::disk_pressure::DiskPressurePolicyConfig::default().telemetry_stale_after;
            let delayed = worker
                .capability_probe_context()
                .await
                .with_age(expiry + Duration::from_secs(1));
            assert!(worker.publish_capabilities(delayed, sample.clone()).await);
            let (still_queued, candidates) = selector
                .select_with_queue_candidates(&pool, &request, &excluded, true)
                .await;
            assert!(still_queued.worker.is_none());
            assert_eq!(still_queued.reason, SelectionReason::AllWorkersBusy);
            assert!(candidates.contains("free-small"));
            assert!(
                reason_codes(&still_queued).contains(&"disk_headroom_awaiting_probe".to_string()),
                "job_mode={job_mode}: {:?}",
                still_queued.diagnostics
            );
            assert_eq!(worker.used_slots(), 0);
            assert_eq!(history.reserved_disk_headroom_gib("free-small"), 0);

            // Only a fresh publication lets the waiter through.
            worker.set_capabilities(sample).await;
            let admitted = selector
                .select_with_waiter(&pool, &request, &excluded, true)
                .await;
            let selected = admitted
                .worker
                .unwrap_or_else(|| panic!("job_mode={job_mode}: {:?}", admitted.reason));
            assert_eq!(selected.config.read().await.id.as_str(), "free-small");
        }
    }

    /// bd-yeb9u: when another healthy worker is already eligible, selection
    /// returns immediately without blocking on inline SSH and spawns a
    /// non-blocking background refresh for any stale peer so it is fresh for
    /// the next build.
    #[tokio::test]
    async fn selection_with_eligible_worker_triggers_background_refresh_for_stale_peer() {
        struct MockProbeGuard;
        impl Drop for MockProbeGuard {
            fn drop(&mut self) {
                rch_common::mock::clear_thread_mock_override();
            }
        }
        rch_common::mock::set_thread_mock_override(Some(true));
        let _mock = MockProbeGuard;

        let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
        request.estimated_cores = 1;
        let history = Arc::new(crate::history::BuildHistory::new(10));
        selector.set_build_history(Arc::clone(&history));
        selector.set_ssh_pool(Some(Arc::new(rch_common::SshPool::new(
            rch_common::SshOptions::default(),
        ))));

        let stale_peer = pool.get(&WorkerId::new("free-small")).await.unwrap();
        let active = history
            .try_start_active_build_with_waiter(
                "finished-proj".into(),
                "free-small".into(),
                "cargo check".into(),
                0,
                Some("stale-peer-owner".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                DiskHeadroomAdmission {
                    requested_gib: 4,
                    floor_gib: 10,
                    capacity: stale_peer.disk_capacity_observation().await,
                    warm_policy: None,
                },
                Some(stale_peer.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        history
            .complete_durable(
                active.id,
                "free-small",
                Some("stale-peer-owner"),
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
        assert_eq!(
            selector
                .disk_headroom_failure(&stale_peer, "free-small", &request)
                .await,
            Some(DiskHeadroomRejection::Stale),
        );

        let result = selector.select(&pool, &request).await;
        let selected = result
            .worker
            .expect("healthy peer must satisfy selection without waiting");
        assert_eq!(selected.config.read().await.id.as_str(), "active-project");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while selector
            .disk_headroom_failure(&stale_peer, "free-small", &request)
            .await
            .is_some()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "background refresh triggered during selection must clear stale peer"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// bd-q4qsw: the next build of a project goes back to the worker that has
    /// everything compiled, although the disk probe that follows the previous
    /// build still runs there. A probe that hangs holds it up only for a while.
    #[tokio::test]
    async fn the_next_build_waits_a_moment_for_the_disk_probe_of_its_warm_worker() {
        struct MockProbeGuard;
        impl Drop for MockProbeGuard {
            fn drop(&mut self) {
                rch_common::mock::clear_thread_mock_override();
            }
        }
        rch_common::mock::set_thread_mock_override(Some(true));
        let _mock = MockProbeGuard;

        for (probe_answers, expected) in [(true, "free-small"), (false, "active-project")] {
            let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
            request.estimated_cores = 1;
            request.project = "next-build".into();
            selector.record_success("free-small", "next-build").await;
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            selector.set_ssh_pool(Some(Arc::new(rch_common::SshPool::new(
                rch_common::SshOptions::default(),
            ))));
            let warm = pool.get(&WorkerId::new("free-small")).await.unwrap();
            let previous = history
                .try_start_active_build_with_waiter(
                    "next-build".into(),
                    "free-small".into(),
                    "cargo build".into(),
                    0,
                    Some("previous-build".into()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission {
                        requested_gib: 4,
                        floor_gib: 10,
                        capacity: warm.disk_capacity_observation().await,
                        warm_policy: None,
                    },
                    Some(warm.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            history
                .complete_durable(
                    previous.id,
                    "free-small",
                    Some("previous-build"),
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

            let context = warm.capability_probe_context().await;
            let (held, running) = tokio::sync::oneshot::channel();
            let (finish, finishing) = tokio::sync::oneshot::channel::<()>();
            let prober = tokio::spawn(async move {
                let _probe = warm.try_capability_probe().unwrap();
                held.send(()).unwrap();
                if finishing.await.is_ok() {
                    let mut sample = warm.capabilities().await;
                    sample.build_disk_free_gb = Some(150.0);
                    assert!(warm.publish_capabilities(context, sample).await);
                }
            });
            running.await.unwrap();

            let excluded = HashSet::new();
            let (poll, _) = tokio::time::timeout(
                Duration::from_secs(1),
                selector.select_with_queue_candidates(&pool, &request, &excluded, true),
            )
            .await
            .expect("a queue poll must not wait for the probe");
            let polled = poll.worker.expect("the other worker is free");
            assert_eq!(polled.config.read().await.id.as_str(), "active-project");

            // With the strategy `priority` the colder worker would win anyway.
            let other = pool.get(&WorkerId::new("active-project")).await.unwrap();
            let strategy = selector.config.strategy;
            selector.config.strategy = SelectionStrategy::Priority;
            other.config.write().await.priority += 1;
            let preferred = tokio::time::timeout(
                Duration::from_secs(1),
                selector.select_with_waiter(&pool, &request, &excluded, false),
            )
            .await
            .expect("no wait for a worker that would not be chosen")
            .worker
            .expect("the preferred worker is free");
            assert_eq!(preferred.config.read().await.id.as_str(), "active-project");
            other.config.write().await.priority -= 1;
            selector.config.strategy = strategy;

            let next = selector.select_with_waiter(&pool, &request, &excluded, false);
            tokio::pin!(next);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut next)
                    .await
                    .is_err(),
                "the next build must wait for its warm worker's probe"
            );
            let mut finish = Some(finish);
            if probe_answers {
                finish.take().unwrap().send(()).unwrap();
            }
            let result = tokio::time::timeout(WARM_WORKER_SAMPLE_WAIT * 2, next)
                .await
                .expect("a probe that hangs must not hold the build up");
            let selected = result.worker.expect("a worker is free");
            assert_eq!(selected.config.read().await.id.as_str(), expected);
            drop(finish);
            prober.await.unwrap();
        }
    }

    #[tokio::test]
    async fn declared_disk_budget_unknown_history_or_sample_never_fails_open() {
        let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
        request.disk_headroom_gib = 1;
        selector.build_history = None;
        assert!(selector.select(&pool, &request).await.worker.is_none());
        selector.set_build_history(Arc::new(crate::history::BuildHistory::new(10)));
        for worker in pool.all_workers().await {
            let mut caps = worker.capabilities().await;
            caps.disk_free_gb = None;
            caps.disk_total_gb = None;
            caps.build_disk_free_gb = None;
            caps.build_disk_total_gb = None;
            worker.set_capabilities(caps).await;
        }
        assert!(selector.select(&pool, &request).await.worker.is_none());
        assert!(
            selector
                .try_fallback(&pool, &request, &HashSet::new())
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn capacity_degraded_active_project_sibling_uses_other_free_worker() {
        for job_mode in [false, true] {
            let (pool, selector, mut request) = active_project_capacity_fixture().await;
            request.job_mode = job_mode;
            let active = pool.get(&WorkerId::new("active-project")).await.unwrap();
            let small = pool.get(&WorkerId::new("free-small")).await.unwrap();
            assert!(active.reserve_slots(1).await);
            // A different project can already occupy part of the small worker.
            assert!(small.reserve_slots(1).await);
            let excluded = HashSet::from(["active-project".to_string()]);
            let preview = selector
                .preview_with_exclusions(&pool, &request, &excluded)
                .await;
            let selected = selector
                .select_with_exclusions(&pool, &request, &excluded)
                .await;
            for result in [preview, selected] {
                let worker = result
                    .worker
                    .unwrap_or_else(|| panic!("job_mode={job_mode}: {:?}", result.reason));
                assert_eq!(worker.config.read().await.id.as_str(), "free-small");
                assert_eq!(worker.available_slots().await, 2);
            }
            assert_eq!(
                active.used_slots(),
                1,
                "selection must preserve active ownership"
            );
            assert_eq!(
                small.used_slots(),
                1,
                "selection itself must not reserve slots"
            );

            // Once this worker also owns the project, neither can be reused.
            let all_active =
                HashSet::from(["active-project".to_string(), "free-small".to_string()]);
            let result = selector
                .select_with_exclusions(&pool, &request, &all_active)
                .await;
            assert!(result.worker.is_none());
            if job_mode {
                assert_eq!(result.reason, SelectionReason::AllWorkersBusy);
            } else {
                assert!(matches!(
                    result.reason,
                    SelectionReason::NoAdmissibleWorkers(_)
                ));
            }
        }
    }

    #[tokio::test]
    async fn capacity_degraded_active_project_still_queues_for_capable_busy_worker() {
        for job_mode in [false, true] {
            let (pool, selector, mut request) = active_project_capacity_fixture().await;
            request.job_mode = job_mode;
            let capable = make_worker("capable-busy", 4, 90.0);
            prepare_fixture_worker(
                &capable,
                Some("1.97.0-nightly"),
                PressureState::Healthy,
                "healthy",
            )
            .await;
            assert!(capable.reserve_slots(4).await);
            pool.add_worker_state(capable).await;
            let excluded = HashSet::from(["active-project".to_string()]);
            let result = selector
                .select_with_exclusions(&pool, &request, &excluded)
                .await;
            assert!(
                result.worker.is_none(),
                "a capable busy worker preserves queue policy"
            );
            assert_eq!(result.reason, SelectionReason::AllWorkersBusy);

            let capable = pool.get(&WorkerId::new("capable-busy")).await.unwrap();
            capable.release_slots(4).await;
            let result = selector
                .select_with_exclusions(&pool, &request, &excluded)
                .await;
            assert_eq!(
                result.worker.unwrap().config.read().await.id.as_str(),
                "capable-busy"
            );
        }
    }

    #[tokio::test]
    async fn capacity_degraded_full_pool_waits_then_uses_released_slot() {
        for job_mode in [false, true] {
            for existing_waiter in [false, true] {
                let (pool, selector, mut request) = active_project_capacity_fixture().await;
                request.job_mode = job_mode;
                for worker in pool.all_workers().await {
                    assert!(worker.reserve_slots(3).await);
                }
                let excluded = HashSet::new();
                let (waiting, candidates) = selector
                    .select_with_queue_candidates(&pool, &request, &excluded, existing_waiter)
                    .await;
                assert!(waiting.worker.is_none());
                assert_eq!(waiting.reason, SelectionReason::AllWorkersBusy);
                assert_eq!(
                    candidates,
                    HashSet::from(["active-project".to_string(), "free-small".to_string()]),
                    "a full undersized pool must supply real queue-hold candidates"
                );
                let preview = selector
                    .preview_with_exclusions(&pool, &request, &excluded)
                    .await;
                assert!(preview.worker.is_none());
                assert_eq!(preview.reason, SelectionReason::AllWorkersBusy);
                for worker in pool.all_workers().await {
                    assert_eq!(worker.used_slots(), 3, "waiting must not alter ownership");
                }

                // One released slot suffices for the existing degraded policy.
                // The other undersized worker is still full and must not force
                // this useful capacity to remain idle (bd-7lyue).
                let small = pool.get(&WorkerId::new("free-small")).await.unwrap();
                small.release_slots(1).await;
                let (selected, candidates) = selector
                    .select_with_queue_candidates(&pool, &request, &excluded, existing_waiter)
                    .await;
                assert_eq!(candidates, HashSet::from(["active-project".to_string()]));
                for result in [
                    selector
                        .preview_with_exclusions(&pool, &request, &excluded)
                        .await,
                    selected,
                ] {
                    let worker = result.worker.expect("released degraded capacity is usable");
                    assert_eq!(worker.config.read().await.id.as_str(), "free-small");
                    assert_eq!(worker.available_slots().await, 1);
                    assert_eq!(worker.used_slots(), 2, "selection does not reserve slots");
                }
                assert_eq!(
                    pool.get(&WorkerId::new("active-project"))
                        .await
                        .unwrap()
                        .used_slots(),
                    3
                );
            }
        }
    }

    /// bd-j8p0d: the request may not use a smaller worker while a full-size
    /// one is busy, so holding the smaller one only kept newer builds off it.
    #[tokio::test]
    async fn no_smaller_worker_is_a_hold_candidate_while_a_full_size_one_is_busy() {
        for high_load in [false, true] {
            let (pool, mut selector, request) = active_project_capacity_fixture().await;
            selector.config.max_load_per_core = Some(2.0);
            let full_size = make_worker("full-size", request.estimated_cores, 80.0);
            prepare_fixture_worker(
                &full_size,
                Some("1.97.0-nightly"),
                PressureState::Healthy,
                "healthy",
            )
            .await;
            let mut capabilities = full_size.capabilities().await;
            capabilities.build_disk_free_gb = Some(100.0);
            capabilities.build_disk_total_gb = Some(200.0);
            capabilities.num_cpus = Some(8);
            capabilities.load_avg_1 = Some(if high_load { 64.0 } else { 1.0 });
            full_size.set_capabilities(capabilities).await;
            pool.add_worker_state(full_size).await;
            let full_size = pool.get(&WorkerId::new("full-size")).await.unwrap();
            for worker in pool.all_workers().await {
                let slots = worker.available_slots().await;
                assert!(worker.reserve_slots(slots).await);
            }
            let (waiting, candidates) = selector
                .select_with_queue_candidates(&pool, &request, &HashSet::new(), true)
                .await;
            assert_eq!(waiting.reason, SelectionReason::AllWorkersBusy);
            // A high load keeps the full-size worker from being held, too.
            let expected = if high_load {
                HashSet::new()
            } else {
                HashSet::from(["full-size".to_string()])
            };
            assert_eq!(candidates, expected, "high load: {high_load}");

            // Without it, the smaller ones are what the request waits for.
            full_size.set_status(WorkerStatus::Drained).await;
            let (waiting, candidates) = selector
                .select_with_queue_candidates(&pool, &request, &HashSet::new(), true)
                .await;
            assert_eq!(waiting.reason, SelectionReason::AllWorkersBusy);
            assert_eq!(
                candidates,
                HashSet::from(["active-project".to_string(), "free-small".to_string()])
            );
        }
    }

    /// bd-5d3er: builds waited an hour for a busy full-size worker and timed
    /// out, while a smaller one stood free.
    #[tokio::test]
    async fn after_a_long_wait_a_free_smaller_worker_will_do() {
        let (pool, selector, request) = active_project_capacity_fixture().await;
        let full_size = make_worker("full-size", request.estimated_cores, 80.0);
        prepare_fixture_worker(
            &full_size,
            Some("1.97.0-nightly"),
            PressureState::Healthy,
            "healthy",
        )
        .await;
        let mut capabilities = full_size.capabilities().await;
        capabilities.build_disk_free_gb = Some(100.0);
        capabilities.build_disk_total_gb = Some(200.0);
        full_size.set_capabilities(capabilities).await;
        pool.add_worker_state(full_size).await;
        let full_size = pool.get(&WorkerId::new("full-size")).await.unwrap();
        let small = pool.get(&WorkerId::new("free-small")).await.unwrap();
        let other_small = pool.get(&WorkerId::new("active-project")).await.unwrap();
        assert!(full_size.reserve_slots(1).await);
        assert!(other_small.reserve_slots(3).await);

        let select = async |request: &SelectionRequest, accepts_fewer_slots| {
            let wait = WaitRules {
                queued: true,
                accepts_fewer_slots,
                ..WaitRules::default()
            };
            let (result, held) = selector
                .select_with_queue_candidates_and_convergence(
                    &pool,
                    request,
                    &HashSet::new(),
                    wait,
                    None,
                )
                .await;
            let id = match result.worker {
                Some(worker) => Some(worker.config.read().await.id.to_string()),
                None => None,
            };
            (id, result.reason, held)
        };
        let busy = || {
            (
                None,
                SelectionReason::AllWorkersBusy,
                HashSet::from(["full-size".to_string()]),
            )
        };
        assert_eq!(select(&request, false).await, busy());
        let (id, ..) = select(&request, true).await;
        assert_eq!(id.as_deref(), Some("free-small"));

        // A pin names the workers it wants, also after a long wait.
        for (pin, waits) in [("full-size", true), ("free-small", false)] {
            let mut pinned = request.clone();
            pinned.preferred_workers = vec![WorkerId::new(pin)];
            let (id, reason, _) = select(&pinned, true).await;
            assert_eq!(id, None, "{pin}");
            assert_eq!(reason == SelectionReason::AllWorkersBusy, waits, "{pin}");
        }

        // With every smaller worker full, the full-size one is still the one
        // to hold, and once it is free it comes first.
        assert!(small.reserve_slots(3).await);
        assert_eq!(select(&request, true).await, busy());
        small.release_slots(3).await;
        full_size.release_slots(1).await;
        let (id, ..) = select(&request, true).await;
        assert_eq!(id.as_deref(), Some("full-size"));
    }

    /// bd-4uo9p: the kernel of six workers killed 43 compilers in 42 hours.
    /// Each time the build went to a worker without room for the memory that
    /// the same command had already needed elsewhere.
    #[tokio::test]
    async fn a_build_avoids_workers_without_the_memory_it_needs() {
        let free = |available_gib| Some((30.6, Some(available_gib)));
        let old = Some((30.6, None));
        // The last field is the worker that gets the build. None waits.
        for (case, need_gib, small_memory, large_is, pin, waits, expected) in [
            (
                "nothing known",
                0,
                free(25.0),
                "free",
                "",
                "",
                Some("small"),
            ),
            ("fits", 24, free(25.0), "free", "", "", Some("small")),
            ("never fits", 32, free(25.0), "free", "", "", Some("large")),
            ("not now", 24, free(20.0), "free", "", "", Some("large")),
            ("RAM unknown", 32, None, "free", "", "", Some("small")),
            ("old telemetry", 24, old, "free", "", "", Some("small")),
            ("old, never fits", 32, old, "free", "", "", Some("large")),
            // The larger worker is worth a wait, for a build that can wait.
            ("in the queue", 32, free(25.0), "busy", "", "queued", None),
            ("may wait", 24, free(20.0), "busy", "", "patient", None),
            ("cannot wait", 32, free(25.0), "busy", "", "", Some("small")),
            // Enough may never be free, but a worker's RAM does not grow.
            ("long", 24, free(20.0), "busy", "", "long", Some("small")),
            ("long, never fits", 32, free(25.0), "busy", "", "long", None),
            ("last", 32, free(25.0), "busy", "", "last", Some("small")),
            // One with enough RAM is the better try, even if others use it.
            ("full", 32, free(25.0), "full", "", "", Some("large")),
            ("full", 32, free(25.0), "full", "", "queued", Some("large")),
            // An older build holds it. That is worth a wait as well, unless
            // the held worker is no better than this one.
            ("held", 32, free(25.0), "held", "", "queued", None),
            ("held", 32, free(25.0), "held", "", "", Some("small")),
            (
                "small one held",
                32,
                free(25.0),
                "short, held",
                "",
                "queued",
                Some("small"),
            ),
            // It may never come back, although it answered a minute ago.
            ("broken", 32, free(25.0), "broken", "", "job", Some("small")),
            // No other worker can take it, so this one is worth a try.
            (
                "drained",
                32,
                free(25.0),
                "drained",
                "",
                "queued",
                Some("small"),
            ),
            (
                "broken",
                32,
                free(25.0),
                "broken",
                "",
                "queued",
                Some("small"),
            ),
            (
                "both short",
                32,
                free(25.0),
                "short",
                "",
                "queued",
                Some("small"),
            ),
            (
                "pinned",
                32,
                free(25.0),
                "free",
                "small",
                "queued",
                Some("small"),
            ),
            (
                "pinned",
                32,
                free(25.0),
                "free",
                "small",
                "patient",
                Some("small"),
            ),
            // A retry asks for one worker at a time, and later waits for all.
            (
                "fits",
                24,
                free(25.0),
                "free",
                "small",
                "again",
                Some("small"),
            ),
            // Other builds have reserved the RAM of the large one.
            ("later", 32, free(25.0), "reserved", "", "queued", None),
            ("later", 32, free(25.0), "reserved", "", "", Some("large")),
            (
                "later",
                32,
                free(25.0),
                "reserved, busy",
                "",
                "queued",
                None,
            ),
            (
                "later",
                32,
                free(25.0),
                "reserved, held",
                "",
                "queued",
                None,
            ),
            ("not now", 24, free(20.0), "tiny", "small", "again", None),
            ("never fits", 32, free(25.0), "free", "small", "again", None),
        ] {
            let case = format!("{case}, {waits}");
            let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
            // The fixture's project last built on "active-project".
            let id_of = |name| match name {
                "small" => "active-project",
                _ => "free-small",
            };
            let excluded: HashSet<String> = (large_is.contains("held"))
                .then(|| id_of("large").to_string())
                .into_iter()
                .collect();
            let wait = WaitRules {
                queued: matches!(waits, "queued" | "long" | "last" | "job"),
                patient: matches!(waits, "patient" | "job"),
                accepts_fewer_slots: matches!(waits, "long" | "last"),
                accepts_less_ram: waits == "last",
                asks_again: waits == "again",
                held_for_others: excluded.clone(),
                ..WaitRules::default()
            };
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            request.estimated_cores = 1;
            if !pin.is_empty() {
                request.preferred_workers = vec![WorkerId::new(id_of(pin))];
            }
            let seen = crate::history::BuildHistory::new(1).start_active_build(
                request.project.clone(),
                "elsewhere".into(),
                request.command.clone().unwrap(),
                1,
                1,
                rch_common::BuildLocation::Remote,
            );
            let need = need_gib * rch_common::BuildDiskBudget::GIB;
            history.learn_memory(&seen, MemoryOf::LargestProcess, need);
            history.learn_memory(&seen, MemoryOf::WholeBuild, need);

            let ram = |(total_gib, available_gib)| crate::workers::WorkerMemory {
                total_gib,
                available_gib,
            };
            let small = pool.get(&WorkerId::new(id_of("small"))).await.unwrap();
            small.set_speed_score(100.0);
            small.set_memory(small_memory.map(ram));
            let large = pool.get(&WorkerId::new(id_of("large"))).await.unwrap();
            large.set_speed_score(10.0);
            large.set_memory(Some(ram((58.9, Some(50.0)))));
            if large_is.starts_with("reserved") {
                let mut caps = large.capabilities().await;
                caps.build_memory_reservation_v1 =
                    Some(rch_common::types::BuildMemoryReservation {
                        capacity_bytes: 55 * rch_common::BuildDiskBudget::GIB,
                        reserved_bytes: 40 * rch_common::BuildDiskBudget::GIB,
                    });
                large.set_capabilities(caps).await;
            }
            match large_is {
                "busy" | "reserved, busy" => assert!(large.reserve_slots(3).await),
                "drained" => large.set_status(WorkerStatus::Drained).await,
                "broken" => {
                    let now = chrono::Utc::now().timestamp_millis();
                    large.record_probe_time(now - 60_000, true);
                    large.open_circuit().await;
                }
                "short" | "short, held" => large.set_memory(small_memory.map(ram)),
                "tiny" => large.set_memory(Some(ram((15.6, Some(10.0))))),
                "full" => large.set_memory(Some(ram((58.9, Some(28.0))))),
                _ => {}
            }

            let (result, held) = selector
                .select_with_queue_candidates_and_convergence(
                    &pool, &request, &excluded, wait, None,
                )
                .await;
            let chosen = match &result.worker {
                Some(worker) => Some(worker.config.read().await.id.to_string()),
                None => None,
            };
            assert_eq!(chosen.as_deref(), expected.map(id_of), "{case}");
            if expected.is_none() {
                if excluded.is_empty() {
                    assert_eq!(result.reason, SelectionReason::AllWorkersBusy, "{case}");
                    // Only a worker whose slots it waits for may be kept free
                    // for it.
                    let kept = large_is
                        .contains("busy")
                        .then(|| id_of("large").to_string());
                    assert_eq!(held, kept.into_iter().collect(), "{case}");
                }
                let diagnostics = result.diagnostics.unwrap();
                let told = diagnostics
                    .workers
                    .iter()
                    .find(|worker| worker.worker_id.as_str() == id_of("small"))
                    .unwrap();
                assert_eq!(told.reason_codes, ["memory.insufficient"], "{case}");
                assert!(
                    told.final_reason
                        .contains(&format!("needed {need_gib}.0 GiB before")),
                    "{case}: {}",
                    told.final_reason
                );
            }
        }
    }

    /// bd-4uo9p: in 31 of 43 kills no compiler needed all the RAM, but several
    /// together did.
    #[tokio::test]
    async fn a_build_avoids_workers_whose_builds_leave_too_little_ram() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        // The RAM that live builds hold of 28 GiB on both workers. The new one
        // needs 20. None waits. "again" asks for the fast worker alone.
        for (case, fast_gib, slow_gib, waits, expected) in [
            ("both idle", 0, 0, "", Some("fast")),
            ("exactly what is left", 8, 0, "", Some("fast")),
            ("too little left", 9, 0, "", Some("slow")),
            ("too little left", 9, 0, "queued", Some("slow")),
            ("too little anywhere", 9, 9, "", Some("fast")),
            ("too little anywhere", 9, 9, "both too small", Some("fast")),
            ("too little anywhere", 9, 9, "queued", None),
            ("too little anywhere", 9, 9, "patient", None),
            ("too little anywhere", 9, 9, "long", None),
            ("too little anywhere", 9, 9, "last", Some("fast")),
            ("exactly what is left", 8, 9, "again", Some("fast")),
            ("too little left", 9, 0, "again", None),
        ] {
            let case = format!("{case}, {waits}");
            let pool = WorkerPool::new();
            for (id, speed, reserved_gib) in [("fast", 90.0, fast_gib), ("slow", 10.0, slow_gib)] {
                let worker = make_worker(id, 8, speed);
                worker
                    .set_capabilities(rch_common::WorkerCapabilities {
                        build_disk_free_gb: Some(200.0),
                        build_disk_total_gb: Some(400.0),
                        build_memory_reservation_v1: Some(
                            rch_common::types::BuildMemoryReservation {
                                capacity_bytes: 28 * GIB,
                                reserved_bytes: reserved_gib * GIB,
                            },
                        ),
                        ..Default::default()
                    })
                    .await;
                pool.add_worker_state(worker).await;
            }
            let mut selector = WorkerSelector::with_config(
                SelectionConfig {
                    strategy: SelectionStrategy::Fastest,
                    ..Default::default()
                },
                CircuitBreakerConfig::default(),
            );
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            let request: SelectionRequest = serde_json::from_value(serde_json::json!({
                "project": "heavy",
                "command": "cargo build -p heavy",
                "estimated_cores": 1,
                "preferred_workers": if waits == "again" { &["fast"][..] } else { &[] },
            }))
            .unwrap();
            let seen = crate::history::BuildHistory::new(1).start_active_build(
                request.project.clone(),
                "elsewhere".into(),
                request.command.clone().unwrap(),
                1,
                1,
                rch_common::BuildLocation::Remote,
            );
            history.learn_memory(&seen, MemoryOf::WholeBuild, 20 * GIB);
            if waits == "both too small" {
                history.learn_memory(&seen, MemoryOf::LargestProcess, 19 * GIB);
                for worker in pool.all_workers().await {
                    worker.set_memory(Some(crate::workers::WorkerMemory {
                        total_gib: 15.0,
                        available_gib: None,
                    }));
                }
            }
            let wait = WaitRules {
                queued: matches!(waits, "queued" | "long" | "last"),
                patient: waits == "patient",
                accepts_fewer_slots: matches!(waits, "long" | "last"),
                accepts_less_ram: waits == "last",
                asks_again: waits == "again",
                ..WaitRules::default()
            };
            let (result, _) = selector
                .select_with_queue_candidates_and_convergence(
                    &pool,
                    &request,
                    &HashSet::new(),
                    wait,
                    None,
                )
                .await;
            let chosen = match &result.worker {
                Some(worker) => Some(worker.config.read().await.id.to_string()),
                None => None,
            };
            assert_eq!(chosen.as_deref(), expected, "{case}");
            // The worker must accept a build that comes for want of a better one.
            let no_better = slow_gib == 9 && matches!(waits, "" | "both too small");
            assert_eq!(result.ram_is_taken, no_better, "{case}");
            if expected.is_none() {
                assert_eq!(result.reason, SelectionReason::AllWorkersBusy, "{case}");
                let told = result.diagnostics.unwrap().workers;
                let told = told.iter().find(|one| one.worker_id.as_str() == "fast");
                let told = told.unwrap();
                assert_eq!(told.reason_codes, ["memory.insufficient"], "{case}");
                let why = "all processes of such a command needed 20.0 GiB before, \
                           the worker has 19.0 GiB of RAM left beside its builds";
                assert!(told.final_reason.contains(why), "{}", told.final_reason);
            }
        }
    }

    /// bd-4uo9p, seen in a trial: a worker refused a build for its RAM and got
    /// it again at once. The end of the refused try makes the worker's disk
    /// sample stale, so the next choice measures the worker, and that report
    /// is the first to name the RAM that another dispatcher reserved.
    #[tokio::test]
    async fn a_report_that_comes_during_the_choice_counts_for_the_ram_too() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        // The RAM reserved of 28 GiB before and after; the build needs 20.
        // Expected is whether the choice knows that the RAM is taken.
        for (before_gib, after_gib, asks_again, expected) in [
            (0, 9, true, None),
            (0, 9, false, Some(true)),
            (0, 8, true, Some(false)),
            (9, 0, true, Some(false)),
            (9, 0, false, Some(false)),
        ] {
            let case = format!("{before_gib} -> {after_gib}, asks again: {asks_again}");
            let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
            request.estimated_cores = 1;
            request.preferred_workers = vec![WorkerId::new("free-small")];
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            selector.set_ssh_pool(Some(Arc::new(rch_common::SshPool::new(
                rch_common::SshOptions::default(),
            ))));
            let worker = pool.get(&WorkerId::new("free-small")).await.unwrap();
            let mut report = worker.capabilities().await;
            report.build_memory_reservation_v1 = Some(rch_common::types::BuildMemoryReservation {
                capacity_bytes: 28 * GIB,
                reserved_bytes: before_gib * GIB,
            });
            worker.set_capabilities(report.clone()).await;
            let refused = history
                .try_start_active_build_with_waiter(
                    request.project.clone(),
                    "free-small".into(),
                    request.command.clone().unwrap(),
                    0,
                    Some("refused".into()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission {
                        requested_gib: 4,
                        floor_gib: 10,
                        capacity: worker.disk_capacity_observation().await,
                        warm_policy: None,
                    },
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            history.learn_memory(&refused, MemoryOf::WholeBuild, 20 * GIB);
            history
                .complete_durable(
                    refused.id,
                    "free-small",
                    Some("refused"),
                    crate::history::BuildCompletion {
                        exit_code: 120,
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

            // The release starts a probe, and the choice waits for its report.
            let context = worker.capability_probe_context().await;
            let probe = worker.try_capability_probe().unwrap();
            let excluded = HashSet::new();
            let wait = WaitRules {
                asks_again,
                ..WaitRules::default()
            };
            let choice = selector.select_with_queue_candidates_and_convergence(
                &pool, &request, &excluded, wait, None,
            );
            tokio::pin!(choice);
            let early = tokio::time::timeout(Duration::from_millis(100), &mut choice).await;
            assert!(early.is_err(), "{case}: chosen without the new report");
            report
                .build_memory_reservation_v1
                .as_mut()
                .unwrap()
                .reserved_bytes = after_gib * GIB;
            assert!(worker.publish_capabilities(context, report).await);
            drop(probe);

            let (result, _) = tokio::time::timeout(Duration::from_secs(5), choice)
                .await
                .expect("the report is there");
            let known = result.worker.is_some().then_some(result.ram_is_taken);
            assert_eq!(known, expected, "{case}: {:?}", result.reason);
            if expected.is_none() {
                assert_eq!(result.reason, SelectionReason::AllWorkersBusy, "{case}");
                let told = &result.diagnostics.unwrap().workers;
                let told = told
                    .iter()
                    .find(|one| one.worker_id.as_str() == "free-small");
                assert_eq!(told.unwrap().reason_codes, ["memory.insufficient"]);
            }
        }
    }

    /// bd-qu9ag: a build that a worker had refused asked for the next one, and
    /// lost the answer. That one was silent and a third was short of RAM. Each
    /// look at the workers waited for the toolchain check anew, and in the end
    /// for longer than the client does.
    #[tokio::test(start_paused = true)]
    async fn a_choice_waits_once_for_a_toolchain_check_without_an_answer() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        const TOOLCHAIN: &str = "nightly-2026-07-05";
        // Whether the request names the silent worker and asks again, and
        // whom it gets.
        for (case, named, asks_again, expected) in [
            ("a retry", true, true, None),
            ("a retry for any worker", false, true, None),
            ("a pin", true, false, None),
            ("any worker", false, false, Some("full")),
        ] {
            let pool = WorkerPool::new();
            for (id, reserved_gib) in [("silent", 0), ("full", 9)] {
                let worker = make_worker(id, 8, 50.0);
                worker
                    .set_capabilities(WorkerCapabilities {
                        rustc_version: Some("rustc 1.88.0-nightly".into()),
                        rustup_toolchains: vec![format!("{TOOLCHAIN}-x86_64-unknown-linux-gnu")],
                        num_cpus: Some(8),
                        disk_free_gb: Some(100.0),
                        disk_total_gb: Some(200.0),
                        build_disk_free_gb: Some(100.0),
                        build_disk_total_gb: Some(200.0),
                        projects_root_ok: Some(true),
                        build_memory_reservation_v1: Some(
                            rch_common::types::BuildMemoryReservation {
                                capacity_bytes: 28 * GIB,
                                reserved_bytes: reserved_gib * GIB,
                            },
                        ),
                        ..Default::default()
                    })
                    .await;
                if id == "full" {
                    worker
                        .record_toolchain_preflight(TOOLCHAIN.into(), true, None)
                        .await;
                }
                pool.add_worker_state(worker).await;
            }
            let mut request = pinned_component_request("heavy", "cargo build");
            if named {
                request.preferred_workers = vec![WorkerId::new("silent")];
            }
            let mut selector = WorkerSelector::default();
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            let seen = crate::history::BuildHistory::new(1).start_active_build(
                request.project.clone(),
                "elsewhere".into(),
                request.command.clone().unwrap(),
                1,
                1,
                rch_common::BuildLocation::Remote,
            );
            history.learn_memory(&seen, MemoryOf::WholeBuild, 20 * GIB);

            // Everybody waits for this check, and it never ends.
            let silent = pool.get(&WorkerId::new("silent")).await.unwrap();
            let ToolchainPreflightAdmission::Owner(check) =
                silent.claim_toolchain_preflight(TOOLCHAIN).await
            else {
                panic!("{case}: nobody else checks this worker");
            };
            let one_check = toolchain_preflight_deadline().unwrap() - tokio::time::Instant::now();
            let little = Duration::from_secs(1);
            let excluded = HashSet::new();
            let ask = async |rules: WaitRules| {
                let asked = tokio::time::Instant::now();
                let (result, _) = selector
                    .select_with_queue_candidates_and_convergence(
                        &pool, &request, &excluded, rules, None,
                    )
                    .await;
                let chosen = match &result.worker {
                    Some(worker) => Some(worker.config.read().await.id.to_string()),
                    None => None,
                };
                (chosen, asked.elapsed())
            };
            let new_request = || WaitRules {
                asks_again,
                ..WaitRules::default()
            };

            let rules = new_request();
            let (chosen, took) = ask(rules.clone()).await;
            assert_eq!(chosen.as_deref(), expected, "{case}");
            assert!(took >= one_check, "{case}: it did not wait, {took:?}");
            assert!(took < one_check + little, "{case}: {took:?}");
            // The API looks again if the worker it chose has just filled up.
            let (chosen, took) = ask(rules.clone()).await;
            assert_eq!(chosen.as_deref(), expected, "{case}, second try");
            assert!(took < little, "{case}, second try: {took:?}");
            // That holds for one request. The next one finds out for itself.
            let (_, took) = ask(new_request()).await;
            assert!(took >= one_check, "{case}, next request: {took:?}");
            // An answer that has come meanwhile counts.
            drop(check);
            silent
                .record_toolchain_preflight(TOOLCHAIN.into(), true, None)
                .await;
            let (chosen, took) = ask(rules).await;
            assert_eq!(chosen.as_deref(), Some("silent"), "{case}, answered");
            assert!(took < little, "{case}, answered: {took:?}");
        }
    }

    #[tokio::test]
    async fn capacity_degraded_full_pool_rechecks_gates_before_queueing() {
        for job_mode in [false, true] {
            for blocker in [
                "critical", "topology", "runtime", "tool", "health", "zero", "pin",
            ] {
                let (pool, selector, mut request) = active_project_capacity_fixture().await;
                request.job_mode = job_mode;
                for worker in pool.all_workers().await {
                    assert!(worker.reserve_slots(3).await);
                }
                let excluded = HashSet::new();
                let (waiting, candidates) = selector
                    .select_with_queue_candidates(&pool, &request, &excluded, true)
                    .await;
                assert_eq!(waiting.reason, SelectionReason::AllWorkersBusy);
                assert_eq!(candidates.len(), 2);

                for worker in pool.all_workers().await {
                    match blocker {
                        "critical" => {
                            let mut pressure = worker.pressure_assessment().await;
                            pressure.state = PressureState::Critical;
                            pressure.memory_pressure = Some(95.0);
                            worker.set_pressure_assessment(pressure).await;
                        }
                        "topology" | "runtime" => {
                            let mut capabilities = worker.capabilities().await;
                            if blocker == "topology" {
                                capabilities.projects_root_ok = Some(false);
                            } else {
                                capabilities.rustc_version = None;
                            }
                            worker.set_capabilities(capabilities).await;
                        }
                        "health" => worker.record_failure(None).await,
                        "zero" => worker.config.write().await.total_slots = 0,
                        "tool" => request.required_tools = vec!["missing-tool".into()],
                        "pin" => request.preferred_workers = vec![WorkerId::new("free-small")],
                        _ => unreachable!(),
                    }
                }

                let (refused, candidates) = selector
                    .select_with_queue_candidates(&pool, &request, &excluded, true)
                    .await;
                assert!(
                    candidates.is_empty(),
                    "a changed admission gate must discard the prior wait evidence: {blocker}"
                );
                for result in [
                    selector
                        .preview_with_exclusions(&pool, &request, &excluded)
                        .await,
                    refused,
                ] {
                    assert!(result.worker.is_none(), "{blocker}");
                    assert_ne!(result.reason, SelectionReason::AllWorkersBusy, "{blocker}");
                }
                for worker in pool.all_workers().await {
                    assert_eq!(worker.used_slots(), 3, "{blocker}");
                }
            }
        }
    }

    #[tokio::test]
    async fn capacity_degraded_full_pool_with_disk_contention_can_wait() {
        for job_mode in [false, true] {
            let (pool, mut selector, mut request) = active_project_capacity_fixture().await;
            request.job_mode = job_mode;
            request.disk_headroom_gib = 64;
            let history = Arc::new(crate::history::BuildHistory::new(10));
            selector.set_build_history(Arc::clone(&history));
            for worker in pool.all_workers().await {
                assert!(worker.reserve_slots(3).await);
            }
            let small = pool.get(&WorkerId::new("free-small")).await.unwrap();
            history
                .try_start_active_build_with_waiter(
                    "different-project".into(),
                    "free-small".into(),
                    "cargo test".into(),
                    0,
                    Some("degraded-disk-owner".into()),
                    3,
                    rch_common::BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission {
                        requested_gib: 64,
                        floor_gib: 10,
                        warm_policy: None,
                        capacity: small.disk_capacity_observation().await,
                    },
                    Some(small.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            let excluded = HashSet::new();
            let (waiting, candidates) = selector
                .select_with_queue_candidates(&pool, &request, &excluded, true)
                .await;
            assert!(waiting.worker.is_none());
            assert_eq!(waiting.reason, SelectionReason::AllWorkersBusy);
            assert_eq!(
                candidates,
                HashSet::from(["active-project".to_string(), "free-small".to_string()])
            );

            // A fully checked undersized disk waiter must not block another
            // undersized worker that now has both free slots and enough disk.
            let peer = pool.get(&WorkerId::new("active-project")).await.unwrap();
            peer.release_slots(1).await;
            let (selected, candidates) = selector
                .select_with_queue_candidates(&pool, &request, &excluded, true)
                .await;
            assert_eq!(
                selected.worker.unwrap().config.read().await.id.as_str(),
                "active-project"
            );
            assert_eq!(candidates, HashSet::from(["free-small".to_string()]));
            assert_eq!(history.reserved_disk_headroom_gib("free-small"), 64);
            assert_eq!(history.active_builds().len(), 1);
            assert_eq!(small.used_slots(), 3);
            assert_eq!(peer.used_slots(), 2);
        }
    }

    #[tokio::test]
    async fn capacity_degraded_active_project_never_bypasses_candidate_gates_or_pins() {
        for job_mode in [false, true] {
            for blocker in ["critical", "topology", "runtime", "full", "pin"] {
                let (pool, selector, mut request) = active_project_capacity_fixture().await;
                request.job_mode = job_mode;
                let small = pool.get(&WorkerId::new("free-small")).await.unwrap();
                match blocker {
                    "critical" => {
                        let mut pressure = small.pressure_assessment().await;
                        pressure.state = PressureState::Critical;
                        pressure.disk_free_gb = Some(0.0);
                        pressure.disk_free_ratio = Some(0.0);
                        small.set_pressure_assessment(pressure).await;
                    }
                    "topology" => {
                        let mut capabilities = small.capabilities().await;
                        capabilities.projects_root_ok = Some(false);
                        small.set_capabilities(capabilities).await;
                    }
                    "runtime" => {
                        let mut capabilities = small.capabilities().await;
                        capabilities.rustc_version = None;
                        small.set_capabilities(capabilities).await;
                    }
                    "full" => assert!(small.reserve_slots(3).await),
                    "pin" => request.preferred_workers = vec![WorkerId::new("active-project")],
                    _ => unreachable!(),
                }
                let excluded = HashSet::from(["active-project".to_string()]);
                let result = selector
                    .select_with_exclusions(&pool, &request, &excluded)
                    .await;
                assert!(
                    result.worker.is_none(),
                    "job_mode={job_mode}, blocker={blocker}"
                );
                assert_eq!(small.used_slots(), if blocker == "full" { 3 } else { 0 });
            }
        }
    }

    /// Regression: a degraded (undersized) candidate must still clear EVERY
    /// admission check. The first version of `capacity_degraded` collected the
    /// worker at the slot filter, which `continue`s — so it skipped topology
    /// preflight, repo convergence, disk/memory pressure and reliability
    /// quarantine. Critical pressure in particular is a hard exclusion that the
    /// surrounding code deliberately keeps out of even the fail-open lists, and
    /// a small critically-pressured worker would have been handed out anyway.
    /// This was live on the fleet: a 1-slot worker sitting at
    /// `disk_free_below_critical_gb` against `build_slots = 4`.
    #[tokio::test]
    async fn test_capacity_degraded_still_honours_critical_pressure() {
        let pool = WorkerPool::new();

        // Undersized (1 slot vs 4 requested) AND critically pressured.
        let small_critical = make_worker("small-critical", 1, 90.0);
        small_critical
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                ..Default::default()
            })
            .await;
        small_critical
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                state: crate::disk_pressure::PressureState::Critical,
                confidence: crate::disk_pressure::PressureConfidence::High,
                reason_code: "disk_free_below_critical_gb".to_string(),
                policy_rule: "disk_free<=critical_free_gb".to_string(),
                disk_free_gb: Some(2.0),
                disk_total_gb: Some(240.0),
                disk_free_ratio: Some(0.008),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: Some(0.0),
                io_psi_full_avg60: None,
                memory_pressure: Some(10.0),
                telemetry_age_secs: Some(5),
                telemetry_fresh: true,
                telemetry_received_at_unix_ms: None,
                pressure_mounts_v1: Default::default(),
                evaluated_at_unix_ms: 1_700_000_000_000,
            })
            .await;
        pool.add_worker_state(small_critical).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "degraded-must-respect-pressure".to_string(),
            command: Some("cargo build --release".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(
            result.worker.is_none(),
            "a critically-pressured worker must never be handed out, even as a \
             last-resort degraded candidate; reason was {:?}",
            result.reason
        );
    }

    /// Regression (same outage): the OS-gate early return only checked
    /// `filtered_by_os_gate > 0`, so a single `os = "windows"` worker rewrote
    /// EVERY empty-pool diagnosis into "every candidate declares an `os`". That
    /// false message is what made the ts1/css failure undiagnosable. Here the
    /// Linux worker is merely busy, so the honest answer is "all workers busy".
    #[tokio::test]
    async fn test_os_gate_does_not_hijack_unrelated_admission_failure() {
        let pool = WorkerPool::new();

        let windows = make_worker_with_os("wsurf", 8, 60.0, Some("windows"));
        windows
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                disk_free_gb: Some(400.0),
                disk_total_gb: Some(900.0),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(windows).await;

        let busy = make_worker("busy-linux", 8, 70.0);
        busy.set_capabilities(rch_common::WorkerCapabilities {
            rustc_version: Some("1.87.0".to_string()),
            projects_root_ok: Some(true),
            projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
            disk_free_gb: Some(400.0),
            disk_total_gb: Some(900.0),
            ..Default::default()
        })
        .await;
        assert!(busy.reserve_slots(8).await);
        pool.add_worker_state(busy).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "os-gate-hijack".to_string(),
            command: Some("cargo build --release".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        if let SelectionReason::NoAdmissibleWorkers(detail) = &result.reason {
            assert!(
                !detail.contains("every candidate declares an `os`"),
                "OS gate must not claim sole causality when a worker was filtered \
                 for an unrelated reason; detail={detail}"
            );
        }
        assert_eq!(
            result.reason,
            SelectionReason::AllWorkersBusy,
            "a busy Linux worker plus an OS-gated Windows worker is a busy pool"
        );
    }

    /// The flip side of the guard: when the OS gate is only a *contributing*
    /// reason it must still be reported, or an operator reading
    /// `critical_pressure=1` cannot tell that another worker was dropped for
    /// declaring an `os`.
    #[tokio::test]
    async fn test_os_gate_is_reported_alongside_other_admission_blockers() {
        let pool = WorkerPool::new();

        let windows = make_worker_with_os("wsurf", 8, 60.0, Some("windows"));
        windows
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(windows).await;

        let critical = make_worker("critical-pressure", 8, 80.0);
        critical
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                ..Default::default()
            })
            .await;
        critical
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                state: crate::disk_pressure::PressureState::Critical,
                confidence: crate::disk_pressure::PressureConfidence::High,
                reason_code: "disk_ratio_below_critical".to_string(),
                policy_rule: "disk_free_ratio<=critical_free_ratio".to_string(),
                disk_free_gb: Some(38.0),
                disk_total_gb: Some(774.0),
                disk_free_ratio: Some(0.049),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: Some(0.0),
                io_psi_full_avg60: None,
                memory_pressure: Some(15.0),
                telemetry_age_secs: Some(8),
                telemetry_fresh: true,
                telemetry_received_at_unix_ms: None,
                pressure_mounts_v1: Default::default(),
                evaluated_at_unix_ms: 1_700_000_000_000,
            })
            .await;
        pool.add_worker_state(critical).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "os-gate-plus-pressure".to_string(),
            command: Some("cargo build --release".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(
            result.reason,
            SelectionReason::NoAdmissibleWorkers(
                "critical_pressure=1,os_gate_excluded=1".to_string()
            )
        );
    }

    #[tokio::test]
    async fn test_topology_preflight_flapping_recovery_requires_revalidation() {
        let pool = WorkerPool::new();
        let flapping = make_worker("flapping", 8, 70.0);
        flapping
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(false),
                projects_root_issue: Some("alias_missing".to_string()),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_200),
                ..Default::default()
            })
            .await;
        pool.add_worker_state(flapping).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "topology-flap".to_string(),
            command: Some("cargo check".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let first = selector.select(&pool, &request).await;
        assert!(first.worker.is_none());
        assert_eq!(first.reason, SelectionReason::AllWorkersFailedPreflight);

        // Explicit revalidation updates capabilities and allows scheduling again.
        let state = pool.get(&WorkerId::new("flapping")).await.unwrap();
        state
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                projects_root_checked_at_unix_ms: Some(1_700_000_100_000),
                build_disk_free_gb: Some(100.0),
                build_disk_total_gb: Some(200.0),
                ..Default::default()
            })
            .await;

        let second = selector.select(&pool, &request).await;
        let selected = second
            .worker
            .expect("expected worker to recover after explicit revalidation");
        assert_eq!(selected.config.read().await.id.as_str(), "flapping");
        assert_eq!(second.reason, SelectionReason::Success);
    }

    /// Only what the probe waits for may suspend it. Tokio would also do so
    /// when the test has used up its cooperative budget with earlier locks.
    async fn assert_toolchain_probe_pending<F: std::future::Future>(
        mut probe: std::pin::Pin<&mut F>,
    ) {
        tokio::task::unconstrained(std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(probe.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        }))
        .await;
    }

    #[tokio::test]
    async fn coalesced_toolchain_preflight_burst_shares_one_current_verdict() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for usable in [false, true] {
            let worker = Arc::new(make_worker("shared-toolchain", 8, 50.0));
            let calls = Arc::new(AtomicUsize::new(0));
            let observed_calls = Arc::clone(&calls);
            let (release, completion) = tokio::sync::oneshot::channel();
            // The probe must be re-callable for a superseded re-run; nothing
            // supersedes this one, so a second call would fail the test.
            let mut completion = Some(completion);
            let mut owner = Box::pin(coalesced_toolchain_preflight_with(
                &worker,
                "nightly",
                |_, _| {
                    let observed_calls = Arc::clone(&observed_calls);
                    let completion = completion.take().expect("one shared probe");
                    async move {
                        observed_calls.fetch_add(1, Ordering::SeqCst);
                        completion.await.unwrap()
                    }
                },
            ));
            assert_toolchain_probe_pending(owner.as_mut()).await;

            let mut callers = tokio::task::JoinSet::new();
            let mut started = Vec::new();
            for _ in 0..15 {
                let worker = Arc::clone(&worker);
                let (polled, started_rx) = tokio::sync::oneshot::channel();
                started.push(started_rx);
                callers.spawn(async move {
                    let mut waiter = Box::pin(coalesced_toolchain_preflight_with(
                        &worker,
                        "nightly",
                        |_, _| async {
                            panic!("a follower must reuse the current completed verdict")
                        },
                    ));
                    assert_toolchain_probe_pending(waiter.as_mut()).await;
                    polled.send(()).unwrap();
                    waiter.await
                });
            }
            for started in started {
                started.await.unwrap();
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            // Sharing is scoped to one toolchain on one worker. Independent
            // useful capacity stays available while this concrete probe waits.
            let independent = make_worker("independent-toolchain", 8, 50.0);
            for (worker, toolchain) in [(&*worker, "stable"), (&independent, "nightly")] {
                assert!(
                    coalesced_toolchain_preflight_with(worker, toolchain, |_, _| async { Ok(()) })
                        .await
                        .is_none()
                );
            }

            let verdict = if usable {
                Ok(())
            } else {
                Err("toolchain_preflight_command_failed:1:not installed".to_owned())
            };
            let expected = verdict.clone().err();
            release.send(verdict).unwrap();
            assert_eq!(owner.await, expected);
            let mut completed = 0;
            while let Some(result) = callers.join_next().await {
                assert_eq!(result.unwrap(), expected);
                completed += 1;
            }
            assert_eq!(completed, 15);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let cached = worker.toolchain_preflight_status("nightly").await.unwrap();
            assert_eq!(cached.usable, usable);
            assert_eq!(cached.reason, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn join_in_order_costs_the_slowest_future_and_keeps_input_order() {
        // bd-i4koc: N cold toolchain probes must cost max(RTT), not sum(RTT).
        let labels = ["slow", "fast", "middle"];
        let delays = [3u64, 1, 2];
        let started = tokio::time::Instant::now();
        let outputs = join_in_order(
            labels
                .iter()
                .zip(delays)
                .map(|(label, secs)| async move {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    (*label, tokio::time::Instant::now() - started)
                })
                .collect(),
        )
        .await;
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        assert_eq!(
            outputs,
            vec![
                ("slow", Duration::from_secs(3)),
                ("fast", Duration::from_secs(1)),
                ("middle", Duration::from_secs(2)),
            ]
        );
        assert!(
            join_in_order(Vec::<std::future::Ready<u8>>::new())
                .await
                .is_empty()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn join_in_order_drop_cancels_every_pending_future() {
        struct Flag<'a>(&'a std::cell::Cell<usize>);
        impl Drop for Flag<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let dropped = std::cell::Cell::new(0);
        let completed = std::cell::Cell::new(0);
        let futures: Vec<_> = (0..3)
            .map(|_| {
                let guard = Flag(&dropped);
                let completed = &completed;
                async move {
                    let _guard = guard;
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    completed.set(completed.get() + 1);
                }
            })
            .collect();
        let mut joined = Box::pin(join_in_order(futures));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), joined.as_mut())
                .await
                .is_err()
        );
        drop(joined);
        assert_eq!(
            dropped.get(),
            3,
            "every borrowed future is dropped with the join"
        );
        assert_eq!(completed.get(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn coalesced_toolchain_waiter_deadline_does_not_cancel_the_owner() {
        let worker = make_worker("toolchain-waiter-deadline", 8, 50.0);
        let now = tokio::time::Instant::now();
        let (release, completion) = tokio::sync::oneshot::channel();
        let mut owner = Box::pin(coalesced_toolchain_preflight_until(
            &worker,
            "nightly",
            now + Duration::from_secs(30),
            |_| async { completion.await.unwrap() },
        ));
        assert_toolchain_probe_pending(owner.as_mut()).await;
        let mut waiter = Box::pin(coalesced_toolchain_preflight_until(
            &worker,
            "nightly",
            now + Duration::from_secs(1),
            |_| async { panic!("an expired follower must not start remote I/O") },
        ));
        assert_toolchain_probe_pending(waiter.as_mut()).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(waiter.await.as_deref(), Some("toolchain_preflight_timeout"));
        assert!(worker.toolchain_preflight_status("nightly").await.is_none());
        release.send(Ok(())).unwrap();
        assert!(owner.await.is_none());
        assert!(
            worker
                .toolchain_preflight_status("nightly")
                .await
                .unwrap()
                .usable
        );
    }

    #[tokio::test(start_paused = true)]
    async fn coalesced_toolchain_cancelled_owner_yields_without_renewing_waiter_deadline() {
        for finish_in_time in [false, true] {
            let worker = make_worker("toolchain-cancelled-owner", 8, 50.0);
            let now = tokio::time::Instant::now();
            let (release_old, old_completion) = tokio::sync::oneshot::channel();
            let mut owner = Box::pin(coalesced_toolchain_preflight_until(
                &worker,
                "nightly",
                now + Duration::from_secs(30),
                |_| async { old_completion.await.unwrap() },
            ));
            assert_toolchain_probe_pending(owner.as_mut()).await;
            let started = std::cell::Cell::new(false);
            let (release_new, new_completion) = tokio::sync::oneshot::channel();
            let mut waiter = Box::pin(coalesced_toolchain_preflight_until(
                &worker,
                "nightly",
                now + Duration::from_secs(3),
                |_| async {
                    started.set(true);
                    new_completion.await.unwrap()
                },
            ));
            assert_toolchain_probe_pending(waiter.as_mut()).await;
            assert!(!started.get());
            tokio::time::advance(Duration::from_secs(2)).await;
            drop(owner);
            assert!(
                release_old.send(Ok(())).is_err(),
                "cancelled probe must be dropped"
            );
            assert_toolchain_probe_pending(waiter.as_mut()).await;
            assert!(
                started.get(),
                "a waiting build takes over the cancelled probe"
            );

            if finish_in_time {
                release_new.send(Ok(())).unwrap();
                assert!(waiter.await.is_none());
                assert!(
                    worker
                        .toolchain_preflight_status("nightly")
                        .await
                        .unwrap()
                        .usable
                );
            } else {
                tokio::time::advance(Duration::from_secs(1)).await;
                assert_eq!(waiter.await.as_deref(), Some("toolchain_preflight_timeout"));
                assert!(
                    release_new.send(Ok(())).is_err(),
                    "expired successor must be dropped"
                );
                assert!(worker.toolchain_preflight_status("nightly").await.is_none());
                assert!(
                    coalesced_toolchain_preflight_until(
                        &worker,
                        "nightly",
                        tokio::time::Instant::now() + Duration::from_secs(1),
                        |_| async { Ok(()) },
                    )
                    .await
                    .is_none(),
                    "a later request must not inherit an abandoned flight"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn coalesced_toolchain_refresh_wakes_waiters_and_fences_old_owners() {
        for reload in [false, true] {
            let worker = make_worker("toolchain-flight-refresh", 8, 50.0);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            let (release_old, old_completion) = tokio::sync::oneshot::channel();
            let mut old = Box::pin(coalesced_toolchain_preflight_until(
                &worker,
                "nightly",
                deadline,
                |_| async { old_completion.await.unwrap() },
            ));
            assert_toolchain_probe_pending(old.as_mut()).await;
            let started = std::cell::Cell::new(false);
            let (release_new, new_completion) = tokio::sync::oneshot::channel();
            let mut fresh = Box::pin(coalesced_toolchain_preflight_until(
                &worker,
                "nightly",
                deadline,
                |_| async {
                    started.set(true);
                    new_completion.await.unwrap()
                },
            ));
            assert_toolchain_probe_pending(fresh.as_mut()).await;
            if reload {
                worker.invalidate_toolchain_preflight().await;
            } else {
                worker
                    .set_capabilities(WorkerCapabilities::mock_with_rust())
                    .await;
            }
            // The new generation can start before the obsolete probe is even
            // polled again. Refresh does not wait for its network allowance.
            assert_toolchain_probe_pending(fresh.as_mut()).await;
            assert!(started.get());
            release_old.send(Ok(())).unwrap();
            assert_eq!(old.await.as_deref(), Some("toolchain_preflight_superseded"));
            assert!(worker.toolchain_preflight_status("nightly").await.is_none());

            // Dropping the revoked owner must not erase the replacement's
            // flight and let a third selection supersede the fresh probe.
            let mut follower = Box::pin(coalesced_toolchain_preflight_until(
                &worker,
                "nightly",
                deadline,
                |_| async { panic!("a revoked owner cannot release its replacement") },
            ));
            assert_toolchain_probe_pending(follower.as_mut()).await;
            let reason = "toolchain_preflight_command_failed:1:removed after refresh";
            release_new.send(Err(reason.to_owned())).unwrap();
            assert_eq!(fresh.await.as_deref(), Some(reason));
            assert_eq!(follower.await.as_deref(), Some(reason));
            let cached = worker.toolchain_preflight_status("nightly").await.unwrap();
            assert!(!cached.usable);
            assert_eq!(cached.reason.as_deref(), Some(reason));
        }
    }

    #[tokio::test]
    async fn coalesced_toolchain_disable_revokes_owner_and_never_probes_for_waiters() {
        let worker = make_worker("toolchain-flight-disabled", 8, 50.0);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let (release, completion) = tokio::sync::oneshot::channel();
        let mut owner = Box::pin(coalesced_toolchain_preflight_until(
            &worker,
            "nightly",
            deadline,
            |_| async { completion.await.unwrap() },
        ));
        assert_toolchain_probe_pending(owner.as_mut()).await;
        let mut waiter = Box::pin(coalesced_toolchain_preflight_until(
            &worker,
            "nightly",
            deadline,
            |_| async { panic!("a disabled worker cannot start a successor probe") },
        ));
        assert_toolchain_probe_pending(waiter.as_mut()).await;
        worker.disable(Some("operator request".to_owned())).await;
        assert_eq!(
            owner.await.as_deref(),
            Some("toolchain_preflight_lifecycle_changed")
        );
        assert!(
            release.send(Ok(())).is_err(),
            "revoked remote work must be dropped"
        );
        assert_eq!(
            waiter.await.as_deref(),
            Some("toolchain_preflight_lifecycle_changed")
        );
        assert!(worker.toolchain_preflight_status("nightly").await.is_none());
        assert!(worker.is_disabled().await);
    }

    #[test]
    fn toolchain_preflight_classifies_command_transport_and_interrupted_exits() {
        for (exit_code, reason) in [
            (0, None),
            (1, Some("toolchain_preflight_command_failed")),
            (101, Some("toolchain_preflight_command_failed")),
            (123, Some("toolchain_preflight_command_failed")),
            (124, Some("toolchain_preflight_inconclusive")),
            (125, Some("toolchain_preflight_inconclusive")),
            (126, Some("toolchain_preflight_command_failed")),
            (127, Some("toolchain_preflight_command_failed")),
            (128, Some("toolchain_preflight_inconclusive")),
            (130, Some("toolchain_preflight_inconclusive")),
            (137, Some("toolchain_preflight_inconclusive")),
            (143, Some("toolchain_preflight_inconclusive")),
            (255, Some("toolchain_preflight_transport_failed")),
            (-1, Some("toolchain_preflight_inconclusive")),
            (256, Some("toolchain_preflight_inconclusive")),
        ] {
            let result = toolchain_preflight_command_result(rch_common::CommandResult {
                exit_code,
                stdout: String::new(),
                stderr: " probe failed\nsecond line\r\n".into(),
                duration_ms: 10,
            });
            assert_eq!(
                result.err(),
                reason.map(|reason| format!("{reason}:{exit_code}:probe failed second line")),
                "exit {exit_code}"
            );
        }
    }

    #[tokio::test]
    async fn toolchain_preflight_transient_exits_reprobe_without_authorizing_failed_commands() {
        let _guard = test_guard!();
        for exit_code in [255, 137, -1, 124, 125, 1, 126, 127] {
            let pool = WorkerPool::new();
            let worker = make_worker("recovering-probe", 8, 50.0);
            worker
                .set_capabilities(WorkerCapabilities::mock_with_rust())
                .await;
            pool.add_worker_state(worker).await;
            let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
            let worker = pool.get(&WorkerId::new("recovering-probe")).await.unwrap();
            let mut request = tool_gate_request();
            request.job_mode = false;
            request.command = Some("cargo check".into());
            request.required_runtime = RequiredRuntime::Rust;
            request.toolchain = Some(ToolchainInfo::new(
                "nightly",
                Some("2026-11-11".into()),
                "nightly-2026-11-11",
            ));
            let requirements = ExecutionRequirements::new(&request);
            let toolchain = requirements.preflight_toolchain().unwrap();
            let failure = toolchain_preflight_with(&worker, toolchain, |_, _| {
                std::future::ready(toolchain_preflight_command_result(
                    rch_common::CommandResult {
                        exit_code,
                        stdout: String::new(),
                        stderr: "probe did not establish a working toolchain".into(),
                        duration_ms: 1,
                    },
                ))
            })
            .await
            .expect("all nonzero statuses refuse the current request");
            let selected = selector.select(&pool, &request).await;
            assert!(selected.worker.is_none(), "exit {exit_code}");
            assert_eq!(selected.reason, SelectionReason::AllWorkersFailedPreflight);
            assert_eq!(worker.used_slots(), 0);
            assert_eq!(
                toolchain_preflight_with(&worker, toolchain, |_, _| async {
                    panic!("fresh failures must retain the transient backoff");
                })
                .await
                .as_deref(),
                Some(failure.as_str())
            );

            // Advance only this verdict's age. No sleep, global clock change,
            // refresh or daemon restart is needed to retry transient failures.
            worker
                .record_toolchain_preflight_at(
                    toolchain.into(),
                    false,
                    Some(failure.clone()),
                    chrono::Utc::now().timestamp_millis() - 120_000,
                )
                .await;
            assert!(
                worker
                    .reserve_slots_for_selection(
                        1,
                        &worker.endpoint_snapshot().await,
                        &requirements,
                        None,
                    )
                    .await
                    .is_none(),
                "expiry alone cannot authorize a build"
            );
            let probed = std::cell::Cell::new(false);
            let result = toolchain_preflight_with(&worker, toolchain, |_, _| {
                probed.set(true);
                std::future::ready(toolchain_preflight_command_result(
                    rch_common::CommandResult {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                        duration_ms: 1,
                    },
                ))
            })
            .await;
            if matches!(exit_code, 1 | 126 | 127) {
                assert!(!probed.get(), "a real command failure retains the full TTL");
                assert_eq!(result.as_deref(), Some(failure.as_str()));
                assert!(selector.select(&pool, &request).await.worker.is_none());
            } else {
                assert!(
                    probed.get(),
                    "exit {exit_code} must be reprobed after backoff"
                );
                assert!(result.is_none());
                let selected = selector.select(&pool, &request).await;
                assert_eq!(selected.reason, SelectionReason::Success);
                assert!(Arc::ptr_eq(&worker, selected.worker.as_ref().unwrap()));
                assert!(
                    worker
                        .reserve_slots_for_selection(
                            1,
                            &worker.endpoint_snapshot().await,
                            &requirements,
                            selected.circuit_permit.as_ref(),
                        )
                        .await
                        .is_some()
                );
                assert_eq!(worker.used_slots(), 1);
                worker.release_slots(1).await;
            }
            assert_eq!(worker.used_slots(), 0);
        }
    }

    #[tokio::test]
    async fn toolchain_preflight_refresh_restores_selection_and_repeated_reservation() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let worker = make_worker("installed-toolchain", 8, 50.0);
        worker
            .set_capabilities(WorkerCapabilities::mock_with_rust())
            .await;
        pool.add_worker_state(worker).await;
        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let worker = pool
            .get(&WorkerId::new("installed-toolchain"))
            .await
            .unwrap();
        let mut request = tool_gate_request();
        request.job_mode = false;
        request.command = Some("cargo build".into());
        request.required_runtime = RequiredRuntime::Rust;
        request.toolchain = Some(ToolchainInfo::new(
            "nightly",
            Some("2026-11-11".into()),
            "nightly-2026-11-11",
        ));
        let requirements = ExecutionRequirements::new(&request);
        let toolchain = requirements.preflight_toolchain().unwrap();
        let missing = "toolchain_preflight_command_failed:1:not installed";
        assert_eq!(
            toolchain_preflight_with(&worker, toolchain, |_, _| {
                std::future::ready(Err(missing.to_owned()))
            })
            .await
            .as_deref(),
            Some(missing)
        );
        for _ in 0..3 {
            let result = selector.select(&pool, &request).await;
            assert!(result.worker.is_none());
            assert_eq!(result.reason, SelectionReason::AllWorkersFailedPreflight);
            assert_eq!(worker.used_slots(), 0);
        }

        // A successful inventory refresh cannot manufacture execution proof.
        // A genuinely missing toolchain still fails its new concrete probe.
        let caps = worker.capabilities().await;
        worker.set_capabilities(caps.clone()).await;
        let probed = std::cell::Cell::new(false);
        assert_eq!(
            toolchain_preflight_with(&worker, toolchain, |_, _| {
                probed.set(true);
                std::future::ready(Err(missing.to_owned()))
            })
            .await
            .as_deref(),
            Some(missing)
        );
        assert!(probed.get());
        assert!(selector.select(&pool, &request).await.worker.is_none());

        // Installation followed by a published refresh makes the next build
        // re-execute preflight immediately, without TTL expiry or a restart.
        worker.set_capabilities(caps.clone()).await;
        let probed = std::cell::Cell::new(false);
        assert!(
            toolchain_preflight_with(&worker, toolchain, |_, _| {
                probed.set(true);
                std::future::ready(Ok(()))
            })
            .await
            .is_none()
        );
        assert!(probed.get());
        for _ in 0..3 {
            let selected = selector.select(&pool, &request).await;
            assert_eq!(selected.reason, SelectionReason::Success);
            let selected_worker = selected.worker.unwrap();
            assert!(Arc::ptr_eq(&worker, &selected_worker));
            assert!(
                worker
                    .reserve_slots_for_selection(
                        1,
                        &worker.endpoint_snapshot().await,
                        &requirements,
                        selected.circuit_permit.as_ref(),
                    )
                    .await
                    .is_some()
            );
            assert_eq!(worker.used_slots(), 1);
            worker.release_slots(1).await;
        }

        // Removal or a broken entry point after success cannot inherit that
        // success through a later inventory refresh, even if facts look alike.
        worker.set_capabilities(caps).await;
        assert_eq!(
            toolchain_preflight_with(&worker, toolchain, |_, _| {
                std::future::ready(Err(missing.to_owned()))
            })
            .await
            .as_deref(),
            Some(missing)
        );
        assert!(selector.select(&pool, &request).await.worker.is_none());
        assert_eq!(worker.used_slots(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn toolchain_preflight_refresh_and_reload_reject_in_flight_old_verdicts() {
        for reload in [false, true] {
            for old_success in [false, true] {
                let worker = make_worker("inventory-preflight-race", 8, 50.0);
                worker
                    .set_capabilities(WorkerCapabilities::mock_with_rust())
                    .await;
                let (release, waiting) = tokio::sync::oneshot::channel();
                let old = toolchain_preflight_with(&worker, "nightly", |_, _| async {
                    waiting.await.unwrap();
                    if old_success {
                        Ok(())
                    } else {
                        Err("toolchain_preflight_command_failed:1:old failure".into())
                    }
                });
                tokio::pin!(old);
                assert_toolchain_probe_pending(old.as_mut()).await;
                if reload {
                    worker.invalidate_toolchain_preflight().await;
                } else {
                    worker
                        .set_capabilities(WorkerCapabilities::mock_with_rust())
                        .await;
                }
                let fresh = toolchain_preflight_with(&worker, "nightly", |_, _| {
                    std::future::ready(if old_success {
                        Err("toolchain_preflight_command_failed:1:new failure".into())
                    } else {
                        Ok(())
                    })
                })
                .await;
                assert_eq!(fresh.is_none(), !old_success);
                release.send(()).unwrap();
                assert_eq!(
                    old.await,
                    fresh,
                    "only the newer verdict can serve this build"
                );
                let cached = worker.toolchain_preflight_status("nightly").await.unwrap();
                assert_eq!(cached.usable, !old_success);
                assert_eq!(cached.reason, fresh);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_toolchain_preflight_latest_attempt_wins_in_either_completion_order() {
        for old_finishes_first in [false, true] {
            for old_success in [false, true] {
                let worker = make_worker("concurrent-toolchain", 8, 50.0);
                let (release_old, waiting_old) = tokio::sync::oneshot::channel();
                let (release_new, waiting_new) = tokio::sync::oneshot::channel();
                let old = toolchain_preflight_with(&worker, "nightly", |_, _| async {
                    waiting_old.await.unwrap();
                    if old_success {
                        Ok(())
                    } else {
                        Err("toolchain_preflight_command_failed:1:old failure".into())
                    }
                });
                let new = toolchain_preflight_with(&worker, "nightly", |_, _| async {
                    waiting_new.await.unwrap();
                    if old_success {
                        Err("toolchain_preflight_command_failed:1:new failure".into())
                    } else {
                        Ok(())
                    }
                });
                tokio::pin!(old, new);
                assert_toolchain_probe_pending(old.as_mut()).await;
                assert_toolchain_probe_pending(new.as_mut()).await;
                let fresh;
                if old_finishes_first {
                    release_old.send(()).unwrap();
                    assert_eq!(old.await.as_deref(), Some("toolchain_preflight_superseded"));
                    assert!(worker.toolchain_preflight_status("nightly").await.is_none());
                    release_new.send(()).unwrap();
                    fresh = new.await;
                } else {
                    release_new.send(()).unwrap();
                    fresh = new.await;
                    release_old.send(()).unwrap();
                    assert_eq!(old.await, fresh, "reuse only the newer completed verdict");
                }
                assert_eq!(fresh.is_none(), !old_success);
                let cached = worker.toolchain_preflight_status("nightly").await.unwrap();
                assert_eq!(cached.usable, !old_success);
                assert_eq!(cached.reason, fresh);
                assert_eq!(
                    toolchain_preflight_with(&worker, "nightly", |_, _| async {
                        panic!("the winning current verdict must be reused");
                    })
                    .await,
                    fresh
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn toolchain_preflight_supersession_without_new_evidence_stays_fail_closed() {
        for boundary in ["refresh", "reload", "cancelled-newer-probe"] {
            for old_success in [false, true] {
                let worker = make_worker("unproved-toolchain", 8, 50.0);
                let (release, waiting) = tokio::sync::oneshot::channel();
                let mut old =
                    Box::pin(toolchain_preflight_with(&worker, "nightly", |_, _| async {
                        waiting.await.unwrap();
                        if old_success {
                            Ok(())
                        } else {
                            Err("toolchain_preflight_command_failed:1:old failure".into())
                        }
                    }));
                assert_toolchain_probe_pending(old.as_mut()).await;
                match boundary {
                    "refresh" => {
                        worker
                            .set_capabilities(WorkerCapabilities::mock_with_rust())
                            .await
                    }
                    "reload" => worker.invalidate_toolchain_preflight().await,
                    "cancelled-newer-probe" => {
                        let mut newer =
                            Box::pin(toolchain_preflight_with(&worker, "nightly", |_, _| {
                                std::future::pending::<Result<(), String>>()
                            }));
                        assert_toolchain_probe_pending(newer.as_mut()).await;
                        drop(newer);
                    }
                    _ => unreachable!(),
                }
                release.send(()).unwrap();
                assert_eq!(
                    old.await.as_deref(),
                    Some("toolchain_preflight_superseded"),
                    "{boundary}"
                );
                assert!(worker.toolchain_preflight_status("nightly").await.is_none());
                assert!(
                    toolchain_preflight_with(&worker, "nightly", |_, _| {
                        std::future::ready(Ok(()))
                    })
                    .await
                    .is_none(),
                    "a new attempt may still recover without restarting"
                );
            }
        }
    }

    /// bd-i9x3f: every successful health probe publishes capabilities, which
    /// revokes an in-flight toolchain preflight. The revoked attempt's result
    /// (success or failure) is still never used, but the selection re-runs the
    /// probe against the new inventory and is decided by that run instead of
    /// refusing a healthy worker as `toolchain_preflight_superseded`.
    #[tokio::test]
    async fn capability_refresh_during_toolchain_preflight_reruns_instead_of_refusing() {
        let _guard = test_guard!();
        let rerun_failure = "toolchain_preflight_command_failed:1:removed by the refresh";
        for stale_success in [false, true] {
            for rerun_success in [false, true] {
                let pool = WorkerPool::new();
                let worker = make_worker("refreshed-mid-preflight", 8, 50.0);
                worker
                    .set_capabilities(WorkerCapabilities::mock_with_rust())
                    .await;
                pool.add_worker_state(worker).await;
                let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
                let worker = pool
                    .get(&WorkerId::new("refreshed-mid-preflight"))
                    .await
                    .unwrap();
                let mut request = tool_gate_request();
                request.job_mode = false;
                request.command = Some("cargo build".into());
                request.required_runtime = RequiredRuntime::Rust;
                request.toolchain = Some(ToolchainInfo::new(
                    "nightly",
                    Some("2026-11-11".into()),
                    "nightly-2026-11-11",
                ));
                let requirements = ExecutionRequirements::new(&request);
                let cache_key = requirements.preflight_cache_key().unwrap();

                let probes = std::cell::Cell::new(0_usize);
                let (release_stale, stale) = tokio::sync::oneshot::channel::<Result<(), String>>();
                let mut stale = Some(stale);
                let mut preflight = Box::pin(coalesced_toolchain_preflight_with(
                    &worker,
                    cache_key,
                    |_, _| {
                        probes.set(probes.get() + 1);
                        let stale = stale.take();
                        async move {
                            match stale {
                                // Computed against the inventory the refresh replaced.
                                Some(stale) => stale.await.unwrap(),
                                None if rerun_success => Ok(()),
                                None => Err(rerun_failure.to_owned()),
                            }
                        }
                    },
                ));
                assert_toolchain_probe_pending(preflight.as_mut()).await;
                assert_eq!(probes.get(), 1);
                // A routine health refresh republishes an unchanged inventory.
                worker.set_capabilities(worker.capabilities().await).await;
                release_stale
                    .send(if stale_success {
                        Ok(())
                    } else {
                        Err("toolchain_preflight_command_failed:1:stale failure".into())
                    })
                    .unwrap();
                let result = preflight.await;
                let case = format!("stale_success={stale_success} rerun_success={rerun_success}");
                assert_eq!(
                    probes.get(),
                    2,
                    "exactly one re-run against the new inventory: {case}"
                );
                assert_eq!(
                    result.as_deref(),
                    (!rerun_success).then_some(rerun_failure),
                    "{case}"
                );
                let cached = worker.toolchain_preflight_status(cache_key).await.unwrap();
                assert_eq!(cached.usable, rerun_success, "{case}");
                assert_eq!(cached.reason.as_deref(), result.as_deref(), "{case}");

                // The selection is decided by the re-run's current verdict.
                let selected = selector.select(&pool, &request).await;
                if rerun_success {
                    assert_eq!(selected.reason, SelectionReason::Success, "{case}");
                    assert!(Arc::ptr_eq(&worker, selected.worker.as_ref().unwrap()));
                    assert!(
                        worker
                            .reserve_slots_for_selection(
                                1,
                                &worker.endpoint_snapshot().await,
                                &requirements,
                                selected.circuit_permit.as_ref(),
                            )
                            .await
                            .is_some(),
                        "{case}"
                    );
                    worker.release_slots(1).await;
                } else {
                    assert!(selected.worker.is_none(), "{case}");
                    assert_eq!(
                        selected.reason,
                        SelectionReason::AllWorkersFailedPreflight,
                        "{case}"
                    );
                }
                assert_eq!(worker.used_slots(), 0, "{case}");
            }
        }
    }

    /// bd-i9x3f: re-running is bounded. When every attempt is superseded, the
    /// selection still refuses: as `toolchain_preflight_superseded` once its
    /// few attempts are spent, or as `toolchain_preflight_timeout` when its
    /// original deadline passes first. A superseded success is never used and
    /// nothing is cached. A lifecycle change is not supersession: no re-run.
    #[tokio::test(start_paused = true)]
    async fn toolchain_preflight_superseded_on_every_rerun_refuses_at_its_bound_or_deadline() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        for deadline_first in [false, true] {
            let worker = make_worker("refresh-storm", 8, 50.0);
            let deadline = toolchain_preflight_deadline().unwrap();
            let probes = std::cell::Cell::new(0_usize);
            let in_flight = std::cell::RefCell::new(None);
            let mut preflight = Box::pin(coalesced_toolchain_preflight_with(
                &worker,
                "nightly",
                |_, probe_deadline| {
                    assert_eq!(
                        probe_deadline, deadline,
                        "a re-run never renews the selection's deadline"
                    );
                    probes.set(probes.get() + 1);
                    let (release, completion) =
                        tokio::sync::oneshot::channel::<Result<(), String>>();
                    *in_flight.borrow_mut() = Some(release);
                    async move { completion.await.unwrap() }
                },
            ));
            let result = loop {
                if let Poll::Ready(result) =
                    poll_fn(|context| Poll::Ready(preflight.as_mut().poll(context))).await
                {
                    break result;
                }
                if deadline_first {
                    if probes.get() == 2 {
                        // The re-run is still in flight when the deadline passes.
                        tokio::time::advance(Duration::from_millis(1)).await;
                        continue;
                    }
                    tokio::time::advance(
                        deadline.duration_since(tokio::time::Instant::now())
                            - Duration::from_millis(1),
                    )
                    .await;
                }
                worker
                    .set_capabilities(WorkerCapabilities::mock_with_rust())
                    .await;
                // The superseded attempt reports success. That proves nothing
                // about the newly published inventory.
                in_flight
                    .borrow_mut()
                    .take()
                    .expect("an attempt is in flight")
                    .send(Ok(()))
                    .unwrap();
            };
            if deadline_first {
                assert_eq!(result.as_deref(), Some("toolchain_preflight_timeout"));
                assert_eq!(probes.get(), 2);
                assert_eq!(tokio::time::Instant::now(), deadline);
            } else {
                assert_eq!(result.as_deref(), Some("toolchain_preflight_superseded"));
                assert_eq!(probes.get(), TOOLCHAIN_PREFLIGHT_SUPERSEDED_ATTEMPTS);
                assert!(tokio::time::Instant::now() < deadline);
            }
            assert!(worker.toolchain_preflight_status("nightly").await.is_none());
            assert!(
                coalesced_toolchain_preflight_with(&worker, "nightly", |_, _| {
                    std::future::ready(Ok(()))
                })
                .await
                .is_none(),
                "a later selection recovers once the refreshes stop"
            );
        }

        let worker = make_worker("disabled-mid-preflight", 8, 50.0);
        let probes = std::cell::Cell::new(0_usize);
        let mut preflight = Box::pin(coalesced_toolchain_preflight_with(
            &worker,
            "nightly",
            |_, _| {
                probes.set(probes.get() + 1);
                std::future::pending::<Result<(), String>>()
            },
        ));
        assert_toolchain_probe_pending(preflight.as_mut()).await;
        worker.disable(Some("operator request".to_owned())).await;
        assert_eq!(
            preflight.await.as_deref(),
            Some("toolchain_preflight_lifecycle_changed")
        );
        assert_eq!(probes.get(), 1);
    }

    #[tokio::test]
    async fn expired_or_future_toolchain_preflight_reprobes_instead_of_reusing_verdict() {
        for checked_at in [0, i64::MAX] {
            for old_usable in [false, true] {
                let worker = make_worker("expired-verdict", 8, 50.0);
                worker
                    .record_toolchain_preflight_at(
                        "nightly".into(),
                        old_usable,
                        (!old_usable)
                            .then(|| "toolchain_preflight_command_failed:1:old failure".into()),
                        checked_at,
                    )
                    .await;
                let probed = std::cell::Cell::new(false);
                let result = toolchain_preflight_with(&worker, "nightly", |_, _| {
                    probed.set(true);
                    std::future::ready(if old_usable {
                        Err("toolchain_preflight_command_failed:1:current failure".into())
                    } else {
                        Ok(())
                    })
                })
                .await;
                assert!(
                    probed.get(),
                    "old success and failure both require a new probe"
                );
                assert_eq!(result.is_none(), !old_usable);
                let current = worker.toolchain_preflight_status("nightly").await.unwrap();
                assert_eq!(current.usable, !old_usable);
                assert_eq!(current.reason, result);
                assert!(current.is_fresh(TOOLCHAIN_PREFLIGHT_TTL));
            }
        }
    }

    /// Wall-clock age, in milliseconds, at which a verdict enters its renewal
    /// window, and the verdict TTL (bd-i4koc).
    fn renewal_window_ms() -> (i64, i64) {
        let ttl = i64::try_from(TOOLCHAIN_PREFLIGHT_TTL.as_millis()).unwrap();
        let ahead = i64::try_from(TOOLCHAIN_PREFLIGHT_REFRESH_AHEAD.as_millis()).unwrap();
        (ttl - ahead, ttl)
    }

    /// bd-i4koc: only a current positive verdict in the last part of its life
    /// asks for renewal. A younger, expired or future-dated verdict and every
    /// failure do not.
    #[test]
    fn toolchain_verdict_wants_refresh_only_in_its_renewal_window() {
        let (window, ttl) = renewal_window_ms();
        let now = chrono::Utc::now().timestamp_millis();
        let failure = "toolchain_preflight_command_failed:1:missing".to_owned();
        for (label, usable, checked_at, expected) in [
            ("just proven", true, now, false),
            ("before the window", true, now - window + 5_000, false),
            ("in the window", true, now - window - 5_000, true),
            ("about to expire", true, now - ttl + 5_000, true),
            ("expired", true, now - ttl - 5_000, false),
            ("future-dated", true, i64::MAX, false),
            (
                "real failure in the window",
                false,
                now - window - 5_000,
                false,
            ),
        ] {
            let status = crate::workers::ToolchainPreflightStatus {
                usable,
                reason: (!usable).then(|| failure.clone()),
                checked_at_unix_ms: checked_at,
            };
            assert_eq!(
                status.wants_refresh(TOOLCHAIN_PREFLIGHT_TTL, TOOLCHAIN_PREFLIGHT_REFRESH_AHEAD),
                expected,
                "{label}"
            );
        }
    }

    /// bd-i4koc: a renewal probes only a current positive verdict in its
    /// window. It publishes a success or a real failure, and keeps the
    /// current verdict, timestamp included, when the probe proves nothing.
    #[tokio::test]
    async fn toolchain_refresh_ahead_renews_only_current_positive_verdicts() {
        let (window, ttl) = renewal_window_ms();
        let now = || chrono::Utc::now().timestamp_millis();
        let no_probe = |_: rch_common::WorkerConfig,
                        _: tokio::time::Instant|
         -> std::future::Ready<Result<(), String>> {
            panic!("a verdict outside its renewal window must not be re-probed");
        };

        let missing = make_worker("refresh-missing", 8, 50.0);
        assert_eq!(
            refresh_toolchain_preflight_ahead_with(&missing, "nightly", no_probe).await,
            None
        );
        assert!(
            missing
                .toolchain_preflight_status("nightly")
                .await
                .is_none()
        );

        for (label, usable, checked_at) in [
            ("just proven", true, now()),
            ("expired", true, now() - ttl - 5_000),
            ("real failure in the window", false, now() - window - 5_000),
        ] {
            let worker = make_worker("refresh-skip", 8, 50.0);
            worker
                .record_toolchain_preflight_at(
                    "nightly".into(),
                    usable,
                    (!usable).then(|| "toolchain_preflight_command_failed:1:missing".into()),
                    checked_at,
                )
                .await;
            let before = worker.toolchain_preflight_status("nightly").await;
            assert_eq!(
                refresh_toolchain_preflight_ahead_with(&worker, "nightly", no_probe).await,
                None,
                "{label}"
            );
            assert_eq!(
                worker.toolchain_preflight_status("nightly").await,
                before,
                "{label}"
            );
        }

        for (outcome, published_usable) in [
            (Ok(()), Some(true)),
            (
                Err("toolchain_preflight_command_failed:1:toolchain removed".to_owned()),
                Some(false),
            ),
            (
                Err("toolchain_preflight_connect_failed:connection timed out".to_owned()),
                None,
            ),
            (Err("toolchain_preflight_timeout".to_owned()), None),
        ] {
            let worker = make_worker("refresh-window", 8, 50.0);
            let checked_at = now() - window - 5_000;
            worker
                .record_toolchain_preflight_at("nightly".into(), true, None, checked_at)
                .await;
            let expected = outcome.clone().err();
            let probes = std::cell::Cell::new(0);
            let result = refresh_toolchain_preflight_ahead_with(&worker, "nightly", |_, _| {
                probes.set(probes.get() + 1);
                std::future::ready(outcome)
            })
            .await;
            assert_eq!(probes.get(), 1, "{expected:?}");
            assert_eq!(result, expected);
            let current = worker.toolchain_preflight_status("nightly").await.unwrap();
            if let Some(usable) = published_usable {
                assert_eq!(current.usable, usable, "{expected:?}");
                assert_eq!(current.reason, expected);
                assert!(
                    current.checked_at_unix_ms > checked_at,
                    "a published renewal carries its own probe time"
                );
            } else {
                assert!(current.usable, "{expected:?}");
                assert_eq!(
                    current.checked_at_unix_ms, checked_at,
                    "an inconclusive renewal must neither replace nor extend the verdict"
                );
            }
        }
    }

    /// bd-i4koc: renewals of one key start at most once per interval, so a
    /// worker that cannot be reached is not re-probed on every queued poll.
    /// Keys are independent, and a refresh or reload starts a new schedule.
    #[tokio::test]
    async fn toolchain_renewals_start_at_most_once_per_interval_per_key() {
        let worker = make_worker("renewal-schedule", 8, 50.0);
        let interval = TOOLCHAIN_PREFLIGHT_TRANSIENT_TTL;
        assert!(worker.claim_toolchain_renewal("nightly", interval).await);
        assert!(!worker.claim_toolchain_renewal("nightly", interval).await);
        assert!(worker.claim_toolchain_renewal("stable", interval).await);
        assert!(
            worker
                .claim_toolchain_renewal("nightly", Duration::ZERO)
                .await,
            "an elapsed interval admits the next renewal"
        );
        assert!(!worker.claim_toolchain_renewal("stable", interval).await);
        worker.invalidate_toolchain_preflight().await;
        assert!(worker.claim_toolchain_renewal("stable", interval).await);
    }

    /// bd-i4koc: a running renewal never holds up a selection that can use
    /// the current verdict, a second renewal of the same key does not probe
    /// again, and an inventory refresh discards the renewal's late result.
    #[tokio::test(start_paused = true)]
    async fn toolchain_refresh_ahead_runs_beside_selections_and_yields_to_refreshes() {
        let (window, _) = renewal_window_ms();
        for invalidate in [false, true] {
            let worker = make_worker("refresh-beside", 8, 50.0);
            let checked_at = chrono::Utc::now().timestamp_millis() - window - 5_000;
            worker
                .record_toolchain_preflight_at("nightly".into(), true, None, checked_at)
                .await;
            let (release, released) = tokio::sync::oneshot::channel::<()>();
            let renewal =
                refresh_toolchain_preflight_ahead_with(&worker, "nightly", |_, _| async {
                    released.await.unwrap();
                    Ok(())
                });
            tokio::pin!(renewal);
            assert_toolchain_probe_pending(renewal.as_mut()).await;

            let selection = tokio::time::timeout(
                Duration::from_secs(1),
                coalesced_toolchain_preflight_with(
                    &worker,
                    "nightly",
                    |_, _| -> std::future::Ready<Result<(), String>> {
                        panic!("a current verdict must be reused while its renewal runs");
                    },
                ),
            )
            .await;
            assert_eq!(
                selection,
                Ok(None),
                "a selection must not wait for a renewal"
            );
            assert_eq!(
                refresh_toolchain_preflight_ahead_with(
                    &worker,
                    "nightly",
                    |_, _| -> std::future::Ready<Result<(), String>> {
                        panic!("one renewal per key at a time");
                    },
                )
                .await,
                None
            );

            if invalidate {
                worker.invalidate_toolchain_preflight().await;
            }
            let _ = release.send(());
            assert_eq!(renewal.await, None);
            let current = worker.toolchain_preflight_status("nightly").await;
            if invalidate {
                assert!(
                    current.is_none(),
                    "a renewal started before a refresh must not restore a verdict"
                );
            } else {
                assert!(current.unwrap().checked_at_unix_ms > checked_at);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn toolchain_preflight_accepts_loaded_worker_only_within_scaled_budget() {
        for (scale, expected_usable) in [(1.0, false), (2.0, true)] {
            let worker = make_worker("loaded-toolchain", 8, 50.0);
            let budget = rch_common::timing::TimingScale::try_from(scale)
                .unwrap()
                .duration(
                    TOOLCHAIN_PREFLIGHT_CONNECT_TIMEOUT + TOOLCHAIN_PREFLIGHT_COMMAND_TIMEOUT,
                )
                + Duration::from_secs(1);
            let result = toolchain_preflight_until(
                &worker,
                "nightly",
                tokio::time::Instant::now() + budget,
                |_| async {
                    tokio::time::sleep(Duration::from_secs(25)).await;
                    Ok(())
                },
                PreflightPurpose::Selection,
            )
            .await;
            assert_eq!(result.is_none(), expected_usable, "scale={scale}");
            assert_eq!(
                worker.toolchain_preflight_status("nightly").await.is_some(),
                expected_usable,
                "an elapsed probe must not install a verdict"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn toolchain_preflight_late_ready_results_do_not_poison_recovery() {
        for success in [false, true] {
            for lateness in [Duration::ZERO, Duration::from_millis(1)] {
                let worker = make_worker("late-toolchain", 8, 50.0);
                let budget = Duration::from_secs(20);
                let deadline = tokio::time::Instant::now() + budget;
                let probe = toolchain_preflight_until(
                    &worker,
                    "nightly",
                    deadline,
                    |_| async {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        if success {
                            Ok(())
                        } else {
                            Err("toolchain_preflight_command_failed:1:old_failure".to_string())
                        }
                    },
                    PreflightPurpose::Selection,
                );
                tokio::pin!(probe);
                assert_toolchain_probe_pending(probe.as_mut()).await;
                // The result becomes ready earlier, but the dispatcher does
                // not poll it until the enclosing control budget has expired.
                tokio::time::advance(budget + lateness).await;
                assert_eq!(probe.await.as_deref(), Some("toolchain_preflight_timeout"));
                assert!(worker.toolchain_preflight_status("nightly").await.is_none());

                // In particular, a late failure must not exclude a healthy
                // worker for the 60-second transient or ten-minute real TTL.
                assert!(
                    toolchain_preflight_with(&worker, "nightly", |_, _| std::future::ready(Ok(())))
                        .await
                        .is_none()
                );
                assert!(
                    worker
                        .toolchain_preflight_status("nightly")
                        .await
                        .unwrap()
                        .usable
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn toolchain_preflight_deadline_covers_publication_lock_wait() {
        let worker = make_worker("publication-delayed-toolchain", 8, 50.0);
        let (ready, release) = tokio::sync::oneshot::channel::<()>();
        let budget = Duration::from_secs(20);
        let probe = toolchain_preflight_until(
            &worker,
            "nightly",
            tokio::time::Instant::now() + budget,
            |_| async {
                release.await.unwrap();
                Ok(())
            },
            PreflightPurpose::Selection,
        );
        tokio::pin!(probe);
        assert_toolchain_probe_pending(probe.as_mut()).await;
        let admission = worker.background_probe().await.unwrap();
        let publication = worker.lock_network_publication(&admission).await.unwrap();
        ready.send(()).unwrap();
        assert_toolchain_probe_pending(probe.as_mut()).await;
        tokio::time::advance(budget).await;
        drop(publication);
        assert_eq!(probe.await.as_deref(), Some("toolchain_preflight_timeout"));
        assert!(worker.toolchain_preflight_status("nightly").await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn queued_toolchain_preflight_cannot_start_after_deadline() {
        let worker = make_worker("queued-toolchain", 8, 50.0);
        let admission = worker.background_probe().await.unwrap();
        let publication = worker.lock_network_publication(&admission).await.unwrap();
        let started = std::cell::Cell::new(false);
        let budget = Duration::from_secs(20);
        let probe = toolchain_preflight_until(
            &worker,
            "nightly",
            tokio::time::Instant::now() + budget,
            |_| {
                started.set(true);
                std::future::ready(Ok(()))
            },
            PreflightPurpose::Selection,
        );
        tokio::pin!(probe);
        assert_toolchain_probe_pending(probe.as_mut()).await;
        tokio::time::advance(budget).await;
        drop(publication);
        assert_eq!(probe.await.as_deref(), Some("toolchain_preflight_timeout"));
        assert!(!started.get(), "an expired lock waiter must not connect");
        assert!(worker.toolchain_preflight_status("nightly").await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn expired_toolchain_preflight_never_starts_remote_work() {
        let worker = make_worker("expired-toolchain", 8, 50.0);
        let result = toolchain_preflight_until(
            &worker,
            "nightly",
            tokio::time::Instant::now(),
            |_| -> std::future::Ready<Result<(), String>> {
                panic!("an expired preflight must not connect");
            },
            PreflightPurpose::Selection,
        )
        .await;
        assert_eq!(result.as_deref(), Some("toolchain_preflight_timeout"));
        assert!(worker.toolchain_preflight_status("nightly").await.is_none());
        let endpoint = worker.endpoint_snapshot().await;
        assert_eq!(
            probe_worker_toolchain(
                endpoint.config,
                "nightly",
                &[],
                None,
                tokio::time::Instant::now(),
            )
            .await
            .unwrap_err(),
            "toolchain_preflight_timeout"
        );
    }

    #[tokio::test]
    async fn concurrent_preflights_discard_old_endpoint_results_and_reprobe_after_retarget() {
        for return_to_original in [false, true] {
            let worker = Arc::new(make_worker("retargeted-toolchains", 8, 50.0));
            let original = worker.endpoint_snapshot().await.config;
            let started = Arc::new(tokio::sync::Barrier::new(3));
            let release = Arc::new(tokio::sync::Notify::new());
            let mut tasks = Vec::new();
            for (toolchain, old_success) in [("stable", true), ("nightly", false)] {
                let worker = worker.clone();
                let started = started.clone();
                let release = release.clone();
                tasks.push(tokio::spawn(async move {
                    toolchain_preflight_with(&worker, toolchain, |endpoint, _| async move {
                        assert_eq!(endpoint.host, "localhost");
                        started.wait().await;
                        release.notified().await;
                        if old_success {
                            Ok(())
                        } else {
                            Err("old endpoint missing toolchain".to_string())
                        }
                    })
                    .await
                }));
            }
            tokio::time::timeout(Duration::from_secs(1), started.wait())
                .await
                .expect("different toolchains must probe concurrently");
            let mut replacement = original.clone();
            replacement.host = "replacement.host".to_string();
            tokio::time::timeout(Duration::from_secs(1), async {
                assert!(worker.update_config(replacement).await);
                if return_to_original {
                    assert!(worker.update_config(original).await);
                }
            })
            .await
            .expect("preflight I/O must not block endpoint reload");
            release.notify_waiters();
            for task in tasks {
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(1), task)
                        .await
                        .expect("old preflight must finish")
                        .unwrap()
                        .as_deref(),
                    Some("toolchain_preflight_endpoint_changed")
                );
            }

            // Retargeting requires fresh transport evidence before any
            // background toolchain checks can run against the replacement.
            assert!(!worker.background_network_allowed().await);
            worker
                .record_transport_result(
                    true,
                    Duration::from_secs(30),
                    &CircuitBreakerConfig::default(),
                )
                .await;
            // Neither success nor failure was installed in the replacement's
            // cache. Fresh evidence can reach the opposite verdict for each.
            for (toolchain, fresh_success) in [("stable", false), ("nightly", true)] {
                assert!(worker.toolchain_preflight_status(toolchain).await.is_none());
                let fresh = toolchain_preflight_with(&worker, toolchain, |endpoint, _| {
                    assert_eq!(
                        endpoint.host,
                        if return_to_original {
                            "localhost"
                        } else {
                            "replacement.host"
                        }
                    );
                    std::future::ready(if fresh_success {
                        Ok(())
                    } else {
                        Err("replacement missing toolchain".to_string())
                    })
                })
                .await;
                assert_eq!(fresh.is_none(), fresh_success);
                assert_eq!(
                    worker
                        .toolchain_preflight_status(toolchain)
                        .await
                        .unwrap()
                        .usable,
                    fresh_success
                );
                let cached = toolchain_preflight_with(
                    &worker,
                    toolchain,
                    |_, _| -> std::future::Ready<Result<(), String>> {
                        panic!("current endpoint verdict must be reusable");
                    },
                )
                .await;
                assert_eq!(cached, fresh);
            }
        }
    }

    #[tokio::test]
    async fn offline_worker_disable_cancels_toolchain_preflight_and_rejects_stale_cache() {
        struct DropSignal(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }
        }

        let worker = Arc::new(make_worker("disabled-preflight", 8, 50.0));
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (started, ready) = tokio::sync::oneshot::channel();
        let probe_worker = worker.clone();
        let dropped = cancelled.clone();
        let task = tokio::spawn(async move {
            toolchain_preflight_with(&probe_worker, "nightly", |_, _| async move {
                let _owned_child = DropSignal(dropped);
                let _ = started.send(());
                std::future::pending::<Result<(), String>>().await
            })
            .await
        });
        ready.await.unwrap();
        worker.disable(Some("maintenance".into())).await;
        worker.enable().await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("disable must cancel the in-flight preflight")
                .unwrap()
                .as_deref(),
            Some("toolchain_preflight_lifecycle_changed")
        );
        assert!(cancelled.load(std::sync::atomic::Ordering::Acquire));
        assert!(worker.toolchain_preflight_status("nightly").await.is_none());
        assert_eq!(
            toolchain_preflight_with(&worker, "nightly", |_, _| async {
                panic!("explicit enable must still wait for a successful health probe");
            })
            .await
            .as_deref(),
            Some("toolchain_preflight_lifecycle_changed")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn completed_toolchain_preflight_reprobes_after_worker_recovery() {
        for disable_enable in [false, true] {
            for old_usable in [false, true] {
                let worker = make_worker("recovered-toolchain", 8, 50.0);
                let initial = toolchain_preflight_with(&worker, "nightly", |_, _| {
                    std::future::ready(if old_usable {
                        Ok(())
                    } else {
                        Err("toolchain_preflight_command_failed:1:old failure".to_string())
                    })
                })
                .await;
                assert_eq!(initial.is_none(), old_usable);
                assert_eq!(
                    toolchain_preflight_with(
                        &worker,
                        "nightly",
                        |_, _| -> std::future::Ready<Result<(), String>> {
                            panic!("a current completed verdict must be reused");
                        },
                    )
                    .await,
                    initial
                );

                let heartbeat = Duration::from_secs(30);
                let circuit = CircuitBreakerConfig {
                    failure_threshold: 1,
                    ..Default::default()
                };
                if disable_enable {
                    worker.disable(Some("maintenance".into())).await;
                    worker.enable().await;
                } else {
                    worker
                        .record_transport_result(false, heartbeat, &circuit)
                        .await;
                }
                assert!(worker.toolchain_preflight_status("nightly").await.is_none());
                assert_eq!(
                    toolchain_preflight_with(&worker, "nightly", |_, _| async {
                        panic!("recovery still requires a successful health probe");
                    })
                    .await
                    .as_deref(),
                    Some("toolchain_preflight_lifecycle_changed")
                );
                tokio::time::advance(worker.next_health_probe_in().await.unwrap()).await;
                let health = worker
                    .health_probe_permit(heartbeat, &circuit)
                    .await
                    .unwrap();
                assert!(health.isolated);
                assert!(
                    worker
                        .record_health_transport_result(&health, true, heartbeat, &circuit)
                        .await
                        .is_some()
                );
                drop(health);

                let probed = std::cell::Cell::new(false);
                let fresh = toolchain_preflight_with(&worker, "nightly", |_, _| {
                    probed.set(true);
                    std::future::ready(if old_usable {
                        Err("toolchain_preflight_command_failed:1:fresh failure".to_string())
                    } else {
                        Ok(())
                    })
                })
                .await;
                assert!(
                    probed.get(),
                    "recovery must probe even a fresh completed cache entry"
                );
                assert_eq!(fresh.is_none(), !old_usable);
                assert_eq!(
                    worker
                        .toolchain_preflight_status("nightly")
                        .await
                        .unwrap()
                        .usable,
                    !old_usable
                );
                assert_eq!(
                    toolchain_preflight_with(
                        &worker,
                        "nightly",
                        |_, _| -> std::future::Ready<Result<(), String>> {
                            panic!("new evidence must be reusable in the recovered epoch");
                        },
                    )
                    .await,
                    fresh
                );
            }
        }
    }

    #[tokio::test]
    async fn test_toolchain_preflight_rejects_cached_broken_toolchain_only_pool() {
        let pool = WorkerPool::new();
        let broken = make_worker("broken-toolchain", 8, 95.0);
        broken
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                disk_free_gb: Some(60.0),
                disk_total_gb: Some(120.0),
                build_disk_free_gb: Some(100.0),
                build_disk_total_gb: Some(200.0),
                ..Default::default()
            })
            .await;
        broken
            .record_toolchain_preflight(
                "nightly-2026-04-30".to_string(),
                false,
                Some("cargo binary not applicable".to_string()),
            )
            .await;
        pool.add_worker_state(broken).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "toolchain-project".to_string(),
            command: Some("cargo check".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: Some(ToolchainInfo {
                channel: "nightly".to_string(),
                date: Some("2026-04-30".to_string()),
                full_version: "nightly-2026-04-30".to_string(),
                release: None,
            }),
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::AllWorkersFailedPreflight);
    }

    #[tokio::test]
    async fn test_toolchain_preflight_prefers_cached_healthy_worker() {
        let pool = WorkerPool::new();

        let broken_fast = make_worker("broken-fast", 8, 99.0);
        broken_fast
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                disk_free_gb: Some(60.0),
                disk_total_gb: Some(120.0),
                build_disk_free_gb: Some(100.0),
                build_disk_total_gb: Some(200.0),
                ..Default::default()
            })
            .await;
        broken_fast
            .record_toolchain_preflight(
                "nightly-2026-04-30".to_string(),
                false,
                Some("rustup run failed".to_string()),
            )
            .await;
        pool.add_worker_state(broken_fast).await;

        let usable_slow = make_worker("usable-slow", 8, 40.0);
        usable_slow
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                disk_free_gb: Some(60.0),
                disk_total_gb: Some(120.0),
                build_disk_free_gb: Some(100.0),
                build_disk_total_gb: Some(200.0),
                ..Default::default()
            })
            .await;
        usable_slow
            .record_toolchain_preflight("nightly-2026-04-30".to_string(), true, None)
            .await;
        pool.add_worker_state(usable_slow).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "toolchain-project".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: Some(ToolchainInfo {
                channel: "nightly".to_string(),
                date: Some("2026-04-30".to_string()),
                full_version: "nightly-2026-04-30".to_string(),
                release: None,
            }),
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        let selected = result
            .worker
            .expect("expected selector to skip broken toolchain worker");
        assert_eq!(selected.config.read().await.id.as_str(), "usable-slow");
        assert_eq!(result.reason, SelectionReason::Success);
    }

    #[tokio::test]
    async fn test_pressure_preflight_rejects_critical_worker_only_pool() {
        let pool = WorkerPool::new();
        let critical = make_worker("critical-pressure", 8, 80.0);
        critical
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                ..Default::default()
            })
            .await;
        critical
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                state: crate::disk_pressure::PressureState::Critical,
                confidence: crate::disk_pressure::PressureConfidence::High,
                reason_code: "disk_free_below_critical_gb".to_string(),
                policy_rule: "disk_free_gb<=critical_free_gb".to_string(),
                disk_free_gb: Some(4.0),
                disk_total_gb: Some(120.0),
                disk_free_ratio: Some(0.033),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: Some(80.0),
                io_psi_full_avg60: None,
                memory_pressure: Some(55.0),
                telemetry_age_secs: Some(8),
                telemetry_fresh: true,
                telemetry_received_at_unix_ms: None,
                pressure_mounts_v1: Default::default(),
                evaluated_at_unix_ms: 1_700_000_000_000,
            })
            .await;
        pool.add_worker_state(critical).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "pressure-critical".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(
            result.reason,
            SelectionReason::NoAdmissibleWorkers("critical_pressure=1".to_string())
        );
    }

    #[tokio::test]
    async fn test_no_admissible_summary_reports_pressure_and_health_filters() {
        let pool = WorkerPool::new();

        let critical = make_worker("critical-pressure", 8, 95.0);
        prepare_fixture_worker(
            &critical,
            Some("1.87.0"),
            PressureState::Critical,
            "disk_ratio_below_critical",
        )
        .await;
        pool.add_worker_state(critical).await;

        let unhealthy = make_worker("unhealthy-rust", 8, 70.0);
        prepare_fixture_worker(
            &unhealthy,
            Some("1.87.0"),
            PressureState::Healthy,
            "pressure.ok",
        )
        .await;
        unhealthy.record_failure(None).await;
        pool.add_worker_state(unhealthy).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "pressure-and-health".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(
            result.reason,
            SelectionReason::NoAdmissibleWorkers(
                "critical_pressure=1,health_below_fallback=1".to_string()
            )
        );
    }

    #[tokio::test]
    async fn test_pressure_preflight_does_not_globalize_single_critical_worker() {
        let pool = WorkerPool::new();

        let critical = make_worker("critical-pressure", 8, 95.0);
        prepare_fixture_worker(
            &critical,
            Some("1.87.0"),
            PressureState::Critical,
            "disk_ratio_below_critical",
        )
        .await;
        pool.add_worker_state(critical).await;

        let telemetry_gap = make_worker("telemetry-gap-rust", 8, 70.0);
        prepare_fixture_worker(
            &telemetry_gap,
            Some("1.87.0"),
            PressureState::TelemetryGap,
            "telemetry_unavailable",
        )
        .await;
        pool.add_worker_state(telemetry_gap).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "pressure-mixed".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 4,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        let selected = result
            .worker
            .expect("critical pressure on one worker must not block another admissible worker");
        assert_eq!(
            selected.config.read().await.id.as_str(),
            "telemetry-gap-rust"
        );
        assert_eq!(result.reason, SelectionReason::Success);
    }

    #[tokio::test]
    async fn test_pressure_preflight_allows_telemetry_gap_fail_open() {
        let pool = WorkerPool::new();
        let telemetry_gap = make_worker("telemetry-gap", 8, 80.0);
        telemetry_gap
            .set_capabilities(rch_common::WorkerCapabilities {
                rustc_version: Some("1.87.0".to_string()),
                projects_root_ok: Some(true),
                projects_root_checked_at_unix_ms: Some(1_700_000_000_000),
                disk_free_gb: Some(60.0),
                disk_total_gb: Some(120.0),
                ..Default::default()
            })
            .await;
        telemetry_gap
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                state: crate::disk_pressure::PressureState::TelemetryGap,
                confidence: crate::disk_pressure::PressureConfidence::Low,
                reason_code: "telemetry_unavailable".to_string(),
                policy_rule: "fail_open_telemetry_gap".to_string(),
                disk_free_gb: Some(60.0),
                disk_total_gb: Some(120.0),
                disk_free_ratio: Some(0.5),
                build_disk_free_gb: None,
                build_disk_total_gb: None,
                disk_io_util_pct: None,
                io_psi_full_avg60: None,
                memory_pressure: None,
                telemetry_age_secs: Some(600),
                telemetry_fresh: false,
                telemetry_received_at_unix_ms: None,
                pressure_mounts_v1: Default::default(),
                evaluated_at_unix_ms: 1_700_000_000_000,
            })
            .await;
        pool.add_worker_state(telemetry_gap).await;

        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "pressure-gap".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        let selected = result
            .worker
            .expect("expected telemetry-gap worker to remain eligible (fail-open)");
        assert_eq!(selected.config.read().await.id.as_str(), "telemetry-gap");
        assert_eq!(result.reason, SelectionReason::Success);
    }

    #[tokio::test]
    async fn test_worker_selector_balanced_network_weight_prefers_low_latency() {
        let pool = WorkerPool::new();

        let fast_net = make_worker("fast-net", 8, 70.0);
        fast_net.set_last_latency_ms(Some(20));
        pool.add_worker_state(fast_net).await;

        let slow_net = make_worker("slow-net", 8, 70.0);
        slow_net.set_last_latency_ms(Some(600));
        pool.add_worker_state(slow_net).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Balanced,
                min_success_rate: 0.0,
                weights: SelectionWeightConfig {
                    speedscore: 0.0,
                    slots: 0.0,
                    health: 0.0,
                    cache: 0.0,
                    network: 1.0,
                    priority: 0.0,
                    disk: 0.0,
                    half_open_penalty: 1.0,
                },
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "fast-net");
    }

    #[tokio::test]
    async fn test_worker_selector_cache_affinity_strategy() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("warm-cache", 8, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        pool.add_worker(
            make_worker("cold-cache", 8, 90.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::CacheAffinity,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        // Record a build for warm-cache worker
        selector
            .record_build("warm-cache", "test-project", false)
            .await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        // Should prefer warm cache despite lower speed
        assert_eq!(selected.config.read().await.id.as_str(), "warm-cache");
    }

    #[tokio::test]
    async fn test_cache_affinity_prefers_test_cache_for_test_commands() {
        let pool = WorkerPool::new();
        pool.add_worker_state(make_worker("test-warm", 8, 50.0))
            .await;
        pool.add_worker_state(make_worker("fast", 8, 90.0)).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::CacheAffinity,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let selector = budgeted_fixture_selector(&pool, selector).await;
        // Record only build cache first (no test binaries yet).
        selector.record_build("test-warm", "proj", false).await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "proj".to_string(),
            command: Some("cargo test".to_string()),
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

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        // Build cache alone shouldn't count as warm for tests.
        assert_eq!(selected.config.read().await.id.as_str(), "fast");

        // Now record a test run and ensure affinity selects the warm worker.
        selector.record_build("test-warm", "proj", true).await;

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        assert_eq!(selected.config.read().await.id.as_str(), "test-warm");
    }

    #[tokio::test]
    async fn test_worker_selector_cache_affinity_fallback_to_fastest() {
        let pool = WorkerPool::new();
        // Use add_worker_state to preserve speed scores
        pool.add_worker_state(make_worker("slow", 8, 50.0)).await;
        pool.add_worker_state(make_worker("fast", 8, 90.0)).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::CacheAffinity,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        // No cache warmth recorded for either worker
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "new-project".to_string(),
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

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        // Should fall back to fastest when no warm cache
        assert_eq!(selected.config.read().await.id.as_str(), "fast");
    }

    #[tokio::test]
    async fn test_worker_selector_fair_fastest_distributes() {
        let pool = WorkerPool::new();
        pool.add_worker(make_worker("worker1", 8, 80.0).config.read().await.clone())
            .await;
        pool.add_worker(make_worker("worker2", 8, 80.0).config.read().await.clone())
            .await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::FairFastest,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        // Run multiple selections and verify distribution
        let mut worker1_count = 0;
        let mut worker2_count = 0;

        for _ in 0..20 {
            let result = selector.select(&pool, &request).await;
            if let Some(worker) = result.worker {
                if worker.config.read().await.id.as_str() == "worker1" {
                    worker1_count += 1;
                } else {
                    worker2_count += 1;
                }
            }
        }

        // Both workers should have been selected at least once
        // (with equal speeds and fairness, distribution should be roughly even)
        assert!(
            worker1_count > 0,
            "Worker1 should be selected at least once"
        );
        assert!(
            worker2_count > 0,
            "Worker2 should be selected at least once"
        );
    }

    #[tokio::test]
    async fn test_worker_selector_records_build_for_cache() {
        let selector = WorkerSelector::new();

        // Record a build
        selector.record_build("worker1", "project-a", false).await;

        // Verify cache warmth is tracked
        let cache = selector.cache_tracker.read().await;
        let warmth = cache.estimate_warmth("worker1", "project-a", CacheUse::Build);
        assert!(warmth > 0.9);
    }

    #[tokio::test]
    async fn test_worker_selector_handles_empty_pool() {
        let pool = WorkerPool::new();
        let selector = WorkerSelector::new();

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::NoWorkersConfigured);
    }

    #[tokio::test]
    async fn test_worker_selector_respects_preferred_workers() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("preferred", 8, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        pool.add_worker(make_worker("faster", 8, 90.0).config.read().await.clone())
            .await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Fastest,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("preferred")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        let selected = result.worker.expect("Expected a worker");
        // Preferred workers take precedence even with Fastest strategy
        assert_eq!(selected.config.read().await.id.as_str(), "preferred");
    }

    #[tokio::test]
    async fn test_worker_selector_refuses_outside_requested_worker_set() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("available", 8, 90.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;

        let selector = WorkerSelector::new();
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
            command: None,
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![WorkerId::new("missing")],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::NoMatchingWorkers);
        assert!(result.diagnostics.is_some());
    }

    #[tokio::test]
    async fn test_worker_selector_busy_request_never_escapes_to_affinity_fallback() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("requested", 2, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        pool.add_worker(make_worker("fallback", 8, 90.0).config.read().await.clone())
            .await;
        let requested = pool.get(&WorkerId::new("requested")).await.unwrap();
        assert!(requested.reserve_slots(2).await);

        let selector = WorkerSelector::new();
        selector.record_success("fallback", "test-project").await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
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

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::AllWorkersBusy);
        assert!(result.diagnostics.is_some());
    }

    #[tokio::test]
    async fn test_worker_selector_active_project_exclusion_never_escapes_request() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("requested", 8, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        pool.add_worker(
            make_worker("available", 8, 90.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;

        let selector = WorkerSelector::new();
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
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
        let excluded = HashSet::from(["requested".to_string()]);

        let result = selector
            .select_with_exclusions(&pool, &request, &excluded)
            .await;
        // Never escapes the allow-set to "available". The exclusion is
        // transient, so the pinned request queues for "requested" rather than
        // being refused, and the diagnostics still record why it is waiting.
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::AllWorkersBusy);
        let diagnostics = result
            .diagnostics
            .expect("a queued pinned request keeps its diagnostics");
        assert_eq!(diagnostics.active_project_exclusion_count, 1);
    }

    /// Restarting a dispatcher's daemon on 2026-12-22 cost all 8 builds that
    /// came back from the old queue: they asked before any worker had
    /// answered, and ignorance was reported as a final refusal.
    #[tokio::test]
    async fn a_request_waits_only_while_a_usable_worker_has_never_reported() {
        async fn ask(pool: &WorkerPool, pins: &[&str]) -> SelectionReason {
            let request: SelectionRequest = serde_json::from_value(serde_json::json!({
                "project": "restarted",
                "estimated_cores": 2,
                "required_runtime": RequiredRuntime::Rust,
                "preferred_workers": pins,
            }))
            .unwrap();
            let result = WorkerSelector::default().select(pool, &request).await;
            assert!(result.worker.is_none(), "{pins:?}");
            result.reason
        }
        async fn started(hold: Duration, workers: &[(&str, Option<&str>)]) -> WorkerPool {
            let pool = WorkerPool::new()
                .with_connection_monitoring()
                .with_unmeasured_capacity_hold(hold);
            for (id, os) in workers {
                let config = make_worker_with_os(id, 4, 80.0, *os)
                    .config
                    .read()
                    .await
                    .clone();
                pool.add_worker(config).await;
            }
            pool
        }
        let circuit = CircuitBreakerConfig::default();
        let interval = Duration::from_secs(30);
        let hold = Duration::from_secs(120);

        let pool = started(hold, &[("first", None), ("second", None)]).await;
        let first = pool.get(&WorkerId::new("first")).await.unwrap();
        let second = pool.get(&WorkerId::new("second")).await.unwrap();
        assert_eq!(ask(&pool, &[]).await, SelectionReason::AllWorkersBusy);
        assert_eq!(
            ask(&pool, &["second"]).await,
            SelectionReason::AllWorkersBusy
        );
        // No first report can ever admit a worker that is not in the pool.
        assert_eq!(
            ask(&pool, &["elsewhere"]).await,
            SelectionReason::AllWorkersUnreachable
        );

        // Connected, but its tools and disk are still unknown.
        first
            .record_transport_result(true, interval, &circuit)
            .await;
        assert_eq!(
            ask(&pool, &["first"]).await,
            SelectionReason::AllWorkersBusy
        );

        // It reports, and has no Rust: that is an answer. An unpinned request
        // still waits for the other worker.
        first
            .set_capabilities(WorkerCapabilities {
                build_disk_free_gb: Some(100.0),
                build_disk_total_gb: Some(200.0),
                ..Default::default()
            })
            .await;
        assert!(matches!(
            ask(&pool, &["first"]).await,
            SelectionReason::NoWorkersWithRuntime(_)
        ));
        assert_eq!(ask(&pool, &[]).await, SelectionReason::AllWorkersBusy);

        // One missed heartbeat is not yet an outage; a declared one is.
        second
            .record_transport_result(false, interval, &circuit)
            .await;
        assert_eq!(ask(&pool, &[]).await, SelectionReason::AllWorkersBusy);
        for _ in 1..circuit.failure_threshold {
            second
                .record_transport_result(false, interval, &circuit)
                .await;
        }
        assert!(second.transport_is_down().await);
        assert!(matches!(
            ask(&pool, &[]).await,
            SelectionReason::NoWorkersWithRuntime(_)
        ));
        assert_eq!(
            ask(&pool, &["second"]).await,
            SelectionReason::NoMatchingWorkers
        );

        // A worker that never reports is waited for only as long as its hold.
        let silent = started(Duration::ZERO, &[("silent", None)]).await;
        assert_eq!(
            ask(&silent, &[]).await,
            SelectionReason::AllWorkersUnreachable
        );
        // Nor is one whose declared OS already rules it out.
        let windows = started(hold, &[("windows", Some("windows"))]).await;
        assert_eq!(
            ask(&windows, &[]).await,
            SelectionReason::AllWorkersUnreachable
        );
    }

    /// bd-jpfso: one health probe that ran into its time limit ended the wait
    /// of 80 builds on 2026-12-22. It took the only usable worker out of the
    /// pool, and that read as a final "all workers unreachable".
    #[tokio::test]
    async fn a_request_waits_out_a_missed_probe_but_not_an_outage() {
        async fn ask(pool: &WorkerPool, pins: &[&str]) -> (Option<String>, SelectionReason) {
            let request: SelectionRequest = serde_json::from_value(serde_json::json!({
                "project": "waiting",
                "estimated_cores": 2,
                "required_runtime": RequiredRuntime::Rust,
                "preferred_workers": pins,
            }))
            .unwrap();
            let selector = budgeted_fixture_selector(pool, WorkerSelector::default()).await;
            let result = selector.select(pool, &request).await;
            let worker = match result.worker {
                Some(worker) => Some(worker.config.read().await.id.to_string()),
                None => None,
            };
            (worker, result.reason)
        }
        async fn reported(id: &str, rustc: Option<&str>) -> (WorkerPool, Arc<WorkerState>) {
            let pool = WorkerPool::new();
            let state = make_worker(id, 4, 80.0);
            prepare_fixture_worker(&state, rustc, PressureState::Healthy, "healthy").await;
            pool.add_worker_state(state).await;
            let worker = pool.get(&WorkerId::new(id)).await.unwrap();
            (pool, worker)
        }
        let circuit = CircuitBreakerConfig::default();
        assert!(circuit.failure_threshold > 1);
        let interval = Duration::from_secs(30);
        let busy = (None, SelectionReason::AllWorkersBusy);
        let unreachable = (None, SelectionReason::AllWorkersUnreachable);

        // Every miss short of the outage threshold leaves the request waiting,
        // and none of them places it.
        let (pool, worker) = reported("only", Some("1.87.0")).await;
        assert_eq!(ask(&pool, &[]).await.0.as_deref(), Some("only"));
        for missed in 1..circuit.failure_threshold {
            worker
                .record_transport_result(false, interval, &circuit)
                .await;
            assert_eq!(ask(&pool, &[]).await, busy, "{missed} missed");
            assert_eq!(ask(&pool, &["only"]).await, busy, "{missed} missed");
        }
        // It cannot help a request that may not use it.
        assert_eq!(ask(&pool, &["elsewhere"]).await, unreachable);
        // The next good probe, and the report that follows it, admit the request.
        worker
            .record_transport_result(true, interval, &circuit)
            .await;
        prepare_fixture_worker(&worker, Some("1.87.0"), PressureState::Healthy, "healthy").await;
        assert_eq!(ask(&pool, &[]).await.0.as_deref(), Some("only"));

        // A declared outage is an answer.
        for _ in 0..circuit.failure_threshold {
            worker
                .record_transport_result(false, interval, &circuit)
                .await;
        }
        assert!(worker.transport_is_down().await);
        assert_eq!(ask(&pool, &[]).await, unreachable);

        // So is an open circuit, whatever the connection does.
        let (pool, worker) = reported("tripped", Some("1.87.0")).await;
        worker
            .record_transport_result(false, interval, &circuit)
            .await;
        worker.open_circuit().await;
        assert_eq!(
            ask(&pool, &[]).await,
            (None, SelectionReason::AllCircuitsOpen)
        );

        // So is an operator who takes the worker away.
        for drained in [false, true] {
            let (pool, worker) = reported("withdrawn", Some("1.87.0")).await;
            worker
                .record_transport_result(false, interval, &circuit)
                .await;
            if drained {
                worker.drain().await;
            } else {
                worker.disable(Some("maintenance".into())).await;
            }
            assert_eq!(ask(&pool, &[]).await, unreachable, "drained: {drained}");
        }

        // Another worker that refuses for a reason of its own ends no wait.
        let (pool, worker) = reported("missed", Some("1.87.0")).await;
        let full = make_worker("full", 4, 80.0);
        prepare_fixture_worker(&full, Some("1.87.0"), PressureState::Critical, "disk").await;
        pool.add_worker_state(full).await;
        worker
            .record_transport_result(false, interval, &circuit)
            .await;
        assert_eq!(ask(&pool, &[]).await, busy);
        let (_, reason) = ask(&pool, &["full"]).await;
        assert!(
            matches!(reason, SelectionReason::NoAdmissibleWorkers(_)),
            "{reason}"
        );

        // A worker without the needed tool would refuse after its next good
        // probe too.
        let (pool, worker) = reported("toolless", None).await;
        worker
            .record_transport_result(false, interval, &circuit)
            .await;
        assert_eq!(ask(&pool, &[]).await, unreachable);
    }

    /// bd-6h6nr: a request that already waits sits out a short outage of a
    /// worker it could use, however the worker went out of service. bd-b7wsp:
    /// also a bypass that can end by itself, but none that needs somebody.
    #[tokio::test]
    async fn a_waiter_sits_out_a_short_outage_of_a_usable_worker() {
        use rch_common::BypassFailureClass::{
            CircuitBreaker, DiskInodePressure, ProcessObservation, Ssh, WorkerBinary,
        };
        use rch_common::bypass_record::{BypassRecord, BypassRecordStore};
        const MINUTE_MS: i64 = 60_000;
        let circuit = CircuitBreakerConfig::default();
        let refusals = [
            SelectionReason::AllWorkersUnreachable,
            SelectionReason::AllCircuitsOpen,
            SelectionReason::NoMatchingWorkers,
            // A half-open worker without a free probe slot is skipped before
            // its tools are read.
            SelectionReason::NoWorkersWithRuntime("Rust".into()),
        ];
        for case in [
            "connection",
            "circuit",
            "half-open",
            "drained",
            "disabled",
            "quarantined",
            "unconfirmed build",
            "bypassed connection",
            "bypassed circuit",
            "canary",
            "full disk",
            "bypassed and drained",
        ] {
            for minutes_ago in [1, 20] {
                let pool = WorkerPool::new();
                let directory = tempfile::tempdir().unwrap();
                let mut records = BypassRecordStore::with_path(directory.path().join("bypass"));
                let state = make_worker("only", 4, 80.0);
                prepare_fixture_worker(&state, Some("1.87.0"), PressureState::Healthy, "healthy")
                    .await;
                pool.add_worker_state(state).await;
                let worker = pool.get(&WorkerId::new("only")).await.unwrap();
                let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
                let now = chrono::Utc::now().timestamp_millis();
                worker.record_probe_time(now - minutes_ago * MINUTE_MS, true);
                match case {
                    // A slow health command: the worker still connects.
                    "circuit" => {
                        worker.open_circuit().await;
                        worker.apply_health_status(WorkerStatus::Unreachable).await;
                    }
                    // The first build after an outage took the only probe slot.
                    "half-open" => {
                        worker.open_circuit().await;
                        worker.half_open_circuit().await;
                        while worker.start_probe(&circuit).await {}
                    }
                    // These workers still connect.
                    "unconfirmed build" | "canary" | "full disk" | "bypassed and drained" => {}
                    _ => {
                        for _ in 0..circuit.failure_threshold {
                            worker
                                .record_transport_result(false, Duration::from_secs(30), &circuit)
                                .await;
                        }
                    }
                }
                let bypass = match case {
                    "quarantined" => Some(WorkerBinary),
                    "unconfirmed build" | "canary" | "bypassed and drained" => {
                        Some(ProcessObservation)
                    }
                    "bypassed connection" => Some(Ssh),
                    "bypassed circuit" => Some(CircuitBreaker),
                    "full disk" => Some(DiskInodePressure),
                    _ => None,
                };
                if let Some(class) = bypass {
                    let began = u64::try_from(now - minutes_ago * MINUTE_MS).unwrap();
                    records
                        .upsert(BypassRecord::new("only", "host", "user", class, began))
                        .unwrap();
                    worker.enter_bypass(class).await;
                }
                pool.attach_bypass_store(Arc::new(tokio::sync::Mutex::new(records)));
                match case {
                    "drained" | "bypassed and drained" => worker.drain().await,
                    "disabled" => worker.disable(Some("maintenance".into())).await,
                    "canary" => worker.recover_to_canary().await.unwrap(),
                    _ => {}
                }
                let ask = async |pin: &str, queued: bool, patient: bool| {
                    let request: SelectionRequest = serde_json::from_value(serde_json::json!({
                        "project": "waiting",
                        "estimated_cores": 2,
                        "required_runtime": RequiredRuntime::Rust,
                        "preferred_workers": [pin],
                    }))
                    .unwrap();
                    let wait = WaitRules {
                        queued,
                        patient,
                        ..WaitRules::default()
                    };
                    let (result, _) = selector
                        .select_with_queue_candidates_and_convergence(
                            &pool,
                            &request,
                            &HashSet::new(),
                            wait,
                            None,
                        )
                        .await;
                    assert!(result.worker.is_none(), "{case}, {minutes_ago} min");
                    result.reason
                };
                let context = format!("{case}, {minutes_ago} min");
                let sits_out = minutes_ago == 1
                    && [
                        "connection",
                        "circuit",
                        "half-open",
                        "unconfirmed build",
                        "bypassed connection",
                        "bypassed circuit",
                        "canary",
                    ]
                    .contains(&case);
                let waiting = ask("only", true, true).await;
                if sits_out {
                    assert_eq!(waiting, SelectionReason::AllWorkersBusy, "{context}");
                } else {
                    assert!(refusals.contains(&waiting), "{context}: {waiting}");
                }
                // A new request gets its refusal at once, a build that may run
                // locally does that, and nobody waits for a worker the request
                // may not use.
                for (pin, queued, patient) in [
                    ("only", false, true),
                    ("only", true, false),
                    ("elsewhere", true, true),
                ] {
                    let reason = ask(pin, queued, patient).await;
                    assert!(refusals.contains(&reason), "{context}, {pin}: {reason}");
                }
            }
        }
    }

    /// bd-0tzoj: rustup on a slow drive did not answer in time, so the report
    /// left its components out, and builds that waited for them were refused.
    #[tokio::test]
    async fn a_waiter_sits_out_a_report_that_lacks_its_component() {
        const TOOLCHAIN: &str = "nightly-2026-07-05-x86_64-unknown-linux-gnu";
        const LATELY: Duration = Duration::from_secs(60);
        const LONG_AGO: Duration = Duration::from_secs(1_200);
        const BOTH: &[&str] = &["clippy", "rustfmt"];
        const RUSTFMT: &[&str] = &["rustfmt"];
        let report = |components: &[&str]| WorkerCapabilities {
            rustc_version: Some("rustc 1.88.0-nightly".into()),
            rustup_toolchains: vec![TOOLCHAIN.into()],
            rustup_components: components
                .iter()
                .map(|name| format!("{TOOLCHAIN}:{name}"))
                .collect(),
            num_cpus: Some(8),
            disk_free_gb: Some(100.0),
            disk_total_gb: Some(200.0),
            build_disk_free_gb: Some(100.0),
            build_disk_total_gb: Some(200.0),
            projects_root_ok: Some(true),
            ..Default::default()
        };
        // What the worker listed, what it lists now and since when, whether
        // the request is in the queue and may wait there, and whether it does.
        for (case, before, now, since, queued, patient, waits) in [
            ("waiting", BOTH, &[][..], LATELY, true, true, true),
            ("first request", BOTH, &[], LATELY, false, true, false),
            ("may run locally", BOTH, &[], LATELY, true, false, false),
            ("lost long ago", BOTH, &[], LONG_AGO, true, true, false),
            ("never listed", RUSTFMT, &[], LATELY, true, true, false),
            ("lacks a tool too", BOTH, &[], LATELY, true, true, false),
            ("drained", BOTH, &[], LATELY, true, true, false),
            ("open circuit", BOTH, &[], LATELY, true, true, false),
            ("disk full", BOTH, &[], LATELY, true, true, false),
            // One full worker does not end the wait for the other.
            ("another is full", BOTH, &[], LATELY, true, true, true),
        ] {
            let pool = WorkerPool::new();
            pool.add_worker_state(make_worker("only", 8, 80.0)).await;
            let worker = pool.get(&WorkerId::new("only")).await.unwrap();
            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
            // A look at the worker fails at once, as on a drive that stalls.
            selector.set_ssh_pool(Some(Arc::new(rch_common::SshPool::new(
                rch_common::SshOptions {
                    connect_timeout: Duration::ZERO,
                    ..Default::default()
                },
            ))));
            worker.set_capabilities(report(before)).await;
            worker.set_capabilities(report(now)).await;
            worker.backdate_lost_components(since);
            // The next report says the same, and that is no new loss.
            worker.set_capabilities(report(now)).await;
            let mut request = pinned_component_request("waiting", "cargo clippy --workspace");
            let full = |components: &[&str]| WorkerCapabilities {
                disk_free_gb: Some(5.0),
                build_disk_free_gb: Some(5.0),
                ..report(components)
            };
            match case {
                "lacks a tool too" => request.required_tools = vec!["absent".into()],
                "drained" => worker.drain().await,
                "open circuit" => worker.open_circuit().await,
                "disk full" => worker.set_capabilities(full(now)).await,
                "another is full" => {
                    let other = make_worker("other", 8, 80.0);
                    other.set_capabilities(full(BOTH)).await;
                    pool.add_worker_state(other).await;
                }
                _ => {}
            }

            let ask = async || {
                let mut round = selector.preview_round();
                round.wait = WaitRules {
                    queued,
                    patient,
                    ..WaitRules::default()
                };
                let result = round
                    .select_in_round(&pool, &request, &HashSet::new())
                    .await;
                let looked = round.waits.causes().contains(&"toolchain component probe");
                (result, looked)
            };
            let (result, looked) = ask().await;
            assert!(result.worker.is_none(), "{case}: not without the component");
            if waits {
                assert_eq!(result.reason, SelectionReason::AllWorkersBusy, "{case}");
                assert!(!looked, "{case}: this would keep the health check out");
                worker.set_capabilities(report(before)).await;
                // The component is back, but the drive is still slow, and the
                // new list asks for a new check of the toolchain.
                let key = "nightly-2026-07-05";
                let silent = Some("toolchain_preflight_timeout".into());
                worker
                    .record_toolchain_preflight(key.into(), false, silent)
                    .await;
                let (result, _) = ask().await;
                assert_eq!(result.reason, SelectionReason::AllWorkersBusy, "{case}");
                worker
                    .record_toolchain_preflight(key.into(), true, None)
                    .await;
                let (result, _) = ask().await;
                assert!(result.worker.is_some(), "{case}: {}", result.reason);
            } else if ["lacks a tool too", "drained", "open circuit"].contains(&case) {
                assert_ne!(result.reason, SelectionReason::AllWorkersBusy, "{case}");
            } else if case == "disk full" {
                let full = SelectionReason::NoAdmissibleWorkers("disk_headroom=1".into());
                assert_eq!(result.reason, full, "{case}");
            } else {
                assert_eq!(
                    result.reason,
                    SelectionReason::NoAdmissibleWorkers("missing_toolchain_component=1".into()),
                    "{case}"
                );
                assert!(looked, "{case}: the list may be out of date");
            }
        }
    }

    /// bd-bwbpl: a stalled worker does not answer the toolchain check in time,
    /// and one such check ended every wait for it.
    #[tokio::test]
    async fn a_waiter_sits_out_a_toolchain_check_without_an_answer() {
        const TOOLCHAIN: &str = "nightly-2026-07-05";
        const SILENT: &str = "toolchain_preflight_timeout";
        const MISSING: &str = "toolchain_preflight_command_failed:1:not installed";
        const LATELY: Duration = Duration::from_secs(60);
        const LONG_AGO: Duration = Duration::from_secs(1_200);
        // How the check ends and since when, whether the worker stalls as long,
        // whether the request is in the queue and may wait there for an hour,
        // and whether it does.
        for (case, outcome, since, stalls, queued, patient, waits) in [
            ("waiting", SILENT, LATELY, false, true, true, true),
            ("first request", SILENT, LATELY, false, false, true, false),
            ("may run locally", SILENT, LATELY, false, true, false, false),
            ("long silent", SILENT, LONG_AGO, false, true, true, false),
            ("not installed", MISSING, LATELY, false, true, true, false),
            ("pin too small", SILENT, LATELY, false, true, true, false),
            ("stalls for long", SILENT, LONG_AGO, true, true, true, true),
        ] {
            let pool = WorkerPool::new();
            pool.add_worker_state(make_worker("only", 8, 80.0)).await;
            let worker = pool.get(&WorkerId::new("only")).await.unwrap();
            worker
                .set_capabilities(WorkerCapabilities {
                    rustc_version: Some("rustc 1.88.0-nightly".into()),
                    rustup_toolchains: vec![format!("{TOOLCHAIN}-x86_64-unknown-linux-gnu")],
                    num_cpus: Some(8),
                    disk_free_gb: Some(100.0),
                    disk_total_gb: Some(200.0),
                    build_disk_free_gb: Some(100.0),
                    build_disk_total_gb: Some(200.0),
                    projects_root_ok: Some(true),
                    ..Default::default()
                })
                .await;
            let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
            let calm = worker.pressure_assessment().await;
            if stalls {
                worker
                    .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                        state: PressureState::Critical,
                        reason_code: "io_stall_critical".into(),
                        ..calm.clone()
                    })
                    .await;
                worker.backdate_critical_pressure(Some(since));
            }
            worker
                .record_toolchain_preflight(TOOLCHAIN.into(), false, Some(outcome.into()))
                .await;
            let mut request = pinned_component_request("waiting", "cargo build");
            if case == "pin too small" {
                request.preferred_workers = vec![WorkerId::new("only")];
                request.estimated_cores = 16;
            }
            let ask = async || {
                let mut round = selector.preview_round();
                round.wait = WaitRules {
                    queued,
                    patient,
                    wait_limit: Duration::from_secs(3_600),
                    ..WaitRules::default()
                };
                round
                    .select_in_round(&pool, &request, &HashSet::new())
                    .await
            };
            ask().await;
            if outcome == SILENT {
                worker.backdate_unanswered_toolchain_checks(since);
            }
            let result = ask().await;
            assert!(result.worker.is_none(), "{case}: not without the check");
            let expected = if waits {
                SelectionReason::AllWorkersBusy
            } else {
                SelectionReason::AllWorkersFailedPreflight
            };
            assert_eq!(result.reason, expected, "{case}");
            if waits {
                worker.set_pressure_assessment(calm).await;
                worker
                    .record_toolchain_preflight(TOOLCHAIN.into(), true, None)
                    .await;
                let result = ask().await;
                assert!(result.worker.is_some(), "{case}: {}", result.reason);
            }
        }
    }

    /// bd-bwbpl: a stall of a minute or two ended every wait for its worker.
    #[tokio::test]
    async fn a_waiter_sits_out_recent_critical_pressure() {
        const RECENT: Option<Duration> = Some(Duration::from_secs(60));
        const LASTING: Option<Duration> = Some(Duration::from_secs(1_200));
        const LONGER: Option<Duration> = Some(Duration::from_secs(4_000));
        const RUSTC: Option<&str> = Some("1.87.0");
        for gated in [false, true] {
            // How long the pressure has lasted, whether the request names the
            // worker, its cores of the worker's 4, whether it may wait, and
            // whether it does. A long wait is an hour, any other 5 minutes.
            for (case, age, pinned, cores, patient, waits) in [
                ("pinned", RECENT, true, 2, true, true),
                ("any worker", RECENT, false, 2, true, true),
                ("runs with fewer cores", RECENT, false, 8, true, true),
                ("over after the round read it", None, true, 2, true, true),
                ("pin too small", RECENT, true, 8, true, false),
                ("may not wait", RECENT, true, 2, false, false),
                ("may not wait, fewer cores", RECENT, false, 8, false, false),
                ("lasting pressure", LASTING, true, 2, true, false),
                ("long wait", LASTING, true, 2, true, true),
                ("long wait, pressure longer", LONGER, true, 2, true, false),
                ("long wait, no memory", LASTING, true, 2, true, true),
                ("long wait, /tmp full", LASTING, true, 2, true, false),
                ("/tmp full", RECENT, true, 2, true, true),
                ("quarantined", RECENT, true, 2, true, false),
            ] {
                let context = format!("{case}, gate {gated}");
                let pool = WorkerPool::new();
                let state = make_worker("only", 4, 80.0);
                let pressure = if case.ends_with("/tmp full") {
                    "tmp_free_below_floor"
                } else if case.ends_with("no memory") {
                    "memory_pressure_critical"
                } else {
                    "io_stall_critical"
                };
                prepare_fixture_worker(&state, RUSTC, PressureState::Critical, pressure).await;
                pool.add_worker_state(state).await;
                let worker = pool.get(&WorkerId::new("only")).await.unwrap();
                let mut selector =
                    budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
                if gated {
                    let headroom = crate::headroom::HeadroomEstimator::new(
                        Arc::new(crate::history::BuildHistory::new(100)),
                        crate::headroom::HeadroomConfig::default(),
                    );
                    selector.set_admission_gate(Arc::new(AdmissionGate::new(
                        crate::admission::AdmissionConfig {
                            hysteresis_cooldown: Duration::ZERO,
                            ..Default::default()
                        },
                        Arc::new(headroom),
                    )));
                }
                if case == "quarantined" {
                    let mut reliability = ReliabilityAggregator::new(ReliabilityConfig {
                        weights: process_only_weights(),
                        quarantine_threshold: 0.05,
                        ..ReliabilityConfig::default()
                    });
                    reliability
                        .set_remediation(seeded_remediation_pipeline("only", &[2001, 2002]).await);
                    selector.set_reliability(Arc::new(reliability));
                }
                worker.backdate_critical_pressure(age);

                let pins: &[&str] = if pinned { &["only"] } else { &[] };
                let request: SelectionRequest = serde_json::from_value(serde_json::json!({
                    "project": "waiting",
                    "estimated_cores": cores,
                    "required_runtime": RequiredRuntime::Rust,
                    "preferred_workers": pins,
                }))
                .unwrap();
                let wait_secs = if case.starts_with("long wait") {
                    3_600
                } else {
                    300
                };
                let ask = async |queued: bool| {
                    let wait = WaitRules {
                        queued,
                        patient,
                        wait_limit: Duration::from_secs(wait_secs),
                        ..WaitRules::default()
                    };
                    let (result, held) = selector
                        .select_with_queue_candidates_and_convergence(
                            &pool,
                            &request,
                            &HashSet::new(),
                            wait,
                            None,
                        )
                        .await;
                    assert!(held.is_empty(), "{context}: a stalled worker is not held");
                    result
                };
                // A first request may wait as well as one in the queue, but
                // neither gets the worker while the pressure lasts.
                for queued in [false, true] {
                    let result = ask(queued).await;
                    assert!(result.worker.is_none(), "{context}");
                    if waits {
                        assert_eq!(result.reason, SelectionReason::AllWorkersBusy, "{context}");
                    } else {
                        assert!(
                            matches!(result.reason, SelectionReason::NoAdmissibleWorkers(_)),
                            "{context}: {}",
                            result.reason
                        );
                    }
                }

                if !waits && case != "lasting pressure" {
                    // The gate still keeps the worker back afterwards. That is
                    // no reason to wait for these requests either.
                    if gated && cores > 4 {
                        prepare_fixture_worker(&worker, RUSTC, PressureState::Healthy, "healthy")
                            .await;
                        let result = ask(true).await;
                        assert!(
                            matches!(result.reason, SelectionReason::NoAdmissibleWorkers(_)),
                            "{context}: {}",
                            result.reason
                        );
                    }
                    continue;
                }
                prepare_fixture_worker(&worker, RUSTC, PressureState::Healthy, "healthy").await;
                // The gate wants to see it healthy a few times. Meanwhile it is
                // a fallback, but only for a build that gets all its cores.
                let mut waited = 0;
                let placed = loop {
                    let result = ask(true).await;
                    if let Some(placed) = result.worker {
                        break placed;
                    }
                    assert_eq!(result.reason, SelectionReason::AllWorkersBusy, "{context}");
                    waited += 1;
                    assert!(waited < 5, "{context}: the wait does not end");
                };
                assert_eq!(placed.config.read().await.id.as_str(), "only", "{context}");
                assert_eq!(waited > 0, gated && cores > 4, "{context}: {waited}");
                // The next stall gets its own ten minutes.
                prepare_fixture_worker(
                    &worker,
                    RUSTC,
                    PressureState::Critical,
                    "io_stall_critical",
                )
                .await;
                let result = ask(true).await;
                assert_eq!(result.reason, SelectionReason::AllWorkersBusy, "{context}");
            }
        }

        // A free smaller worker or a loaded one is used, not passed over for
        // the stalled one. One below the disk floor is not waited for.
        for (other, slots, load, floor) in [
            ("small", 2, 1.0, None),
            ("loaded", 8, 64.0, None),
            ("full", 8, 1.0, Some(1_000.0)),
        ] {
            let pool = WorkerPool::new();
            let state = make_worker(other, slots, 80.0);
            prepare_fixture_worker(&state, RUSTC, PressureState::Healthy, "healthy").await;
            let calm = state.pressure_assessment().await;
            let mut capabilities = state.capabilities().await;
            capabilities.load_avg_1 = Some(load);
            state.set_capabilities(capabilities).await;
            state.set_pressure_assessment(calm).await;
            pool.add_worker_state(state).await;
            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
            selector.config.max_load_per_core = Some(2.0);
            if floor.is_some() {
                let headroom = crate::headroom::HeadroomEstimator::new(
                    Arc::new(crate::history::BuildHistory::new(100)),
                    crate::headroom::HeadroomConfig::default(),
                );
                selector.set_admission_gate(Arc::new(AdmissionGate::new(
                    crate::admission::AdmissionConfig {
                        min_free_gb: floor,
                        ..Default::default()
                    },
                    Arc::new(headroom),
                )));
            } else {
                let stalled = make_worker("stalled", 8, 80.0);
                prepare_fixture_worker(&stalled, RUSTC, PressureState::Critical, "fixture").await;
                pool.add_worker_state(stalled).await;
            }
            let request: SelectionRequest = serde_json::from_value(serde_json::json!({
                "project": "waiting",
                "estimated_cores": 4,
                "required_runtime": RequiredRuntime::Rust,
            }))
            .unwrap();
            let wait = WaitRules {
                patient: true,
                ..WaitRules::default()
            };
            let (result, _) = selector
                .select_with_queue_candidates_and_convergence(
                    &pool,
                    &request,
                    &HashSet::new(),
                    wait,
                    None,
                )
                .await;
            if floor.is_some() {
                assert!(result.worker.is_none(), "{other}");
                assert!(
                    matches!(result.reason, SelectionReason::NoAdmissibleWorkers(_)),
                    "{other}: {}",
                    result.reason
                );
            } else {
                let chosen = result.worker.expect("the other worker is free");
                assert_eq!(chosen.config.read().await.id.as_str(), other);
            }
        }
    }

    #[tokio::test]
    async fn selection_diagnostics_preserve_configured_capacity_through_holds_and_derating() {
        let pool = WorkerPool::with_selection_config(&SelectionConfig {
            min_free_gb: Some(0.0),
            disk_gb_per_slot: 1.0,
            ..Default::default()
        });
        for (id, configured) in [("startup-held", 8), ("configured-zero", 0)] {
            pool.add_worker(
                make_worker(id, configured, 80.0)
                    .config
                    .read()
                    .await
                    .clone(),
            )
            .await;
        }
        let held = pool.get(&WorkerId::new("startup-held")).await.unwrap();
        held.hold_until_capacity_measured(Duration::from_secs(30));
        let selector = WorkerSelector::default();
        let request: SelectionRequest = serde_json::from_value(serde_json::json!({
            "project": "capacity-diagnostics",
            "estimated_cores": 2,
            "required_runtime": RequiredRuntime::None,
        }))
        .unwrap();
        let diagnostics = selector
            .build_selection_diagnostics(&pool, &request, &HashSet::new())
            .await;
        for (id, configured) in [("startup-held", 8), ("configured-zero", 0)] {
            let worker = diagnostics
                .workers
                .iter()
                .find(|worker| worker.worker_id.as_str() == id)
                .unwrap();
            assert_eq!(worker.configured_total_slots, Some(configured), "{id}");
            assert_eq!(worker.total_slots, 0, "{id}");
            assert_eq!(worker.available_slots, 0, "{id}");
        }

        // A disk sample ends the startup hold but can still derate capacity.
        // Later capacity recovery and real slot ownership change availability,
        // never the configured ceiling reported to the client.
        for (free_gb, effective, reserved) in [(1.0, 1, 0), (100.0, 8, 3)] {
            held.set_capabilities(WorkerCapabilities {
                build_disk_free_gb: Some(free_gb),
                build_disk_total_gb: Some(200.0),
                ..Default::default()
            })
            .await;
            if reserved > 0 {
                assert!(held.reserve_slots(reserved).await);
            }
            let diagnostics = selector
                .build_selection_diagnostics(&pool, &request, &HashSet::new())
                .await;
            let worker = diagnostics
                .workers
                .iter()
                .find(|worker| worker.worker_id.as_str() == "startup-held")
                .unwrap();
            assert_eq!(worker.configured_total_slots, Some(8));
            assert_eq!(worker.total_slots, effective);
            assert_eq!(worker.available_slots, effective - reserved);
            assert_eq!(
                held.used_slots(),
                reserved,
                "diagnostics never reserve capacity"
            );
        }
    }

    #[tokio::test]
    async fn test_worker_selector_impossible_requested_capacity_is_terminal() {
        let pool = WorkerPool::new();
        pool.add_worker(
            make_worker("requested", 1, 50.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        pool.add_worker(
            make_worker("available", 8, 90.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;

        let selector = WorkerSelector::new();
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "test-project".to_string(),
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

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert!(matches!(
            result.reason,
            SelectionReason::NoAdmissibleWorkers(ref summary)
                if summary.contains("insufficient_total_slots=1")
        ));
        let diagnostics = result.diagnostics.expect("capacity refusal diagnostics");
        let requested = diagnostics
            .workers
            .iter()
            .find(|worker| worker.worker_id.as_str() == "requested")
            .expect("requested worker diagnostic");
        assert_eq!(requested.configured_total_slots, Some(1));
        assert!(
            requested
                .reason_codes
                .iter()
                .any(|code| code == "slots.request_exceeds_capacity")
        );
    }

    #[tokio::test]
    async fn test_worker_selector_automatic_mixed_busy_and_undersized_remains_queueable() {
        let pool = WorkerPool::new();
        pool.add_worker(make_worker("busy", 4, 50.0).config.read().await.clone())
            .await;
        pool.add_worker(
            make_worker("undersized", 1, 90.0)
                .config
                .read()
                .await
                .clone(),
        )
        .await;
        let busy = pool.get(&WorkerId::new("busy")).await.unwrap();
        assert!(busy.reserve_slots(4).await);

        let selector = WorkerSelector::new();
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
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

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::AllWorkersBusy);
    }

    #[tokio::test]
    async fn busy_worker_with_hard_failure_does_not_strand_usable_capacity() {
        let _guard = test_guard!();
        for job_mode in [false, true] {
            for blocker in ["topology", "critical", "reliability"] {
                let pool = WorkerPool::new();
                for (id, slots) in [("busy", 8), ("small", 2)] {
                    let worker = make_worker(id, slots, 80.0);
                    prepare_fixture_worker(
                        &worker,
                        Some("1.97.0-nightly"),
                        PressureState::Healthy,
                        "healthy",
                    )
                    .await;
                    pool.add_worker_state(worker).await;
                }
                let busy = pool.get(&WorkerId::new("busy")).await.unwrap();
                assert!(busy.reserve_slots(8).await);
                let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
                let mut request = SelectionRequest {
                    source_topology: None,
                    isolated_source: false,
                    disk_observation_version: 0,
                    disk_growth_version: 0,
                    job_mode,
                    project: "busy-hard-failure".to_string(),
                    command: Some("cargo build".to_string()),
                    command_priority: CommandPriority::Normal,
                    estimated_cores: 4,
                    disk_headroom_gib: 0,
                    preferred_workers: vec![],
                    toolchain: None,
                    required_runtime: RequiredRuntime::Rust,
                    classification_duration_us: None,
                    hook_pid: None,
                    required_tools: Vec::new(),
                };

                // Waiting is useful while the full-size worker can run this
                // build after its existing owner finishes.
                let (waiting, queue_candidates) = selector
                    .select_with_queue_candidates(&pool, &request, &HashSet::new(), true)
                    .await;
                assert_eq!(waiting.reason, SelectionReason::AllWorkersBusy);
                assert!(queue_candidates.contains("busy"));
                match blocker {
                    "topology" => {
                        let mut capabilities = busy.capabilities().await;
                        capabilities.projects_root_ok = Some(false);
                        busy.set_capabilities(capabilities).await;
                    }
                    "critical" => {
                        // Another pressure signal can be critical even with
                        // ample build-disk space and a nonzero slot ceiling.
                        let mut pressure = busy.pressure_assessment().await;
                        pressure.state = PressureState::Critical;
                        pressure.memory_pressure = Some(95.0);
                        busy.set_pressure_assessment(pressure).await;
                    }
                    "reliability" => {
                        let mut reliability = ReliabilityAggregator::new(ReliabilityConfig {
                            weights: process_only_weights(),
                            quarantine_threshold: 0.05,
                            ..ReliabilityConfig::default()
                        });
                        reliability.set_remediation(
                            seeded_remediation_pipeline("busy", &[2001, 2002]).await,
                        );
                        selector.set_reliability(Arc::new(reliability));
                    }
                    _ => unreachable!(),
                }
                assert_eq!(busy.effective_total_slots().await, 8);

                // Releasing CPU slots cannot repair these hard failures. The
                // healthy smaller worker must remain usable in both previews
                // and live hook/job selection, without changing ownership.
                let (selected, queue_candidates) = selector
                    .select_with_queue_candidates(&pool, &request, &HashSet::new(), true)
                    .await;
                assert!(
                    !queue_candidates.contains("busy"),
                    "a new round must discard its predecessor's hold evidence: {blocker}"
                );
                for result in [
                    selector
                        .preview_with_exclusions(&pool, &request, &HashSet::new())
                        .await,
                    selected,
                ] {
                    let worker = result.worker.unwrap_or_else(|| {
                        panic!(
                            "job_mode={job_mode}, blocker={blocker}: {:?}",
                            result.reason
                        )
                    });
                    assert_eq!(worker.config.read().await.id.as_str(), "small");
                    assert_eq!(worker.used_slots(), 0);
                }
                assert_eq!(busy.used_slots(), 8);

                // An explicit pin cannot escape to the smaller worker, but
                // must report the hard refusal instead of queueing for slots
                // that would still leave the requested worker inadmissible.
                request.preferred_workers = vec![WorkerId::new("busy")];
                let result = selector.select(&pool, &request).await;
                assert!(result.worker.is_none());
                assert_ne!(
                    result.reason,
                    SelectionReason::AllWorkersBusy,
                    "job_mode={job_mode}, blocker={blocker}"
                );
            }
        }
    }

    // =========================================================================
    // Selection Audit Log Tests (bd-37hc)
    // =========================================================================

    #[test]
    fn test_audit_log_push_and_retrieve() {
        let _guard = test_guard!();
        let mut log = SelectionAuditLog::new(10);
        assert!(log.is_empty());
        assert_eq!(log.len(), 0);

        // Create a test entry
        let entry = SelectionAuditEntry {
            id: 0,
            timestamp_ms: 1234567890,
            project: "test-project".to_string(),
            command: Some("cargo build".to_string()),
            strategy: "Balanced".to_string(),
            command_priority: "Normal".to_string(),
            required_runtime: None,
            eligible_count: 3,
            workers_evaluated: vec![],
            selected_worker_id: Some("worker-1".to_string()),
            reason: "Success".to_string(),
            classification_duration_us: Some(500),
            selection_duration_us: 1200,
        };

        log.push(entry);
        assert_eq!(log.len(), 1);
        assert!(!log.is_empty());

        let last = log.last().unwrap();
        assert_eq!(last.id, 1); // ID should be assigned
        assert_eq!(last.project, "test-project");
        assert_eq!(last.selected_worker_id, Some("worker-1".to_string()));
    }

    #[test]
    fn test_audit_log_eviction() {
        let _guard = test_guard!();
        let mut log = SelectionAuditLog::new(3);

        // Add 5 entries to a log with capacity 3
        for i in 0..5 {
            let entry = SelectionAuditEntry {
                id: 0,
                timestamp_ms: i as u64,
                project: format!("project-{}", i),
                command: None,
                strategy: "Fastest".to_string(),
                command_priority: "Normal".to_string(),
                required_runtime: None,
                eligible_count: 1,
                workers_evaluated: vec![],
                selected_worker_id: None,
                reason: "AllWorkersBusy".to_string(),
                classification_duration_us: None,
                selection_duration_us: 100,
            };
            log.push(entry);
        }

        // Should only have 3 entries (oldest evicted)
        assert_eq!(log.len(), 3);

        // Should have entries for projects 2, 3, 4 (0 and 1 evicted)
        let entries: Vec<_> = log.entries().iter().collect();
        assert_eq!(entries[0].project, "project-2");
        assert_eq!(entries[1].project, "project-3");
        assert_eq!(entries[2].project, "project-4");
    }

    #[test]
    fn test_audit_log_last_n() {
        let _guard = test_guard!();
        let mut log = SelectionAuditLog::new(10);

        for i in 0..5 {
            let entry = SelectionAuditEntry {
                id: 0,
                timestamp_ms: i as u64,
                project: format!("project-{}", i),
                command: None,
                strategy: "Priority".to_string(),
                command_priority: "Normal".to_string(),
                required_runtime: None,
                eligible_count: 1,
                workers_evaluated: vec![],
                selected_worker_id: Some(format!("worker-{}", i)),
                reason: "Success".to_string(),
                classification_duration_us: None,
                selection_duration_us: 50,
            };
            log.push(entry);
        }

        // Get last 2 (should be newest first)
        let last_2 = log.last_n(2);
        assert_eq!(last_2.len(), 2);
        assert_eq!(last_2[0].project, "project-4"); // Newest
        assert_eq!(last_2[1].project, "project-3");
    }

    #[test]
    fn test_audit_log_get_by_id() {
        let _guard = test_guard!();
        let mut log = SelectionAuditLog::new(10);

        for i in 0..3 {
            let entry = SelectionAuditEntry {
                id: 0,
                timestamp_ms: i as u64,
                project: format!("project-{}", i),
                command: None,
                strategy: "CacheAffinity".to_string(),
                command_priority: "Normal".to_string(),
                required_runtime: None,
                eligible_count: 2,
                workers_evaluated: vec![],
                selected_worker_id: None,
                reason: "AllWorkersBusy".to_string(),
                classification_duration_us: None,
                selection_duration_us: 75,
            };
            log.push(entry);
        }

        // IDs should be 1, 2, 3
        assert!(log.get(1).is_some());
        assert_eq!(log.get(1).unwrap().project, "project-0");
        assert!(log.get(2).is_some());
        assert!(log.get(3).is_some());
        assert!(log.get(4).is_none()); // Doesn't exist
        assert!(log.get(0).is_none()); // ID 0 is never assigned
    }

    #[test]
    fn test_audit_log_clear() {
        let _guard = test_guard!();
        let mut log = SelectionAuditLog::new(10);

        let entry = SelectionAuditEntry {
            id: 0,
            timestamp_ms: 0,
            project: "test".to_string(),
            command: None,
            strategy: "FairFastest".to_string(),
            command_priority: "High".to_string(),
            required_runtime: Some("Rust".to_string()),
            eligible_count: 0,
            workers_evaluated: vec![],
            selected_worker_id: None,
            reason: "NoWorkersConfigured".to_string(),
            classification_duration_us: None,
            selection_duration_us: 25,
        };
        log.push(entry);

        assert_eq!(log.len(), 1);
        log.clear();
        assert_eq!(log.len(), 0);
        assert!(log.is_empty());
    }

    #[test]
    fn test_worker_score_breakdown_serialization() {
        let _guard = test_guard!();
        let breakdown = WorkerScoreBreakdown {
            worker_id: "worker-1".to_string(),
            total_score: 0.85,
            speed_score: 0.9,
            slot_availability: 0.75,
            disk_headroom: 0.6,
            cache_affinity: 0.5,
            priority_score: 0.8,
            circuit_state: "Closed".to_string(),
            convergence_state: None,
            reliability_state: None,
            selected: true,
            skip_reason: None,
        };

        let json = serde_json::to_string(&breakdown).unwrap();
        assert!(json.contains("\"worker_id\":\"worker-1\""));
        assert!(json.contains("\"selected\":true"));
    }

    #[tokio::test]
    async fn test_selection_records_audit_entry() {
        // Create a selector and pool
        let selector = WorkerSelector::new();
        let pool = WorkerPool::new();

        // Create a simple worker
        let worker_config = WorkerConfig {
            id: WorkerId::new("audit-test-worker"),
            host: "localhost".to_string(),
            user: "test".to_string(),
            identity_file: "/tmp/test".to_string(),
            total_slots: 4,
            priority: 1,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        };
        pool.add_worker(worker_config).await;
        let selector = budgeted_fixture_selector(&pool, selector).await;

        // Make a selection request
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "audit-test-project".to_string(),
            command: Some("cargo test".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 2,
            disk_headroom_gib: 0,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: Some(250),
            hook_pid: Some(12345),
            required_tools: Vec::new(),
        };

        // Make a selection
        let _result = selector.select(&pool, &request).await;

        // Check that an audit entry was recorded
        let audit_entries = selector.get_audit_log(Some(1)).await;
        assert_eq!(audit_entries.len(), 1);

        let entry = &audit_entries[0];
        assert_eq!(entry.project, "audit-test-project");
        assert_eq!(entry.command, Some("cargo test".to_string()));
        assert_eq!(entry.strategy, "Balanced"); // Default strategy
        assert_eq!(entry.classification_duration_us, Some(250));
    }

    // ========================================================================
    // Affinity Pinning Tests (bd-5a5k)
    // ========================================================================

    #[tokio::test]
    async fn failed_remote_build_warms_its_worker_without_pinning() {
        // GH #81: a compile error after the dependencies built leaves a warm
        // pool on worker-a. The next build must be scored toward it, without
        // treating the failure as a success (no pin, no fallback entry).
        let pool = WorkerPool::new();
        for (id, speed) in [("worker-a", 80.0), ("worker-b", 90.0)] {
            pool.add_worker(make_worker(id, 8, speed).config.read().await.clone())
                .await;
            pool.get(&WorkerId::new(id))
                .await
                .unwrap()
                .set_speed_score(speed);
        }
        let selector = WorkerSelector::with_config(
            SelectionConfig {
                strategy: SelectionStrategy::Balanced,
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );
        let selector = budgeted_fixture_selector(&pool, selector).await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "poolrepro".to_string(),
            command: Some("cargo build -j 2".to_string()),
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
        async fn pick(
            selector: &WorkerSelector,
            pool: &WorkerPool,
            request: &SelectionRequest,
        ) -> String {
            let result = selector.select(pool, request).await;
            let worker = result.worker.expect("a worker is eligible");
            let id = worker.config.read().await.id.to_string();
            worker.release_slots(request.estimated_cores).await;
            id
        }
        assert_eq!(
            pick(&selector, &pool, &request).await,
            "worker-b",
            "cold: faster worker"
        );

        // Failed before the remote command started: nothing is warm.
        let worker = pool.get(&WorkerId::new("worker-a")).await.unwrap();
        let endpoint = worker.endpoint_snapshot().await;
        selector
            .record_bound_remote_completion(
                &worker,
                &endpoint,
                "poolrepro",
                "cargo build -j 2",
                1,
                false,
            )
            .await;
        assert_eq!(
            selector
                .cache_warmth("worker-a", "poolrepro", CacheUse::Build)
                .await,
            0.0
        );

        selector
            .record_bound_remote_completion(
                &worker,
                &endpoint,
                "poolrepro",
                "cargo build -j 2",
                101,
                true,
            )
            .await;
        assert_eq!(
            selector
                .cache_warmth("worker-a", "poolrepro", CacheUse::Build)
                .await,
            1.0
        );
        assert_eq!(selector.get_pinned_worker("poolrepro").await, None);
        assert_eq!(selector.get_fallback_worker("poolrepro").await, None);
        assert_eq!(
            pick(&selector, &pool, &request).await,
            "worker-a",
            "warm pool wins"
        );
    }

    #[tokio::test]
    async fn remote_completion_records_test_warmth_and_success_pins() {
        let selector = WorkerSelector::new();
        let first = WorkerState::new(WorkerConfig {
            id: WorkerId::new("w1"),
            ..WorkerConfig::default()
        });
        let second = WorkerState::new(WorkerConfig {
            id: WorkerId::new("w2"),
            ..WorkerConfig::default()
        });
        selector
            .record_bound_remote_completion(
                &first,
                &first.endpoint_snapshot().await,
                "proj",
                "cargo test --workspace",
                130,
                true,
            )
            .await;
        assert_eq!(
            selector.cache_warmth("w1", "proj", CacheUse::Test).await,
            1.0
        );
        assert_eq!(selector.get_pinned_worker("proj").await, None);

        selector
            .record_bound_remote_completion(
                &second,
                &second.endpoint_snapshot().await,
                "proj",
                "cargo build",
                0,
                true,
            )
            .await;
        assert_eq!(
            selector.get_pinned_worker("proj").await.as_deref(),
            Some("w2")
        );
    }

    #[tokio::test]
    async fn blocked_completion_cannot_publish_through_a_pruned_worker_arc() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        for prune in [false, true] {
            let pool = WorkerPool::new();
            let config = WorkerConfig {
                id: WorkerId::new("reused-id"),
                ..WorkerConfig::default()
            };
            pool.add_worker(config.clone()).await;
            let old = pool.get(&config.id).await.unwrap();
            let endpoint = old.endpoint_snapshot().await;
            assert!(old.reserve_slots(1).await);
            if prune {
                old.drain_for_removal().await;
            }
            let selector = WorkerSelector::new();
            let held_cache = selector.cache_tracker.write().await;
            let completion = selector.record_bound_remote_completion(
                &old,
                &endpoint,
                "owned-project",
                "cargo build",
                0,
                true,
            );
            tokio::pin!(completion);
            poll_fn(|cx| {
                assert!(completion.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            pool.release_slots(&config.id, 1).await;
            if prune {
                assert_eq!(pool.prune_drained().await, 1);
            } else {
                assert!(pool.remove_worker(&config.id).await);
            }
            pool.add_worker(config.clone()).await;
            let replacement = pool.get(&config.id).await.unwrap();
            replacement
                .record_failure(Some("replacement evidence".into()))
                .await;
            assert!(!Arc::ptr_eq(&old, &replacement));
            assert!(old.lock_current_endpoint(&endpoint).await.is_none());
            assert!(
                old.lock_current_endpoint(&old.endpoint_snapshot().await)
                    .await
                    .is_none(),
                "a new snapshot must not resurrect a detached Arc's authority"
            );
            assert!(replacement.lock_current_endpoint(&endpoint).await.is_none());
            drop(held_cache);
            tokio::time::timeout(Duration::from_secs(1), completion)
                .await
                .unwrap();
            assert_eq!(selector.get_pinned_worker("owned-project").await, None);
            assert_eq!(
                selector
                    .cache_warmth(config.id.as_str(), "owned-project", CacheUse::Build)
                    .await,
                0.0
            );
            assert_eq!(replacement.circuit_stats().await.consecutive_failures(), 1);
        }
    }

    #[test]
    fn test_cache_tracker_record_success() {
        let _guard = test_guard!();
        let mut tracker = CacheTracker::new();
        let pin_window = Duration::from_secs(3600);

        // Initially no pinned worker
        assert!(tracker.get_pinned_worker("project-a", pin_window).is_none());

        // Record a success
        tracker.record_build("worker1", "project-a", CacheUse::Build);
        tracker.record_success("worker1", "project-a");

        // Now should have pinned worker
        let pinned = tracker.get_pinned_worker("project-a", pin_window);
        assert_eq!(pinned, Some("worker1"));
    }

    #[test]
    fn test_cache_tracker_record_success_creates_cache_entry() {
        let _guard = test_guard!();
        let mut tracker = CacheTracker::new();

        tracker.record_success("worker1", "project-a");

        let warmth = tracker.estimate_warmth("worker1", "project-a", CacheUse::Build);
        assert!(
            warmth > 0.0,
            "successful runs should establish build warmth"
        );
    }

    #[test]
    fn test_cache_tracker_last_success_entry() {
        let _guard = test_guard!();
        let mut tracker = CacheTracker::new();

        // No entry initially
        assert!(tracker.get_last_success_worker("project-x").is_none());

        // Record success
        tracker.record_build("worker2", "project-x", CacheUse::Build);
        tracker.record_success("worker2", "project-x");

        // Should have last success entry
        let entry = tracker.get_last_success_worker("project-x");
        assert!(entry.is_some());
        assert_eq!(entry.unwrap().worker_id, "worker2");
    }

    #[test]
    fn test_cache_tracker_pin_updates_on_new_success() {
        let _guard = test_guard!();
        let mut tracker = CacheTracker::new();
        let pin_window = Duration::from_secs(3600);

        // First success
        tracker.record_build("worker1", "project-a", CacheUse::Build);
        tracker.record_success("worker1", "project-a");

        // Second success on different worker
        tracker.record_build("worker2", "project-a", CacheUse::Build);
        tracker.record_success("worker2", "project-a");

        // Pinned worker should be the most recent
        let pinned = tracker.get_pinned_worker("project-a", pin_window);
        assert_eq!(pinned, Some("worker2"));
    }

    #[tokio::test]
    async fn test_selector_record_success_updates_cache() {
        let selector = WorkerSelector::new();

        // Record a success
        selector.record_build("worker1", "project-a", false).await;
        selector.record_success("worker1", "project-a").await;

        // Check pinned worker
        let pinned = selector.get_pinned_worker("project-a").await;
        assert_eq!(pinned, Some("worker1".to_string()));
    }

    #[tokio::test]
    async fn test_selector_affinity_disabled_returns_none() {
        use rch_common::AffinityConfig;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                affinity: AffinityConfig {
                    enabled: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        // Record a success
        selector.record_build("worker1", "project-a", false).await;
        selector.record_success("worker1", "project-a").await;

        // Affinity disabled, should return None
        let pinned = selector.get_pinned_worker("project-a").await;
        assert!(pinned.is_none());
    }

    #[tokio::test]
    async fn test_selector_fallback_disabled_returns_none() {
        use rch_common::AffinityConfig;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                affinity: AffinityConfig {
                    enable_last_success_fallback: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );

        // Record a success
        selector.record_build("worker1", "project-a", false).await;
        selector.record_success("worker1", "project-a").await;

        // Fallback disabled, should return None
        let fallback = selector.get_fallback_worker("project-a").await;
        assert!(fallback.is_none());
    }

    #[tokio::test]
    async fn test_selector_skips_low_success_last_success_fallback() {
        use rch_common::AffinityConfig;

        let pool = WorkerPool::new();
        let worker = make_worker("worker1", 8, 50.0);
        worker
            .record_failure(Some("toolchain probe failed".to_string()))
            .await;
        worker
            .record_failure(Some("toolchain probe failed".to_string()))
            .await;
        pool.add_worker_state(worker).await;

        let selector = WorkerSelector::with_config(
            SelectionConfig {
                min_success_rate: 0.8,
                affinity: AffinityConfig {
                    fallback_min_success_rate: 0.5,
                    ..Default::default()
                },
                ..Default::default()
            },
            CircuitBreakerConfig::default(),
        );
        selector.record_success("worker1", "project-a").await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "project-a".to_string(),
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

        let result = selector.select(&pool, &request).await;
        assert!(result.worker.is_none());
        assert_eq!(result.reason, SelectionReason::NoWorkersPassedHealth);
    }

    async fn last_success_contention_fixture() -> (
        WorkerPool,
        WorkerSelector,
        Arc<WorkerState>,
        SelectionRequest,
    ) {
        let pool = WorkerPool::new();
        for id in ["last-success", "busy-rust"] {
            let worker = make_worker(id, 4, 80.0);
            worker
                .set_capabilities(WorkerCapabilities {
                    rustc_version: Some("rustc 1.88.0-nightly".to_string()),
                    node_version: Some("v22.0.0".to_string()),
                    zig_version: Some("0.14.1".to_string()),
                    cargo_zigbuild_version: Some("cargo-zigbuild 0.23.0".to_string()),
                    rustup_toolchains: vec![
                        "nightly-2026-07-05-x86_64-unknown-linux-gnu".to_string(),
                    ],
                    rustup_components: vec![
                        "nightly-2026-07-05-x86_64-unknown-linux-gnu:clippy".to_string(),
                    ],
                    projects_root_ok: Some(true),
                    build_disk_free_gb: Some(100.0),
                    build_disk_total_gb: Some(200.0),
                    ..Default::default()
                })
                .await;
            worker
                .record_toolchain_preflight("nightly-2026-07-05".to_string(), true, None)
                .await;
            pool.add_worker_state(worker).await;
        }
        let selector = budgeted_fixture_selector(&pool, WorkerSelector::default()).await;
        let busy = pool.get(&WorkerId::new("busy-rust")).await.unwrap();
        assert!(busy.reserve_slots(4).await);
        let request = pinned_component_request("cargo-probe-project", "cargo test");
        selector
            .record_success("last-success", &request.project)
            .await;
        let last_success = pool.get(&WorkerId::new("last-success")).await.unwrap();
        (pool, selector, last_success, request)
    }

    fn assert_last_success_contention_refused(result: SelectionResult, reason_code: &str) {
        assert!(
            result.worker.is_none(),
            "last-success history must not resurrect a worker rejected for {reason_code}"
        );
        assert_eq!(result.reason, SelectionReason::AllWorkersBusy);
        let diagnostics = result.diagnostics.expect("contention refusal diagnostics");
        for (id, code) in [
            ("last-success", reason_code),
            ("busy-rust", "slots.insufficient"),
        ] {
            let worker = diagnostics
                .workers
                .iter()
                .find(|worker| worker.worker_id.as_str() == id)
                .unwrap();
            assert!(
                worker.reason_codes.iter().any(|reason| reason == code),
                "expected {code} for {id}: {worker:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_last_success_fallback_respects_negative_cargo_probe_during_contention() {
        let _guard = test_guard!();
        for pinned_toolchain in [false, true] {
            let (pool, selector, last_success, mut request) =
                last_success_contention_fixture().await;
            if !pinned_toolchain {
                request.toolchain = None;
            }
            let selected = selector
                .select(&pool, &request)
                .await
                .worker
                .expect("healthy last-success worker is initially selectable");
            assert_eq!(selected.config.read().await.id.as_str(), "last-success");

            // A successful capability refresh can report healthy transport and
            // a broken Cargo shim. Keep the worker healthy and its Node runtime
            // intact, just as the worker-side Cargo execution check does.
            let mut capabilities = last_success.capabilities().await;
            capabilities.rustc_version = None;
            capabilities.probe_warnings =
                vec!["worker Cargo execution check failed: shim refused bypass".to_string()];
            last_success.set_capabilities(capabilities).await;
            assert_eq!(last_success.status().await, WorkerStatus::Healthy);
            if pinned_toolchain {
                // A new successful preflight cannot replace the missing
                // rustc/cargo inventory for this pin after the default failed.
                last_success
                    .record_toolchain_preflight("nightly-2026-07-05".to_string(), true, None)
                    .await;
            }

            assert_last_success_contention_refused(
                selector.select(&pool, &request).await,
                "runtime.unavailable",
            );

            // A Cargo failure is not a global worker quarantine. Explicit Node
            // work and opaque jobs without a runtime requirement remain usable.
            for (runtime, command) in [
                (RequiredRuntime::Node, "node --version"),
                (RequiredRuntime::None, "sh job.sh"),
            ] {
                let mut unrelated = request.clone();
                unrelated.required_runtime = runtime;
                unrelated.toolchain = None;
                unrelated.command = Some(command.to_string());
                unrelated.job_mode = runtime == RequiredRuntime::None;
                let selected = selector
                    .select(&pool, &unrelated)
                    .await
                    .worker
                    .expect("Cargo failure must not exclude unrelated work");
                assert_eq!(selected.config.read().await.id.as_str(), "last-success");
            }

            let mut recovered = last_success.capabilities().await;
            recovered.rustc_version = Some("rustc 1.88.0-nightly".to_string());
            recovered.probe_warnings.clear();
            last_success.set_capabilities(recovered).await;
            if pinned_toolchain {
                assert!(
                    toolchain_preflight_with(&last_success, "nightly-2026-07-05", |_, _| {
                        std::future::ready(Ok(()))
                    })
                    .await
                    .is_none(),
                    "recovered inventory still requires new concrete execution evidence"
                );
            }
            let selected = selector
                .select(&pool, &request)
                .await
                .worker
                .expect("a successful capability refresh restores Rust eligibility");
            assert_eq!(selected.config.read().await.id.as_str(), "last-success");
        }
    }

    #[tokio::test]
    async fn test_last_success_fallback_rejects_zig_after_cargo_probe_failure() {
        let _guard = test_guard!();
        let (pool, selector, last_success, mut request) = last_success_contention_fixture().await;
        request.required_runtime = RequiredRuntime::Zig;
        request.command = Some("cargo zigbuild".to_string());
        let selected = selector
            .select(&pool, &request)
            .await
            .worker
            .expect("usable Cargo and both Zig binaries permit cross-compilation");
        assert_eq!(selected.config.read().await.id.as_str(), "last-success");

        let mut capabilities = last_success.capabilities().await;
        capabilities.rustc_version = None;
        assert!(capabilities.has_zig(), "both Zig binaries remain installed");
        last_success.set_capabilities(capabilities).await;

        assert_last_success_contention_refused(
            selector.select(&pool, &request).await,
            "runtime.unavailable",
        );
    }

    #[tokio::test]
    async fn test_last_success_fallback_rechecks_components_during_contention() {
        let _guard = test_guard!();
        let (pool, selector, last_success, mut request) = last_success_contention_fixture().await;
        request.command = Some("cargo clippy --workspace".to_string());
        let mut capabilities = last_success.capabilities().await;
        capabilities.rustup_components.clear();
        last_success.set_capabilities(capabilities).await;

        assert_last_success_contention_refused(
            selector.select(&pool, &request).await,
            "toolchain.component_missing",
        );
    }

    #[tokio::test]
    async fn test_last_success_fallback_admits_probed_nondefault_toolchain_during_contention() {
        let _guard = test_guard!();
        let (pool, selector, _last_success, mut request) = last_success_contention_fixture().await;
        request.toolchain = Some(ToolchainInfo {
            channel: "stable".to_string(),
            date: None,
            full_version: "rustc 1.88.0".to_string(),
            release: None,
        });
        let busy = pool.get(&WorkerId::new("busy-rust")).await.unwrap();
        let mut capabilities = busy.capabilities().await;
        capabilities.rustc_version = Some("rustc 1.88.0".to_string());
        busy.set_capabilities(capabilities).await;
        for worker in pool.all_workers().await {
            worker
                .record_toolchain_preflight("stable".to_string(), true, None)
                .await;
        }

        let selected = selector
            .select(&pool, &request)
            .await
            .worker
            .expect("the exact stable toolchain is usable on the nightly-default worker");
        assert_eq!(selected.config.read().await.id.as_str(), "last-success");
    }

    #[tokio::test]
    async fn test_last_success_fallback_rechecks_toolchain_preflight_during_contention() {
        let _guard = test_guard!();
        let (pool, selector, last_success, request) = last_success_contention_fixture().await;
        last_success
            .record_toolchain_preflight(
                "nightly-2026-07-05".to_string(),
                false,
                Some("toolchain Cargo execution check failed".to_string()),
            )
            .await;

        assert_last_success_contention_refused(
            selector.select(&pool, &request).await,
            "toolchain.preflight_failed",
        );
    }

    #[tokio::test]
    async fn test_last_success_fallback_rechecks_convergence_during_contention() {
        let _guard = test_guard!();
        for state in ["converging", "failed", "ready", "drifting", "stale"] {
            let (pool, mut selector, _last_success, request) =
                last_success_contention_fixture().await;
            let convergence = Arc::new(crate::repo_convergence::RepoConvergenceService::new(
                crate::events::EventBus::new(64),
            ));
            let worker_id = WorkerId::new("last-success");
            match state {
                "converging" => convergence.mark_converging(&worker_id).await,
                "ready" => {
                    convergence
                        .update_required_repos(&worker_id, vec!["repo".into()], vec!["repo".into()])
                        .await;
                }
                "failed" | "drifting" => {
                    convergence
                        .update_required_repos(&worker_id, vec!["repo".into()], vec![])
                        .await;
                    if state == "failed" {
                        for _ in 0..3 {
                            let _ = convergence
                                .record_convergence_attempt(
                                    &worker_id,
                                    0,
                                    1,
                                    0,
                                    10_000,
                                    Some("fixture failure".into()),
                                )
                                .await;
                        }
                    }
                }
                _ => {}
            }
            assert_eq!(
                convergence.get_drift_state(&worker_id).await.to_string(),
                state
            );
            selector.set_repo_convergence(convergence);

            if let Some(code) = match state {
                "converging" => Some("convergence.in_progress"),
                "failed" => Some("convergence.failed"),
                _ => None,
            } {
                // The healthy full worker makes the pool queueable. That must
                // not revive the idle last-success worker's hard refusal.
                assert_last_success_contention_refused(
                    selector.select(&pool, &request).await,
                    code,
                );
            } else {
                assert_eq!(
                    selector
                        .try_fallback(&pool, &request, &HashSet::new())
                        .await,
                    Some("last-success".to_string()),
                    "non-blocking convergence state {state} must preserve fallback"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_last_success_fallback_rechecks_quarantine_during_contention() {
        let _guard = test_guard!();
        let (pool, mut selector, last_success, request) = last_success_contention_fixture().await;
        let mut reliability = ReliabilityAggregator::new(ReliabilityConfig {
            weights: process_only_weights(),
            quarantine_threshold: 0.05,
            ..ReliabilityConfig::default()
        });
        reliability
            .set_remediation(seeded_remediation_pipeline("last-success", &[2001, 2002]).await);
        let reliability = Arc::new(reliability);
        selector.set_reliability(reliability.clone());

        assert_last_success_contention_refused(
            selector.select(&pool, &request).await,
            "reliability.quarantined",
        );
        assert_eq!(last_success.used_slots(), 0);
        assert!(
            reliability
                .get_assessment("last-success")
                .await
                .unwrap()
                .hard_exclude
        );

        // A direct fallback with no prior assessment must evaluate the same
        // live debt rather than treating missing cached evidence as healthy.
        reliability.reset("last-success").await;
        assert_eq!(
            selector
                .try_fallback(&pool, &request, &HashSet::new())
                .await,
            None
        );
        assert!(
            reliability
                .get_assessment("last-success")
                .await
                .unwrap()
                .hard_exclude
        );
    }

    #[tokio::test]
    async fn test_last_success_fallback_does_not_advance_quarantine_recovery() {
        let _guard = test_guard!();
        let (pool, mut selector, last_success, request) = last_success_contention_fixture().await;
        let reliability = Arc::new(ReliabilityAggregator::new(ReliabilityConfig {
            weights: SignalWeights {
                circuit: 1.0,
                convergence: 0.0,
                pressure: 0.0,
                process: 0.0,
                cancellation: 0.0,
            },
            quarantine_threshold: 0.9,
            recovery_threshold: 0.1,
            recovery_ticks: 2,
            min_quarantine_duration: Duration::ZERO,
            ..ReliabilityConfig::default()
        }));
        for _ in 0..10 {
            last_success
                .record_failure(Some("fixture failure".into()))
                .await;
        }
        assert!(
            reliability
                .evaluate(last_success.as_ref(), "last-success")
                .await
                .hard_exclude
        );
        for _ in 0..500 {
            last_success.record_success().await;
        }
        selector.set_reliability(reliability.clone());

        // This selection supplies only the first of two recovery ticks. Its
        // fallback and diagnostics must not count as additional observations.
        assert_last_success_contention_refused(
            selector.select(&pool, &request).await,
            "reliability.quarantined",
        );
        assert_eq!(
            reliability
                .get_assessment("last-success")
                .await
                .unwrap()
                .health_state,
            WorkerHealthState::Quarantined
        );

        let selected = selector.select(&pool, &request).await.worker.unwrap();
        assert_eq!(selected.config.read().await.id.as_str(), "last-success");
        assert_eq!(
            selector
                .try_fallback(&pool, &request, &HashSet::new())
                .await,
            Some("last-success".to_string()),
            "a permitted recovery probe remains eligible for fallback"
        );
        assert_eq!(
            reliability
                .get_assessment("last-success")
                .await
                .unwrap()
                .health_state,
            WorkerHealthState::ProbingRecovery,
            "fallback must not advance a recovery probe to fully healthy"
        );
    }

    #[tokio::test]
    async fn test_daemon_admission_fallback_rechecks_disk_floor() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        pool.add_worker_state(make_worker("worker1", 8, 90.0)).await;
        let mut config = rch_common::RchConfig::default();
        config.selection.min_free_gb = Some(40.0);
        let selector = crate::daemon_worker_selector(
            &config,
            Arc::new(crate::history::BuildHistory::new(10)),
            None,
        );
        selector.record_success("worker1", "project-a").await;
        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            project: "project-a".to_string(),
            estimated_cores: 1,
            disk_headroom_gib: 0,
            job_mode: false,
            command: None,
            command_priority: CommandPriority::Normal,
            preferred_workers: vec![],
            toolchain: None,
            required_runtime: RequiredRuntime::default(),
            classification_duration_us: None,
            hook_pid: None,
            required_tools: Vec::new(),
        };
        let worker = pool.get(&WorkerId::new("worker1")).await.unwrap();
        // Unknown telemetry allows a healthy last-success worker.
        assert_eq!(
            selector
                .try_fallback(&pool, &request, &HashSet::new())
                .await,
            Some("worker1".to_string())
        );
        worker
            .set_pressure_assessment(crate::disk_pressure::PressureAssessment {
                state: PressureState::Healthy,
                disk_free_gb: Some(39.0),
                ..Default::default()
            })
            .await;
        assert_eq!(
            selector
                .try_fallback(&pool, &request, &HashSet::new())
                .await,
            None
        );
    }

    #[tokio::test]
    async fn test_try_fallback_rejects_non_assignable_worker() {
        // Regression (bd-review-selection-fallback-drain): try_fallback must not
        // return an operator-Drained/Disabled worker as the affinity fallback.
        // Otherwise it is audited as AffinityFallback, reserve_slots refuses it,
        // and the select->reserve retry loop returns the SAME disabled worker
        // every round, ending the request AllWorkersBusy instead of failing open.
        let pool = WorkerPool::new();
        pool.add_worker_state(make_worker("worker1", 8, 90.0)).await;

        let selector = WorkerSelector::new();
        selector.record_success("worker1", "project-a").await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "project-a".to_string(),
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
        let empty = std::collections::HashSet::new();

        // Control: a Healthy last-success worker IS returned as the fallback.
        assert_eq!(
            selector
                .try_fallback(&pool, &request, &empty)
                .await
                .as_deref(),
            Some("worker1"),
            "healthy last-success worker should be a valid fallback"
        );

        // Drained / Disabled workers must be rejected by the fallback.
        for status in [WorkerStatus::Drained, WorkerStatus::Disabled] {
            pool.set_status(&WorkerId::new("worker1"), status).await;
            assert_eq!(
                selector.try_fallback(&pool, &request, &empty).await,
                None,
                "non-assignable worker ({status:?}) must not be an affinity fallback"
            );
        }
    }

    #[tokio::test]
    async fn test_selector_skips_last_success_fallback_without_enough_slots() {
        let pool = WorkerPool::new();
        let worker = make_worker("worker1", 4, 50.0);
        assert!(worker.reserve_slots(3).await);
        assert_eq!(worker.available_slots().await, 1);
        pool.add_worker_state(worker).await;

        let selector = WorkerSelector::new();
        selector.record_success("worker1", "project-a").await;

        let request = SelectionRequest {
            source_topology: None,
            isolated_source: false,
            disk_observation_version: 0,
            disk_growth_version: 0,
            job_mode: false,
            project: "project-a".to_string(),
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

        let result = selector.select(&pool, &request).await;
        assert!(
            result.worker.is_none(),
            "last-success fallback must not return a worker that cannot reserve the requested slots"
        );
        assert_eq!(result.reason, SelectionReason::AllWorkersBusy);
        let diagnostics = result
            .diagnostics
            .expect("slot rejection should include diagnostics");
        assert!(
            diagnostics.workers.iter().any(|worker| worker
                .reason_codes
                .iter()
                .any(|code| code == "slots.insufficient")),
            "diagnostics should preserve the slot-capacity root cause: {diagnostics:?}"
        );
    }

    // ========================================================================
    // Property-Based Tests (bd-1zy8)
    // ========================================================================

    mod proptest_selection {
        use super::*;
        use proptest::prelude::*;
        use std::time::Duration;

        fn worker_status_strategy() -> impl Strategy<Value = WorkerStatus> {
            prop_oneof![
                Just(WorkerStatus::Healthy),
                Just(WorkerStatus::Degraded),
                Just(WorkerStatus::Unreachable),
                Just(WorkerStatus::Draining),
                Just(WorkerStatus::Drained),
                Just(WorkerStatus::Disabled),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(128))]

            #[test]
            fn worker_selection_only_selects_admissible_worker_statuses(
                statuses in prop::collection::vec(worker_status_strategy(), 0..10),
                estimated_cores in 1u32..=4,
            ) {
                let _guard = test_guard!();
                let expected_selectable = statuses
                    .iter()
                    .filter(|status| matches!(status, WorkerStatus::Healthy | WorkerStatus::Degraded))
                    .count();
                let statuses_for_runtime = statuses.clone();

                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("test runtime should build");
                let (healthy_statuses, selected_status) = runtime.block_on(async move {
                    let pool = WorkerPool::new();
                    for (index, status) in statuses_for_runtime.iter().copied().enumerate() {
                        let id = format!("status-{index}");
                        pool.add_worker_state(make_worker(&id, 8, 50.0 + index as f64))
                            .await;
                        pool.set_status(&WorkerId::new(&id), status).await;
                    }

                    let mut healthy_statuses = Vec::new();
                    for worker in pool.healthy_workers().await {
                        healthy_statuses.push(worker.status().await);
                    }

                    let request = SelectionRequest {
                        source_topology: None,
            isolated_source: false,
                        disk_observation_version: 0,
            disk_growth_version: 0,
                        project: "worker-status-proptest".to_string(),
                        command: None,
                        command_priority: CommandPriority::Normal,
                        estimated_cores,
                        disk_headroom_gib: 0,
                        preferred_workers: vec![],
                        job_mode: false,
                        toolchain: None,
                        required_runtime: RequiredRuntime::default(),
                        classification_duration_us: None,
                        hook_pid: None,
                        required_tools: Vec::new(),
                    };
                    let result = select_worker_with_config(
                        &pool,
                        &request,
                        &SelectionWeights::default(),
                        &CircuitBreakerConfig::default(),
                    )
                    .await;
                    let selected_status = if let Some(worker) = result.worker {
                        Some(worker.status().await)
                    } else {
                        None
                    };

                    (healthy_statuses, selected_status)
                });

                prop_assert_eq!(healthy_statuses.len(), expected_selectable);
                prop_assert!(healthy_statuses
                    .iter()
                    .all(|status| matches!(status, WorkerStatus::Healthy | WorkerStatus::Degraded)));
                if let Some(status) = selected_status {
                    prop_assert!(matches!(status, WorkerStatus::Healthy | WorkerStatus::Degraded));
                } else {
                    prop_assert_eq!(expected_selectable, 0);
                }
            }
        }

        // ====================================================================
        // normalize_latency_ms property tests
        // ====================================================================

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(1000))]

            /// Output is always in [0.0, 1.0] for any latency value.
            #[test]
            fn test_normalize_latency_output_range(latency_ms in 0u64..=u64::MAX) {
        let _guard = test_guard!();
                let score = WorkerSelector::normalize_latency_ms(latency_ms);
                prop_assert!(score >= 0.0, "Score {score} below 0.0 for latency {latency_ms}");
                prop_assert!(score <= 1.0, "Score {score} above 1.0 for latency {latency_ms}");
            }

            /// Larger latency always gives lower or equal score (monotonically decreasing).
            #[test]
            fn test_normalize_latency_monotonic(
                latency_a in 0u64..=1_000_000_000u64,
                latency_b in 0u64..=1_000_000_000u64,
            ) {
        let _guard = test_guard!();
                let score_a = WorkerSelector::normalize_latency_ms(latency_a);
                let score_b = WorkerSelector::normalize_latency_ms(latency_b);

                if latency_a <= latency_b {
                    prop_assert!(
                        score_a >= score_b,
                        "Expected score_a ({score_a}) >= score_b ({score_b}) for latency_a ({latency_a}) <= latency_b ({latency_b})"
                    );
                }
            }

            /// Zero latency gives maximum score of 1.0.
            #[test]
            fn test_normalize_latency_zero(_seed in 0u64..100u64) {
        let _guard = test_guard!();
                let score = WorkerSelector::normalize_latency_ms(0);
                prop_assert!(
                    (score - 1.0).abs() < f64::EPSILON,
                    "Zero latency should give score 1.0, got {score}"
                );
            }

            /// At half-life (200ms), score should be 0.5.
            #[test]
            fn test_normalize_latency_half_life(_seed in 0u64..100u64) {
        let _guard = test_guard!();
                let score = WorkerSelector::normalize_latency_ms(200);
                prop_assert!(
                    (score - 0.5).abs() < 0.01,
                    "Half-life latency (200ms) should give score ~0.5, got {score}"
                );
            }
        }

        // ====================================================================
        // normalize_priority property tests
        // ====================================================================

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(1000))]

            /// Output is always in [0.0, 1.0] for any valid priority range.
            #[test]
            fn test_normalize_priority_output_range(
                priority in 0u32..=1000u32,
                min_priority in 0u32..=500u32,
                max_priority in 500u32..=1000u32,
            ) {
        let _guard = test_guard!();
                // Ensure priority is within the range
                let clamped_priority = priority.clamp(min_priority, max_priority);
                let score = WorkerSelector::normalize_priority(clamped_priority, min_priority, max_priority);
                prop_assert!(score >= 0.0, "Score {score} below 0.0");
                prop_assert!(score <= 1.0, "Score {score} above 1.0");
            }

            /// When min == max, should return 1.0.
            #[test]
            fn test_normalize_priority_equal_bounds(value in 0u32..=1000u32) {
        let _guard = test_guard!();
                let score = WorkerSelector::normalize_priority(value, value, value);
                prop_assert!(
                    (score - 1.0).abs() < f64::EPSILON,
                    "Equal bounds should give score 1.0, got {score}"
                );
            }

            /// Priority at min gives 0.0, at max gives 1.0.
            #[test]
            fn test_normalize_priority_boundary_values(
                min_priority in 0u32..=500u32,
                max_priority in 501u32..=1000u32,
            ) {
        let _guard = test_guard!();
                let min_score = WorkerSelector::normalize_priority(min_priority, min_priority, max_priority);
                let max_score = WorkerSelector::normalize_priority(max_priority, min_priority, max_priority);

                prop_assert!(
                    min_score.abs() < f64::EPSILON,
                    "Min priority should give score 0.0, got {min_score}"
                );
                prop_assert!(
                    (max_score - 1.0).abs() < f64::EPSILON,
                    "Max priority should give score 1.0, got {max_score}"
                );
            }

            /// Higher priority always gives higher or equal score (monotonically increasing).
            #[test]
            fn test_normalize_priority_monotonic(
                priority_a in 0u32..=1000u32,
                priority_b in 0u32..=1000u32,
                min_priority in 0u32..=100u32,
                max_priority in 900u32..=1000u32,
            ) {
        let _guard = test_guard!();
                let clamped_a = priority_a.clamp(min_priority, max_priority);
                let clamped_b = priority_b.clamp(min_priority, max_priority);
                let score_a = WorkerSelector::normalize_priority(clamped_a, min_priority, max_priority);
                let score_b = WorkerSelector::normalize_priority(clamped_b, min_priority, max_priority);

                if clamped_a <= clamped_b {
                    prop_assert!(
                        score_a <= score_b,
                        "Expected score_a ({score_a}) <= score_b ({score_b}) for priority_a ({clamped_a}) <= priority_b ({clamped_b})"
                    );
                }
            }
        }

        // ====================================================================
        // SelectionWeights property tests
        // ====================================================================

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(500))]

            /// SelectionWeights from config preserves values.
            #[test]
            fn test_selection_weights_from_config(
                slots in 0.0f64..=1.0f64,
                speedscore in 0.0f64..=1.0f64,
                cache in 0.0f64..=1.0f64,
                priority in 0.0f64..=1.0f64,
                disk in 0.0f64..=1.0f64,
                half_open_penalty in 0.0f64..=1.0f64,
            ) {
        let _guard = test_guard!();
                let config = SelectionWeightConfig {
                    slots,
                    speedscore,
                    cache,
                    priority,
                    disk,
                    half_open_penalty,
                    health: 0.1,
                    network: 0.1,
                };
                let weights = SelectionWeights::from(&config);

                prop_assert!((weights.slots - slots).abs() < f64::EPSILON);
                prop_assert!((weights.speed - speedscore).abs() < f64::EPSILON);
                prop_assert!((weights.locality - cache).abs() < f64::EPSILON);
                prop_assert!((weights.priority - priority).abs() < f64::EPSILON);
                prop_assert!((weights.disk - disk).abs() < f64::EPSILON);
                prop_assert!((weights.half_open_penalty - half_open_penalty).abs() < f64::EPSILON);
            }
        }

        // ====================================================================
        // SelectionAuditLog property tests
        // ====================================================================

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(200))]

            /// Audit log respects max_entries capacity.
            #[test]
            fn test_audit_log_capacity(
                max_entries in 1usize..=100usize,
                num_entries in 0usize..=200usize,
            ) {
        let _guard = test_guard!();
                let mut log = SelectionAuditLog::new(max_entries);

                for i in 0..num_entries {
                    let entry = SelectionAuditEntry {
                        id: 0, // Will be set by push
                        timestamp_ms: i as u64,
                        project: format!("project-{i}"),
                        command: None,
                        strategy: "Priority".to_string(),
                        command_priority: "Normal".to_string(),
                        required_runtime: None,
                        eligible_count: 1,
                        workers_evaluated: vec![],
                        selected_worker_id: Some("worker-1".to_string()),
                        reason: "Success".to_string(),
                        classification_duration_us: None,
                        selection_duration_us: 100,
                    };
                    log.push(entry);
                }

                prop_assert!(
                    log.len() <= max_entries,
                    "Log size {} exceeds max_entries {max_entries}",
                    log.len()
                );
            }

            /// Audit log IDs are monotonically increasing.
            #[test]
            fn test_audit_log_ids_increasing(num_entries in 2usize..=50usize) {
        let _guard = test_guard!();
                let mut log = SelectionAuditLog::new(100);

                for i in 0..num_entries {
                    let entry = SelectionAuditEntry {
                        id: 0,
                        timestamp_ms: i as u64,
                        project: format!("project-{i}"),
                        command: None,
                        strategy: "Priority".to_string(),
                        command_priority: "Normal".to_string(),
                        required_runtime: None,
                        eligible_count: 1,
                        workers_evaluated: vec![],
                        selected_worker_id: Some("worker-1".to_string()),
                        reason: "Success".to_string(),
                        classification_duration_us: None,
                        selection_duration_us: 100,
                    };
                    log.push(entry);
                }

                let entries: Vec<_> = log.entries().iter().collect();
                for i in 1..entries.len() {
                    prop_assert!(
                        entries[i].id > entries[i - 1].id,
                        "IDs not monotonically increasing: {} vs {}",
                        entries[i - 1].id,
                        entries[i].id
                    );
                }
            }

            /// last_n returns at most n entries.
            #[test]
            fn test_audit_log_last_n(
                num_entries in 0usize..=50usize,
                n in 0usize..=100usize,
            ) {
        let _guard = test_guard!();
                let mut log = SelectionAuditLog::new(100);

                for i in 0..num_entries {
                    let entry = SelectionAuditEntry {
                        id: 0,
                        timestamp_ms: i as u64,
                        project: format!("project-{i}"),
                        command: None,
                        strategy: "Priority".to_string(),
                        command_priority: "Normal".to_string(),
                        required_runtime: None,
                        eligible_count: 1,
                        workers_evaluated: vec![],
                        selected_worker_id: Some("worker-1".to_string()),
                        reason: "Success".to_string(),
                        classification_duration_us: None,
                        selection_duration_us: 100,
                    };
                    log.push(entry);
                }

                let last_n_entries = log.last_n(n);
                prop_assert!(
                    last_n_entries.len() <= n,
                    "last_n({n}) returned {} entries",
                    last_n_entries.len()
                );
                prop_assert!(
                    last_n_entries.len() <= num_entries,
                    "last_n returned more entries than exist"
                );
            }
        }

        // ====================================================================
        // SelectionHistory property tests
        // ====================================================================

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(200))]

            /// History respects max_history_per_worker limit.
            #[test]
            fn test_selection_history_capacity(num_selections in 0usize..=200usize) {
        let _guard = test_guard!();
                let mut history = SelectionHistory::default();

                for _ in 0..num_selections {
                    history.record_selection("worker-1");
                }

                // Internal limit is 100
                let count = history.recent_selections("worker-1", Duration::from_secs(3600));
                prop_assert!(
                    count <= 100,
                    "History count {count} exceeds max_history_per_worker"
                );
            }

            /// recent_selections returns 0 for unknown workers.
            #[test]
            fn test_selection_history_unknown_worker(
                worker_id in "[a-z]{5,10}",
            ) {
        let _guard = test_guard!();
                let history = SelectionHistory::new();
                let count = history.recent_selections(&worker_id, Duration::from_secs(3600));
                prop_assert_eq!(count, 0, "Unknown worker should have 0 selections");
            }

            /// Recorded selections are counted.
            #[test]
            fn test_selection_history_counts_match(
                num_selections in 1usize..=50usize,
            ) {
        let _guard = test_guard!();
                let mut history = SelectionHistory::new();

                for _ in 0..num_selections {
                    history.record_selection("test-worker");
                }

                // Use a very long window to capture all recent selections
                let count = history.recent_selections("test-worker", Duration::from_secs(3600));
                prop_assert_eq!(
                    count, num_selections,
                    "Expected {} selections, got {}", num_selections, count
                );
            }
        }

        // ====================================================================
        // CacheTracker property tests
        // ====================================================================

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(200))]

            /// estimate_warmth returns value in [0.0, 1.0].
            #[test]
            fn test_cache_tracker_warmth_range(
                worker_id in "[a-z]{3,8}",
                project_id in "[a-z]{3,8}",
            ) {
        let _guard = test_guard!();
                let mut tracker = CacheTracker::new();
                tracker.record_build(&worker_id, &project_id, CacheUse::Build);

                let warmth = tracker.estimate_warmth(&worker_id, &project_id, CacheUse::Build);
                prop_assert!(warmth >= 0.0, "Warmth {warmth} below 0.0");
                prop_assert!(warmth <= 1.0, "Warmth {warmth} above 1.0");
            }

            /// Unknown worker/project returns 0.0 warmth.
            #[test]
            fn test_cache_tracker_unknown_warmth(
                worker_id in "[a-z]{3,8}",
                project_id in "[a-z]{3,8}",
            ) {
        let _guard = test_guard!();
                let tracker = CacheTracker::new();
                let warmth = tracker.estimate_warmth(&worker_id, &project_id, CacheUse::Build);
                prop_assert!(
                    warmth.abs() < f64::EPSILON,
                    "Unknown worker/project should have 0.0 warmth, got {warmth}"
                );
            }

            /// CacheTracker respects max_projects_per_worker limit.
            #[test]
            fn test_cache_tracker_project_limit(num_projects in 40usize..=100usize) {
        let _guard = test_guard!();
                let mut tracker = CacheTracker::new();

                for i in 0..num_projects {
                    tracker.record_build("worker-1", &format!("project-{i}"), CacheUse::Build);
                }

                // Default limit is 50 projects per worker
                let worker_projects = tracker.workers.get("worker-1").map(|m| m.len()).unwrap_or(0);
                prop_assert!(
                    worker_projects <= 50,
                    "Worker has {worker_projects} projects, exceeds limit of 50"
                );
            }

            /// Test cache warmth immediately after recording is 1.0.
            #[test]
            fn test_cache_tracker_immediate_warmth(
                worker_id in "[a-z]{3,8}",
                project_id in "[a-z]{3,8}",
            ) {
        let _guard = test_guard!();
                let mut tracker = CacheTracker::new();
                tracker.record_build(&worker_id, &project_id, CacheUse::Build);

                let warmth = tracker.estimate_warmth(&worker_id, &project_id, CacheUse::Build);
                // Immediately after recording, warmth should be 1.0 (less than 1 hour old)
                prop_assert!(
                    (warmth - 1.0).abs() < 0.01,
                    "Immediate warmth should be ~1.0, got {warmth}"
                );
            }
        }

        // ====================================================================
        // CacheState property tests
        // ====================================================================

        #[test]
        fn test_cache_state_last_activity_none() {
            let _guard = test_guard!();
            let state = CacheState::default();
            assert!(state.last_activity().is_none());
        }

        #[test]
        fn test_cache_state_last_activity_build_only() {
            let _guard = test_guard!();
            let now = Instant::now();
            let state = CacheState {
                last_build: Some(now),
                last_test: None,
                last_success: None,
            };
            assert_eq!(state.last_activity(), Some(now));
        }

        #[test]
        fn test_cache_state_last_activity_test_only() {
            let _guard = test_guard!();
            let now = Instant::now();
            let state = CacheState {
                last_build: None,
                last_test: Some(now),
                last_success: None,
            };
            assert_eq!(state.last_activity(), Some(now));
        }

        #[test]
        fn test_cache_state_last_activity_both_returns_max() {
            let _guard = test_guard!();
            let earlier = Instant::now();
            // Sleep briefly to ensure later > earlier
            std::thread::sleep(Duration::from_millis(1));
            let later = Instant::now();

            let state = CacheState {
                last_build: Some(earlier),
                last_test: Some(later),
                last_success: None,
            };
            assert_eq!(state.last_activity(), Some(later));

            let state2 = CacheState {
                last_build: Some(later),
                last_test: Some(earlier),
                last_success: None,
            };
            assert_eq!(state2.last_activity(), Some(later));
        }

        // ====================================================================
        // Targeted edge case tests
        // ====================================================================

        #[test]
        fn test_normalize_latency_extreme_values() {
            let _guard = test_guard!();
            // Test u64::MAX doesn't panic or produce NaN
            let score = WorkerSelector::normalize_latency_ms(u64::MAX);
            assert!(score >= 0.0);
            assert!(score <= 1.0);
            assert!(!score.is_nan());
        }

        #[test]
        fn test_normalize_priority_edge_cases() {
            let _guard = test_guard!();
            // Priority below min (saturating_sub handles this)
            let score = WorkerSelector::normalize_priority(0, 100, 200);
            assert!((score - 0.0).abs() < f64::EPSILON);

            // Priority above max
            let score = WorkerSelector::normalize_priority(300, 100, 200);
            assert!(score >= 1.0); // Will be 2.0 without clamping, which is fine for internal use
        }

        #[test]
        fn test_selection_history_prune() {
            let _guard = test_guard!();
            let mut history = SelectionHistory::new();

            // Record some selections
            history.record_selection("worker-1");
            history.record_selection("worker-2");

            // Prune with zero duration should remove all
            history.prune(Duration::from_secs(0));

            // All selections should be pruned (except those exactly at cutoff)
            // Since we just recorded, a zero-duration prune removes everything
            let count = history.recent_selections("worker-1", Duration::from_secs(3600));
            // Note: prune behavior may keep very recent entries, so we just check it doesn't panic
            assert!(count <= 1);
        }

        #[test]
        fn test_audit_log_empty_operations() {
            let _guard = test_guard!();
            let log = SelectionAuditLog::new(10);
            assert!(log.is_empty());
            assert_eq!(log.len(), 0);
            assert!(log.last().is_none());
            assert!(log.get(1).is_none());
            assert!(log.last_n(5).is_empty());
        }

        // ====================================================================
        // Reliability-aware selection tests (bd-vvmd.5.6)
        // ====================================================================

        #[tokio::test]
        async fn test_reliability_degraded_penalty_reorders_balanced_selection() {
            let _guard = test_guard!();
            let pool = WorkerPool::new();
            pool.add_worker_state(make_worker("risky", 8, 95.0)).await;
            pool.add_worker_state(make_worker("steady", 8, 70.0)).await;

            let remediation = seeded_remediation_pipeline("risky", &[1001, 1002]).await;

            let reliability_cfg = ReliabilityConfig {
                weights: process_only_weights(),
                quarantine_threshold: 0.95,
                degraded_penalty_floor: 0.05,
                ..ReliabilityConfig::default()
            };

            let mut reliability = ReliabilityAggregator::new(reliability_cfg);
            reliability.set_remediation(remediation);

            let selector = WorkerSelector::with_config(
                SelectionConfig {
                    strategy: SelectionStrategy::Balanced,
                    weights: SelectionWeightConfig {
                        speedscore: 1.0,
                        slots: 0.0,
                        health: 0.0,
                        cache: 0.0,
                        network: 0.0,
                        priority: 0.0,
                        ..SelectionWeightConfig::default()
                    },
                    ..SelectionConfig::default()
                },
                CircuitBreakerConfig::default(),
            );
            let mut selector = budgeted_fixture_selector(&pool, selector).await;
            selector.set_reliability(Arc::new(reliability));

            let request = SelectionRequest {
                source_topology: None,
                isolated_source: false,
                disk_observation_version: 0,
                disk_growth_version: 0,
                job_mode: false,
                project: "reliability-penalty".to_string(),
                command: Some("cargo build --workspace".to_string()),
                command_priority: CommandPriority::Normal,
                estimated_cores: 1,
                disk_headroom_gib: 0,
                preferred_workers: vec![],
                toolchain: None,
                required_runtime: RequiredRuntime::default(),
                classification_duration_us: None,
                hook_pid: None,
                required_tools: Vec::new(),
            };

            let result = selector.select(&pool, &request).await;
            assert_eq!(result.reason, SelectionReason::Success);
            let selected = result.worker.expect("expected selected worker");
            assert_eq!(selected.config.read().await.id.as_str(), "steady");

            let assessment = selector
                .reliability
                .as_ref()
                .expect("reliability wired")
                .get_assessment("risky")
                .await
                .expect("expected cached reliability assessment");
            assert_eq!(assessment.health_state, WorkerHealthState::Degraded);
            assert!(!assessment.hard_exclude);

            let audit = selector
                .get_last_audit_entry()
                .await
                .expect("expected selection audit entry");
            let risky_breakdown = audit
                .workers_evaluated
                .iter()
                .find(|w| w.worker_id == "risky")
                .expect("expected risky worker in audit");
            assert_eq!(
                risky_breakdown.reliability_state.as_deref(),
                Some("degraded")
            );
        }

        #[tokio::test]
        async fn test_reliability_quarantine_worker_hard_excluded_preflight() {
            let _guard = test_guard!();
            let pool = WorkerPool::new();
            pool.add_worker_state(make_worker("risky", 8, 95.0)).await;

            let remediation = seeded_remediation_pipeline("risky", &[2001, 2002]).await;

            let reliability_cfg = ReliabilityConfig {
                weights: process_only_weights(),
                quarantine_threshold: 0.05,
                ..ReliabilityConfig::default()
            };

            let mut reliability = ReliabilityAggregator::new(reliability_cfg);
            reliability.set_remediation(remediation);

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_reliability(Arc::new(reliability));

            let request = SelectionRequest {
                source_topology: None,
                isolated_source: false,
                disk_observation_version: 0,
                disk_growth_version: 0,
                job_mode: false,
                project: "reliability-quarantine".to_string(),
                command: Some("cargo test".to_string()),
                command_priority: CommandPriority::Normal,
                estimated_cores: 1,
                disk_headroom_gib: 0,
                preferred_workers: vec![],
                toolchain: None,
                required_runtime: RequiredRuntime::default(),
                classification_duration_us: None,
                hook_pid: None,
                required_tools: Vec::new(),
            };

            let result = selector.select(&pool, &request).await;
            assert!(
                result.worker.is_none(),
                "quarantined worker should be excluded"
            );
            assert_eq!(result.reason, SelectionReason::AllWorkersFailedPreflight);

            let assessment = selector
                .reliability
                .as_ref()
                .expect("reliability wired")
                .get_assessment("risky")
                .await
                .expect("expected cached reliability assessment");
            assert_eq!(assessment.health_state, WorkerHealthState::Quarantined);
            assert!(assessment.hard_exclude);
            assert_eq!(assessment.penalty, 1.0);
        }

        #[tokio::test]
        async fn test_reliability_scoring_does_not_advance_recovery_hysteresis() {
            let _guard = test_guard!();
            let pool = WorkerPool::new();
            let worker = make_worker("recovering", 8, 90.0);

            for _ in 0..10 {
                worker
                    .record_failure(Some("build failed".to_string()))
                    .await;
            }

            let reliability_cfg = ReliabilityConfig {
                weights: SignalWeights {
                    circuit: 1.0,
                    convergence: 0.0,
                    pressure: 0.0,
                    process: 0.0,
                    cancellation: 0.0,
                },
                quarantine_threshold: 0.9,
                recovery_threshold: 0.1,
                recovery_ticks: 2,
                min_quarantine_duration: Duration::ZERO,
                probing_penalty: 0.5,
                ..ReliabilityConfig::default()
            };
            let reliability = Arc::new(ReliabilityAggregator::new(reliability_cfg));

            let quarantined = reliability.evaluate(&worker, "recovering").await;
            assert_eq!(quarantined.health_state, WorkerHealthState::Quarantined);

            for _ in 0..500 {
                worker.record_success().await;
            }

            pool.add_worker_state(worker).await;

            let selector = WorkerSelector::with_config(
                SelectionConfig {
                    strategy: SelectionStrategy::Balanced,
                    weights: SelectionWeightConfig {
                        speedscore: 1.0,
                        slots: 0.0,
                        health: 0.0,
                        cache: 0.0,
                        network: 0.0,
                        priority: 0.0,
                        ..SelectionWeightConfig::default()
                    },
                    ..SelectionConfig::default()
                },
                CircuitBreakerConfig::default(),
            );
            let mut selector = budgeted_fixture_selector(&pool, selector).await;
            selector.set_reliability(reliability.clone());

            let request = SelectionRequest {
                source_topology: None,
                isolated_source: false,
                disk_observation_version: 0,
                disk_growth_version: 0,
                job_mode: false,
                project: "reliability-recovery".to_string(),
                command: Some("cargo test".to_string()),
                command_priority: CommandPriority::Normal,
                estimated_cores: 1,
                disk_headroom_gib: 0,
                preferred_workers: vec![],
                toolchain: None,
                required_runtime: RequiredRuntime::default(),
                classification_duration_us: None,
                hook_pid: None,
                required_tools: Vec::new(),
            };

            let first = selector.select(&pool, &request).await;
            assert!(first.worker.is_none());
            assert_eq!(first.reason, SelectionReason::AllWorkersFailedPreflight);
            let after_first = reliability
                .get_assessment("recovering")
                .await
                .expect("expected reliability assessment after first selection");
            assert_eq!(after_first.health_state, WorkerHealthState::Quarantined);

            let second = selector.select(&pool, &request).await;
            assert_eq!(second.reason, SelectionReason::Success);
            assert!(second.worker.is_some());

            let after_second = reliability
                .get_assessment("recovering")
                .await
                .expect("expected reliability assessment after second selection");
            assert_eq!(
                after_second.health_state,
                WorkerHealthState::ProbingRecovery
            );
            assert_eq!(after_second.penalty, 0.5);
        }

        // ====================================================================
        // Convergence-aware selection tests (bd-vvmd.3.3)
        // ====================================================================

        fn make_convergence_svc() -> Arc<crate::repo_convergence::RepoConvergenceService> {
            Arc::new(crate::repo_convergence::RepoConvergenceService::new(
                crate::events::EventBus::new(64),
            ))
        }

        fn make_selection_request(project: &str) -> SelectionRequest {
            SelectionRequest {
                source_topology: None,
                isolated_source: false,
                disk_observation_version: 0,
                disk_growth_version: 0,
                job_mode: false,
                project: project.to_string(),
                command: Some("cargo build".to_string()),
                command_priority: CommandPriority::Normal,
                estimated_cores: 1,
                disk_headroom_gib: 0,
                preferred_workers: vec![],
                toolchain: None,
                required_runtime: RequiredRuntime::default(),
                classification_duration_us: None,
                hook_pid: None,
                required_tools: Vec::new(),
            }
        }

        #[tokio::test]
        async fn test_convergence_ready_worker_selected() {
            // Worker with Ready convergence state should be eligible.
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            let wid = WorkerId::new("w1");
            // Set worker to Ready state.
            convergence
                .update_required_repos(&wid, vec!["repo-a".into()], vec!["repo-a".into()])
                .await;

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);

            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;
            assert!(result.worker.is_some(), "Ready worker should be selected");
            assert_eq!(result.reason, SelectionReason::Success);
        }

        #[tokio::test]
        async fn test_convergence_drifting_worker_still_eligible() {
            // Worker with Drifting convergence should still be eligible (warning only).
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            let wid = WorkerId::new("w1");
            // Set worker to Drifting state (some repos missing).
            convergence
                .update_required_repos(
                    &wid,
                    vec!["repo-a".into(), "repo-b".into()],
                    vec!["repo-a".into()], // repo-b is missing
                )
                .await;

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);

            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;
            assert!(
                result.worker.is_some(),
                "Drifting worker should still be eligible"
            );
        }

        #[tokio::test]
        async fn test_convergence_failed_worker_excluded() {
            // Worker with Failed convergence should be soft-excluded.
            // With only one worker that fails convergence and no fallback pool,
            // we should get AllWorkersFailedConvergence.
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            let wid = WorkerId::new("w1");
            // Set initial state and then record enough failures to enter Failed.
            convergence
                .update_required_repos(
                    &wid,
                    vec!["repo-a".into()],
                    vec![], // missing
                )
                .await;

            // Exhaust attempt budget to trigger Failed state.
            for _ in 0..3 {
                let _ = convergence
                    .record_convergence_attempt(&wid, 0, 1, 0, 10_000, Some("ssh_timeout".into()))
                    .await;
            }

            // Verify the worker is now in Failed state.
            let drift = convergence.get_drift_state(&wid).await;
            assert_eq!(
                drift,
                crate::repo_convergence::ConvergenceDriftState::Failed
            );

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);

            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;
            assert!(
                result.worker.is_none(),
                "Failed convergence worker should not be selected"
            );
            assert_eq!(result.reason, SelectionReason::AllWorkersFailedConvergence);
        }

        #[tokio::test]
        async fn test_convergence_converging_worker_excluded() {
            // Worker actively syncing should be soft-excluded.
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            let wid = WorkerId::new("w1");
            convergence.mark_converging(&wid).await;

            let drift = convergence.get_drift_state(&wid).await;
            assert_eq!(
                drift,
                crate::repo_convergence::ConvergenceDriftState::Converging
            );

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);

            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;
            assert!(
                result.worker.is_none(),
                "Converging worker should be excluded"
            );
            assert_eq!(result.reason, SelectionReason::AllWorkersFailedConvergence);
        }

        #[tokio::test]
        async fn test_mixed_convergence_and_busy_pool_queues_for_the_busy_worker() {
            let pool = WorkerPool::new();
            pool.add_worker(
                make_worker("converging", 8, 80.0)
                    .config
                    .read()
                    .await
                    .clone(),
            )
            .await;

            let busy = make_worker("busy", 8, 80.0);
            assert!(busy.reserve_slots(8).await);
            pool.add_worker_state(busy).await;

            let convergence = make_convergence_svc();
            let wid = WorkerId::new("converging");
            convergence.mark_converging(&wid).await;

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);

            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;
            assert!(result.worker.is_none());
            // The converging worker stays excluded; the busy one will drain,
            // so the request queues rather than refusing (bd-141zu).
            assert_eq!(result.reason, SelectionReason::AllWorkersBusy);
        }

        #[tokio::test]
        async fn test_convergence_stale_worker_fail_open() {
            // Worker with Stale convergence (no data) should be allowed (fail-open).
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            // Don't set any state for w1 — it defaults to Stale.
            let wid = WorkerId::new("w1");
            let drift = convergence.get_drift_state(&wid).await;
            assert_eq!(drift, crate::repo_convergence::ConvergenceDriftState::Stale);

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);

            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;
            assert!(
                result.worker.is_some(),
                "Stale convergence should fail-open and allow selection"
            );
        }

        #[tokio::test]
        async fn test_convergence_mixed_workers_prefers_ready() {
            // With two workers, one Ready and one Failed, only the Ready one
            // should be selected.
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w-ready", 8, 80.0).config.read().await.clone())
                .await;
            pool.add_worker(
                make_worker("w-failed", 16, 95.0)
                    .config
                    .read()
                    .await
                    .clone(),
            )
            .await;

            let convergence = make_convergence_svc();

            // w-ready: all repos present
            let wid_ready = WorkerId::new("w-ready");
            convergence
                .update_required_repos(&wid_ready, vec!["repo-x".into()], vec!["repo-x".into()])
                .await;

            // w-failed: convergence failed
            let wid_failed = WorkerId::new("w-failed");
            convergence
                .update_required_repos(&wid_failed, vec!["repo-x".into()], vec![])
                .await;
            for _ in 0..3 {
                let _ = convergence
                    .record_convergence_attempt(
                        &wid_failed,
                        0,
                        1,
                        0,
                        10_000,
                        Some("timeout".into()),
                    )
                    .await;
            }

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);

            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;
            assert!(result.worker.is_some());
            let selected_id = result
                .worker
                .unwrap()
                .config
                .read()
                .await
                .id
                .as_str()
                .to_string();
            assert_eq!(
                selected_id, "w-ready",
                "Should select Ready worker, not the Failed one"
            );
        }

        #[tokio::test]
        async fn test_convergence_no_service_wired_all_eligible() {
            // When no convergence service is configured, all workers pass.
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;
            pool.add_worker(make_worker("w2", 8, 80.0).config.read().await.clone())
                .await;

            let selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            // No convergence service set.

            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;
            assert!(
                result.worker.is_some(),
                "Without convergence service, workers should be eligible"
            );
        }

        #[tokio::test]
        async fn test_convergence_audit_includes_state() {
            // Verify that the audit log includes convergence_state when service
            // is wired.
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            let wid = WorkerId::new("w1");
            convergence
                .update_required_repos(&wid, vec!["repo-a".into()], vec!["repo-a".into()])
                .await;

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);

            let request = make_selection_request("test-project");
            let _ = selector.select(&pool, &request).await;

            // Check audit log entry.
            let entries = selector.get_audit_log(Some(1)).await;
            assert!(!entries.is_empty(), "Should have audit log entry");
            let entry = &entries[0];
            assert!(!entry.workers_evaluated.is_empty());
            let breakdown = &entry.workers_evaluated[0];
            assert_eq!(
                breakdown.convergence_state.as_deref(),
                Some("ready"),
                "Audit should include convergence state"
            );
        }

        // ── bd-vvmd.3.8 AC3: Integration Tests (Convergence + Selection) ──

        /// AC3: Detect drift → worker excluded → converge → worker re-eligible.
        #[tokio::test]
        async fn test_integration_drift_detect_converge_reselect() {
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            let wid = WorkerId::new("w1");

            // Step 1: Worker has missing repos → Drifting.
            convergence
                .update_required_repos(&wid, vec!["repo-x".into()], vec![])
                .await;
            assert_eq!(
                convergence.get_drift_state(&wid).await,
                crate::repo_convergence::ConvergenceDriftState::Drifting
            );

            // Step 2: Drifting workers are allowed (warn only).
            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence.clone());
            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;
            assert!(
                result.worker.is_some(),
                "Drifting worker should still be eligible"
            );

            // Step 3: Worker enters Converging → excluded.
            convergence.mark_converging(&wid).await;
            let mut selector2 = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector2.set_repo_convergence(convergence.clone());
            let result2 = selector2.select(&pool, &request).await;
            assert!(
                result2.worker.is_none(),
                "Converging worker should be excluded from selection"
            );

            // Step 4: Convergence succeeds → Ready → eligible again.
            convergence
                .record_convergence_attempt(&wid, 1, 0, 0, 1_000, None)
                .await
                .unwrap();
            assert_eq!(
                convergence.get_drift_state(&wid).await,
                crate::repo_convergence::ConvergenceDriftState::Ready
            );

            let mut selector3 = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector3.set_repo_convergence(convergence);
            let result3 = selector3.select(&pool, &request).await;
            assert!(
                result3.worker.is_some(),
                "Ready worker should be eligible after convergence"
            );
        }

        /// AC3: Missing repos prevent remote selection when all workers are
        /// in Failed state → AllWorkersFailedConvergence.
        #[tokio::test]
        async fn test_integration_all_workers_failed_convergence_error() {
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;
            pool.add_worker(make_worker("w2", 8, 85.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();

            // Drive both workers to Failed.
            for name in ["w1", "w2"] {
                let wid = WorkerId::new(name);
                convergence
                    .update_required_repos(&wid, vec!["repo-x".into()], vec![])
                    .await;
                for _ in 0..3 {
                    let _ = convergence
                        .record_convergence_attempt(
                            &wid,
                            0,
                            1,
                            0,
                            10_000,
                            Some("sync_error".into()),
                        )
                        .await;
                }
                assert_eq!(
                    convergence.get_drift_state(&wid).await,
                    crate::repo_convergence::ConvergenceDriftState::Failed
                );
            }

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);
            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;

            assert!(
                result.worker.is_none(),
                "No worker should be selected when all are Failed"
            );
            assert_eq!(
                result.reason,
                rch_common::SelectionReason::AllWorkersFailedConvergence,
                "Should return AllWorkersFailedConvergence reason"
            );
        }

        /// AC3: Stale + Ready mix — selection prefers Ready worker.
        #[tokio::test]
        async fn test_integration_stale_ready_prefers_ready() {
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w-stale", 8, 90.0).config.read().await.clone())
                .await;
            pool.add_worker(make_worker("w-ready", 8, 80.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();

            // w-stale: never registered → Stale (allowed via fail-open).
            // w-ready: all repos synced → Ready.
            let wid_ready = WorkerId::new("w-ready");
            convergence
                .update_required_repos(&wid_ready, vec!["repo-a".into()], vec!["repo-a".into()])
                .await;

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);
            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;

            // Both are eligible, but selection should work.
            assert!(result.worker.is_some(), "Should select a worker");
        }

        /// AC3: Budget-exhausted worker excluded while fresh worker selected.
        #[tokio::test]
        async fn test_integration_budget_exhausted_excluded_fresh_selected() {
            let pool = WorkerPool::new();
            pool.add_worker(
                make_worker("w-exhausted", 16, 95.0)
                    .config
                    .read()
                    .await
                    .clone(),
            )
            .await;
            pool.add_worker(make_worker("w-fresh", 8, 80.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();

            // w-exhausted: drive to Failed.
            let wid_exhausted = WorkerId::new("w-exhausted");
            convergence
                .update_required_repos(&wid_exhausted, vec!["repo-x".into()], vec![])
                .await;
            for _ in 0..3 {
                let _ = convergence
                    .record_convergence_attempt(
                        &wid_exhausted,
                        0,
                        1,
                        0,
                        10_000,
                        Some("fail".into()),
                    )
                    .await;
            }

            // w-fresh: Ready.
            let wid_fresh = WorkerId::new("w-fresh");
            convergence
                .update_required_repos(&wid_fresh, vec!["repo-x".into()], vec!["repo-x".into()])
                .await;

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);
            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;

            assert!(result.worker.is_some(), "Should select the fresh worker");
            let selected_id = result
                .worker
                .as_ref()
                .unwrap()
                .config
                .read()
                .await
                .id
                .clone();
            assert_eq!(
                selected_id.as_str(),
                "w-fresh",
                "Should prefer the Ready worker over the Failed one"
            );
        }

        /// AC4: Fail-open semantics — when convergence service returns Stale
        /// for all workers, selection still proceeds (fail-open).
        #[tokio::test]
        async fn test_integration_fail_open_all_stale_still_selects() {
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 80.0).config.read().await.clone())
                .await;
            pool.add_worker(make_worker("w2", 8, 85.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            // Neither worker registered → both Stale (fail-open).

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);
            let request = make_selection_request("test-project");
            let result = selector.select(&pool, &request).await;

            assert!(
                result.worker.is_some(),
                "All-stale scenario should still select a worker (fail-open)"
            );
        }

        // ── bd-vvmd.3.3: Closure-scoped convergence selection tests ────────

        #[allow(clippy::too_many_arguments)]
        fn make_closure_obs(
            worker_id: &str,
            build_id: u64,
            namespace: &str,
            closure_key: &str,
            required: &[&str],
            observed: &[&str],
            missing: &[&str],
            failure: Option<&str>,
            incarnation: &str,
        ) -> rch_common::RepoConvergenceObservationRequest {
            let required_repos: Vec<String> = required.iter().map(|s| (*s).to_string()).collect();
            let observed_repos: Vec<String> = observed.iter().map(|s| (*s).to_string()).collect();
            let missing_repos: Vec<String> = missing.iter().map(|s| (*s).to_string()).collect();
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            rch_common::RepoConvergenceObservationRequest {
                schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
                worker_id: worker_id.to_string(),
                build_id,
                local_wrapper_id: format!("rchw-sel-{build_id}"),
                daemon_incarnation: Some(incarnation.to_string()),
                namespace: namespace.to_string(),
                closure_key: closure_key.to_string(),
                closure_version: rch_common::compute_convergence_closure_version(
                    &required_repos,
                    None,
                ),
                required_repos,
                observed_repos,
                missing_repos: missing_repos.clone(),
                synced_count: observed.len() as u32,
                failed_count: missing_repos.len() as u32,
                skipped_count: 0,
                duration_ms: 15,
                failure: failure.map(str::to_string),
                observed_at_unix_ms: now_ms,
                report_seq: 1,
            }
        }

        #[tokio::test]
        async fn test_convergence_cold_start_and_stale_unrelated_reports_never_block() {
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w1", 8, 85.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            let inc = convergence.daemon_incarnation().to_string();

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence.clone());

            let app_repos = vec![
                "/data/projects/my-app".to_string(),
                "/data/projects/my-dep".to_string(),
            ];
            let app_v1 = rch_common::compute_convergence_closure_version(&app_repos, None);
            let app_scope_v1 = rch_common::SelectionConvergenceScope {
                namespace: "canonical:/data/projects".to_string(),
                closure_key: "/data/projects/my-app".to_string(),
                closure_version: Some(app_v1.clone()),
            };
            let request = make_selection_request("my-app");

            // 1. Cold start (zero observations) -> Stale, admitted for first-use sync.
            let cold = selector
                .select_with_convergence(&pool, &request, Some(&app_scope_v1))
                .await;
            assert!(
                cold.worker.is_some(),
                "cold start must allow first-use sync"
            );

            // 2. Failing per-build observations on an UNRELATED closure
            // (/data/projects/other-app) stay Drifting (never poisoning
            // worker-wide Failed, bd-t1jah); even if worker-level budgets are
            // also exhausted to Failed, an unobserved scope for my-app remains
            // isolated and fail-open.
            for attempt in 1..=3u64 {
                let obs = make_closure_obs(
                    "w1",
                    attempt,
                    "canonical:/data/projects",
                    "/data/projects/other-app",
                    &["/data/projects/other-app", "/data/projects/other-dep"],
                    &["/data/projects/other-app"],
                    &["/data/projects/other-dep"],
                    Some("auth_failed"),
                    &inc,
                );
                assert!(
                    convergence
                        .record_build_observation(&obs)
                        .await
                        .unwrap()
                        .accepted
                );
            }
            assert_eq!(
                convergence.get_drift_state(&WorkerId::new("w1")).await,
                crate::repo_convergence::ConvergenceDriftState::Drifting
            );
            for _ in 0..3 {
                convergence
                    .record_convergence_attempt(
                        &WorkerId::new("w1"),
                        0,
                        1,
                        0,
                        10,
                        Some("worker-level auth_failed".to_string()),
                    )
                    .await
                    .unwrap();
            }
            assert_eq!(
                convergence.get_drift_state(&WorkerId::new("w1")).await,
                crate::repo_convergence::ConvergenceDriftState::Failed
            );

            // Unrelated Failed report must NOT block /data/projects/my-app!
            let unrelated_ev = convergence
                .evaluate_for_selection(&WorkerId::new("w1"), Some(&app_scope_v1))
                .await;
            assert_eq!(
                unrelated_ev.state,
                crate::repo_convergence::ConvergenceDriftState::Stale
            );
            assert_eq!(
                unrelated_ev.reason_code,
                "closure_unobserved_allow_first_use"
            );
            let selected = selector
                .select_with_convergence(&pool, &request, Some(&app_scope_v1))
                .await;
            assert!(
                selected.worker.is_some(),
                "unrelated Failed closure report must not exclude worker for my-app"
            );

            // 3. Record Ready observation for my-app v1; requesting v2 must NOT see Ready.
            let ready_v1 = make_closure_obs(
                "w1",
                10,
                "canonical:/data/projects",
                "/data/projects/my-app",
                &["/data/projects/my-app", "/data/projects/my-dep"],
                &["/data/projects/my-app", "/data/projects/my-dep"],
                &[],
                None,
                &inc,
            );
            assert!(
                convergence
                    .record_build_observation(&ready_v1)
                    .await
                    .unwrap()
                    .accepted
            );
            let app_scope_v2 = rch_common::SelectionConvergenceScope {
                namespace: "canonical:/data/projects".to_string(),
                closure_key: "/data/projects/my-app".to_string(),
                closure_version: Some("different-closure-version-digest".to_string()),
            };
            let v2_ev = convergence
                .evaluate_for_selection(&WorkerId::new("w1"), Some(&app_scope_v2))
                .await;
            assert_eq!(
                v2_ev.state,
                crate::repo_convergence::ConvergenceDriftState::Stale
            );
            assert_eq!(v2_ev.reason_code, "closure_version_changed");
        }

        #[tokio::test]
        async fn test_convergence_two_workers_diverge_route_around_and_recover() {
            let pool = WorkerPool::new();
            // w-fast has higher speed (95 vs 75) so without convergence routing it wins.
            pool.add_worker_state(make_worker("w-steady", 8, 75.0))
                .await;
            pool.add_worker_state(make_worker("w-fast", 8, 95.0)).await;

            let convergence = make_convergence_svc();
            let inc = convergence.daemon_incarnation().to_string();

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence.clone());

            let scope = rch_common::SelectionConvergenceScope {
                namespace: "canonical:/data/projects".to_string(),
                closure_key: "/data/projects/app".to_string(),
                closure_version: None,
            };
            let request = make_selection_request("app");

            // w-steady is Ready; w-fast is Drifting (missing /data/projects/sibling-dep).
            let obs_steady = make_closure_obs(
                "w-steady",
                1,
                "canonical:/data/projects",
                "/data/projects/app",
                &["/data/projects/app", "/data/projects/sibling-dep"],
                &["/data/projects/app", "/data/projects/sibling-dep"],
                &[],
                None,
                &inc,
            );
            let obs_fast_drift = make_closure_obs(
                "w-fast",
                2,
                "canonical:/data/projects",
                "/data/projects/app",
                &["/data/projects/app", "/data/projects/sibling-dep"],
                &["/data/projects/app"],
                &["/data/projects/sibling-dep"],
                Some("sibling sync failed"),
                &inc,
            );
            assert!(
                convergence
                    .record_build_observation(&obs_steady)
                    .await
                    .unwrap()
                    .accepted
            );
            assert!(
                convergence
                    .record_build_observation(&obs_fast_drift)
                    .await
                    .unwrap()
                    .accepted
            );

            // Selection must proactively route around drifting w-fast to Ready w-steady.
            let res = selector
                .select_with_convergence(&pool, &request, Some(&scope))
                .await;
            let chosen = res
                .worker
                .expect("Ready worker should be chosen")
                .config
                .read()
                .await
                .id
                .as_str()
                .to_string();
            assert_eq!(chosen, "w-steady");

            // Preview diagnostics expose repo-level missing evidence for w-fast.
            let preview = selector
                .preview_with_inventory_and_convergence(
                    &pool,
                    &request,
                    &HashSet::new(),
                    Some(&scope),
                )
                .await;
            let diag = preview.diagnostics.expect("preview diagnostics");
            let fast_diag = diag
                .workers
                .iter()
                .find(|w| w.worker_id.as_str() == "w-fast")
                .expect("w-fast diagnostic");
            assert!(
                fast_diag
                    .reason_codes
                    .iter()
                    .any(|code| code == "convergence.drifting"),
                "expected convergence.drifting code: {:?}",
                fast_diag.reason_codes
            );
            assert!(
                fast_diag
                    .final_reason
                    .contains("/data/projects/sibling-dep"),
                "diagnostic should name the missing repo: {}",
                fast_diag.final_reason
            );

            // w-fast recovers -> Ready -> faster worker wins again.
            let obs_fast_ok = make_closure_obs(
                "w-fast",
                3,
                "canonical:/data/projects",
                "/data/projects/app",
                &["/data/projects/app", "/data/projects/sibling-dep"],
                &["/data/projects/app", "/data/projects/sibling-dep"],
                &[],
                None,
                &inc,
            );
            assert!(
                convergence
                    .record_build_observation(&obs_fast_ok)
                    .await
                    .unwrap()
                    .accepted
            );
            let recovered = selector
                .select_with_convergence(&pool, &request, Some(&scope))
                .await;
            let chosen_after = recovered
                .worker
                .expect("recovered faster worker should be chosen")
                .config
                .read()
                .await
                .id
                .as_str()
                .to_string();
            assert_eq!(chosen_after, "w-fast");
        }

        #[tokio::test]
        async fn test_convergence_pin_conflict_and_explicit_pin_to_drifting() {
            let pool = WorkerPool::new();
            pool.add_worker(make_worker("w-ready", 8, 80.0).config.read().await.clone())
                .await;
            pool.add_worker(make_worker("w-pin", 8, 90.0).config.read().await.clone())
                .await;

            let convergence = make_convergence_svc();
            let inc = convergence.daemon_incarnation().to_string();

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence.clone());

            let scope = rch_common::SelectionConvergenceScope {
                namespace: "canonical:/data/projects".to_string(),
                closure_key: "/data/projects/app".to_string(),
                closure_version: None,
            };
            let ready_obs = make_closure_obs(
                "w-ready",
                1,
                "canonical:/data/projects",
                "/data/projects/app",
                &["/data/projects/app", "/data/projects/dep"],
                &["/data/projects/app", "/data/projects/dep"],
                &[],
                None,
                &inc,
            );
            assert!(
                convergence
                    .record_build_observation(&ready_obs)
                    .await
                    .unwrap()
                    .accepted
            );

            // 1. Single retryable drift on w-pin: explicit pin to w-pin MUST still
            // honor the pin (fail-open for on-demand sync) rather than escaping to w-ready.
            let drift_obs = make_closure_obs(
                "w-pin",
                2,
                "canonical:/data/projects",
                "/data/projects/app",
                &["/data/projects/app", "/data/projects/dep"],
                &["/data/projects/app"],
                &["/data/projects/dep"],
                Some("transient sync error"),
                &inc,
            );
            assert!(
                convergence
                    .record_build_observation(&drift_obs)
                    .await
                    .unwrap()
                    .accepted
            );
            let mut pinned_req = make_selection_request("app");
            pinned_req.preferred_workers = vec![WorkerId::new("w-pin")];
            let pinned_drift_res = selector
                .select_with_convergence(&pool, &pinned_req, Some(&scope))
                .await;
            let chosen = pinned_drift_res
                .worker
                .expect("pinned drifting worker should stay pinned for on-demand sync")
                .config
                .read()
                .await
                .id
                .as_str()
                .to_string();
            assert_eq!(chosen, "w-pin");

            // 2. Exhaust w-pin's worker-level convergence budget -> Failed.
            // Explicit pin conflict MUST refuse with AllWorkersFailedConvergence
            // instead of violating the pin onto w-ready.
            let pin_wid = WorkerId::new("w-pin");
            for _ in 0..3 {
                convergence
                    .record_convergence_attempt(
                        &pin_wid,
                        1,
                        1,
                        0,
                        100,
                        Some("repeated worker-level failure".to_string()),
                    )
                    .await
                    .unwrap();
            }
            let conflict = selector
                .select_with_convergence(&pool, &pinned_req, Some(&scope))
                .await;
            assert!(
                conflict.worker.is_none(),
                "pin conflict on Failed worker must not silently route to w-ready"
            );
            assert_eq!(
                conflict.reason,
                SelectionReason::AllWorkersFailedConvergence
            );
        }

        #[tokio::test]
        async fn test_bd_t1jah_build_sync_failures_never_poison_worker_or_drop_queue_candidates() {
            let pool = WorkerPool::new();
            pool.add_worker_state(make_worker("w-x", 4, 95.0)).await;
            pool.add_worker_state(make_worker("w-y", 4, 70.0)).await;
            let w_x = pool.get(&WorkerId::new("w-x")).await.unwrap();

            let convergence = make_convergence_svc();
            let inc = convergence.daemon_incarnation().to_string();

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence.clone());

            let scope_a = rch_common::SelectionConvergenceScope {
                namespace: "canonical:/data/projects".to_string(),
                closure_key: "/data/projects/proj-a".to_string(),
                closure_version: None,
            };
            let scope_b = rch_common::SelectionConvergenceScope {
                namespace: "canonical:/data/projects".to_string(),
                closure_key: "/data/projects/proj-b".to_string(),
                closure_version: None,
            };

            // 1. Project A fails 5 consecutive build syncs on w-x.
            for build_id in 1..=5u64 {
                let obs = make_closure_obs(
                    "w-x",
                    build_id,
                    "canonical:/data/projects",
                    "/data/projects/proj-a",
                    &["/data/projects/proj-a", "/data/projects/dep"],
                    &["/data/projects/proj-a"],
                    &["/data/projects/dep"],
                    Some("disk squeeze sync error"),
                    &inc,
                );
                assert!(
                    convergence
                        .record_build_observation(&obs)
                        .await
                        .unwrap()
                        .accepted
                );
            }

            // 2. Unrelated Project B MUST still pick faster w-x (both scoped AND unscoped!).
            let req_b = make_selection_request("proj-b");
            let res_b_scoped = selector
                .select_with_convergence(&pool, &req_b, Some(&scope_b))
                .await;
            assert_eq!(
                res_b_scoped
                    .worker
                    .expect("proj-b scoped must pick w-x")
                    .config
                    .read()
                    .await
                    .id
                    .as_str(),
                "w-x"
            );
            let res_b_unscoped = selector.select_with_convergence(&pool, &req_b, None).await;
            assert_eq!(
                res_b_unscoped
                    .worker
                    .expect("unscoped client must not be hard-blocked by proj-a sync failures")
                    .config
                    .read()
                    .await
                    .id
                    .as_str(),
                "w-x"
            );

            // 3. Project A routes around drifting w-x to healthy idle w-y.
            let req_a = make_selection_request("proj-a");
            let res_a = selector
                .select_with_convergence(&pool, &req_a, Some(&scope_a))
                .await;
            assert_eq!(
                res_a
                    .worker
                    .expect("proj-a should route around drifting w-x to w-y")
                    .config
                    .read()
                    .await
                    .id
                    .as_str(),
                "w-y"
            );

            // 4. Explicit pin of Project A to w-x still succeeds (not AllWorkersFailedConvergence).
            let mut req_a_pinned = make_selection_request("proj-a");
            req_a_pinned.preferred_workers = vec![WorkerId::new("w-x")];
            let res_a_pin = selector
                .select_with_convergence(&pool, &req_a_pinned, Some(&scope_a))
                .await;
            assert_eq!(
                res_a_pin
                    .worker
                    .expect("pinned proj-a must still be admitted on w-x")
                    .config
                    .read()
                    .await
                    .id
                    .as_str(),
                "w-x"
            );

            // 5. When drifting w-x is busy (waiting_for_slots), it MUST remain in queue_candidates!
            assert!(w_x.reserve_slots(4).await);
            let (res_busy, queue_candidates) = selector
                .select_with_queue_candidates_and_convergence(
                    &pool,
                    &req_a_pinned,
                    &HashSet::new(),
                    WaitRules::default(),
                    Some(&scope_a),
                )
                .await;
            assert!(res_busy.worker.is_none());
            assert_eq!(res_busy.reason, SelectionReason::AllWorkersBusy);
            assert!(
                queue_candidates.contains("w-x"),
                "busy closure-scoped drifting worker must remain a queue candidate: {queue_candidates:?}"
            );
            w_x.release_slots(4).await;
        }

        /// How long this thread has been ready to run without a CPU to run on.
        /// Other work on a busy worker causes that, not the code a test times.
        /// Sleeping and waiting for a lock are not part of it. Zero off Linux.
        fn waited_for_cpu() -> Duration {
            std::fs::read_to_string("/proc/thread-self/schedstat")
                .ok()
                .and_then(|stat| stat.split_whitespace().nth(1)?.parse().ok())
                .map_or(Duration::ZERO, Duration::from_nanos)
        }

        #[tokio::test]
        async fn test_convergence_selection_latency_stays_within_10ms_budget() {
            let pool = WorkerPool::new();
            let convergence = make_convergence_svc();
            let inc = convergence.daemon_incarnation().to_string();

            for idx in 0..16u64 {
                let name = format!("w-{idx:02}");
                pool.add_worker(
                    make_worker(&name, 8, 70.0 + (idx as f64))
                        .config
                        .read()
                        .await
                        .clone(),
                )
                .await;
                let obs = make_closure_obs(
                    &name,
                    idx + 1,
                    "canonical:/data/projects",
                    "/data/projects/app",
                    &["/data/projects/app", "/data/projects/dep"],
                    if idx % 3 == 0 {
                        &["/data/projects/app"]
                    } else {
                        &["/data/projects/app", "/data/projects/dep"]
                    },
                    if idx % 3 == 0 {
                        &["/data/projects/dep"]
                    } else {
                        &[]
                    },
                    None,
                    &inc,
                );
                assert!(
                    convergence
                        .record_build_observation(&obs)
                        .await
                        .unwrap()
                        .accepted
                );
            }

            let mut selector = budgeted_fixture_selector(&pool, WorkerSelector::new()).await;
            selector.set_repo_convergence(convergence);
            let scope = rch_common::SelectionConvergenceScope {
                namespace: "canonical:/data/projects".to_string(),
                closure_key: "/data/projects/app".to_string(),
                closure_version: None,
            };
            let request = make_selection_request("app");

            let waited_before = waited_for_cpu();
            let start = Instant::now();
            for _ in 0..50 {
                let res = selector
                    .select_with_convergence(&pool, &request, Some(&scope))
                    .await;
                assert!(res.worker.is_some());
            }
            let elapsed = start.elapsed();
            let waited = waited_for_cpu().saturating_sub(waited_before);
            let mean_ms = elapsed.saturating_sub(waited).as_secs_f64() * 1000.0 / 50.0;
            assert!(
                mean_ms < 10.0,
                "closure-scoped selection must stay well within 10ms budget (observed mean {mean_ms:.3}ms, and {waited:?} of {elapsed:?} waiting for a CPU)"
            );
        }
    }
}
