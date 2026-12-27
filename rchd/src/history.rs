//! Build history tracking.
//!
//! Maintains a ring buffer of recent builds for status reporting and analytics.

use crate::disk_pressure::{
    BuildDisk, DiskCapacityObservation, DiskHeadroomAdmission, DiskHeadroomAvailability,
    DiskHeadroomRejection,
};
use crate::headroom::{
    FootprintBook, MemoryOf, cold_job_footprint_gib, family_footprint_key, footprint_key,
    footprint_project, legacy_footprint_key, legacy_scoped_family_footprint_keys,
    package_family_footprint_key, script_family_footprint_key, unclassified_footprint_command,
    unscoped_family_footprint_key, warm_footprint_key,
};
use crate::workers::{RefusedDiskPlacement, WorkerEndpointIdentity, WorkerEndpointSnapshot};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rch_common::footprints::{FootprintReset, FootprintSnapshot, validate_selection};
use rch_common::job_identity::canonical_wrapper;
use rch_common::{
    BuildCancellationMetadata, BuildHeartbeatPhase, BuildHeartbeatRequest, BuildLocation,
    BuildRecord, BuildStats, CommandTimingBreakdown, SavedTimeStats, SelectionBlocker,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock, RwLockWriteGuard, mpsc};
use std::time::{Duration, Instant};
use tracing::{debug, warn};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableOwnership {
    version: u32,
    active: Vec<ActiveBuildState>,
    completed: Vec<TerminalOwnership>,
    #[serde(default)]
    cancelled_wrappers: HashSet<String>,
    #[serde(default)]
    next_queue_id: Option<u64>,
    /// Required in versions 2 and 3. Absence in version 1 means that the old
    /// daemon never persisted its queue, not that a newer queue may be discarded.
    #[serde(default)]
    queued: Option<VecDeque<QueuedBuildState>>,
    /// Deterministic refusals have no time expiry. Only an exact, successful
    /// read-only revalidation of this endpoint and mapping clears one.
    #[serde(default)]
    source_topology_fences: Vec<SourceTopologyFence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceTopologyFence {
    pub endpoint: WorkerEndpointIdentity,
    pub mismatch: rch_common::SourceTopologyMismatch,
    pub build_id: u64,
}

/// Validate the complete durable topology obligation set independently of
/// active ownership recovery. Returns the largest originating build ID so a
/// recovered ledger cannot reuse it after terminal history has been pruned.
pub(crate) fn validate_source_topology_fences(
    fences: &[SourceTopologyFence],
) -> std::io::Result<u64> {
    if fences.len() > SOURCE_FENCE_LIMIT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "source topology refusal capacity exceeded",
        ));
    }
    let mut topology_keys = HashSet::new();
    let mut max_id = 0;
    for fence in fences {
        fence
            .mismatch
            .validate()
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        if fence.endpoint.id.as_str().is_empty()
            || fence.endpoint.host.is_empty()
            || fence.build_id == 0
            || fence.build_id >= QUEUE_ID_NAMESPACE
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid source topology fence identity",
            ));
        }
        if !topology_keys.insert((fence.endpoint.clone(), fence.mismatch.topology.clone())) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "duplicate source topology refusal identity",
            ));
        }
        max_id = max_id.max(fence.build_id);
    }
    Ok(max_id)
}

/// Cancellation and admission compete under the same ownership lock.
pub enum WrapperCancellation {
    BeforeStart,
    Active(u64),
    Completed(Box<BuildRecord>),
    NotQueued,
}

const MAX_CANCELLED_WRAPPERS: usize = 100_000;
/// Queue IDs occupy a separate numeric namespace from daemon build IDs.
const QUEUE_ID_NAMESPACE: u64 = 1 << 63;
/// Checkpoint advisory progress at this interval when the writer is available.
/// Identity and phase changes always require a durable acknowledgement.
const HEARTBEAT_PERSIST_INTERVAL: Duration = Duration::from_secs(30);
/// Terminal receipts answer a live or briefly restarted wrapper; recovery
/// reads the worker's own completion receipt. Bound them so each ownership
/// commit does not rewrite and fsync an ever-growing history.
const TERMINAL_RECEIPT_RETENTION_DAYS: i64 = 3;
const MAX_TERMINAL_RECEIPTS: usize = 500;

#[derive(Clone, Serialize, Deserialize)]
struct TerminalOwnership {
    record: BuildRecord,
    local_wrapper_id: Option<String>,
    /// This owner finished source preparation without starting its command.
    /// Keep its release receipt without teaching compiler history a success.
    #[serde(default)]
    preparation_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_topology_mismatch: Option<rch_common::SourceTopologyMismatch>,
    /// Completion must not erase an owner-validated infrastructure fault
    /// before its worker quarantine is durable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_disk_fault: Option<PendingDiskFault>,
    /// Preserve a late fault whose endpoint is stale or unknown, without
    /// granting it authority over a replacement worker. This evidence follows
    /// normal terminal receipt retention; it is never replayed as quarantine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unapplied_disk_fault: Option<PendingDiskFault>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingDiskFault {
    pub build_id: u64,
    pub worker_id: String,
    pub incident_id: String,
    pub roots: Vec<String>,
    pub reported_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_endpoint: Option<WorkerEndpointIdentity>,
    /// Additional same-daemon ABA evidence; persistence equality deliberately
    /// excludes this runtime-only authority, which never survives restart.
    #[serde(skip)]
    pub runtime_endpoint: Option<WorkerEndpointSnapshot>,
}

impl PartialEq for PendingDiskFault {
    fn eq(&self, other: &Self) -> bool {
        self.build_id == other.build_id
            && self.worker_id == other.worker_id
            && self.incident_id == other.incident_id
            && self.roots == other.roots
            && self.reported_unix_ms == other.reported_unix_ms
            && self.worker_endpoint == other.worker_endpoint
    }
}

impl Eq for PendingDiskFault {}

/// Terminal result supplied by completion or cancellation; ownership stays separate.
/// A failed remote build's slot is released at completion, but its client
/// lease keeps the worker's source claim until lease recovery retires it
/// (for example, exit 102 retrieval incomplete or 130 interrupted). The
/// worker's source registry refuses the same project meanwhile, so selection
/// must not keep choosing it (bd-jqhno).
#[derive(Debug, Clone)]
struct SourceFence {
    build_id: u64,
    project_id: String,
    worker_id: String,
    wrapper: String,
    created: Instant,
}

impl SourceFence {
    fn from_record(record: &BuildRecord, wrapper: Option<&str>, created: Instant) -> Option<Self> {
        if record.exit_code == 0 || record.location != BuildLocation::Remote {
            return None;
        }
        Some(Self {
            build_id: record.id,
            project_id: record.project_id.clone(),
            worker_id: record.worker_id.clone()?,
            wrapper: wrapper.filter(|id| canonical_wrapper(id))?.to_owned(),
            created,
        })
    }
}

/// A source fence needs lease reconciliation. A disk refusal needs a fresh
/// selection using current capacity and reservations. I/O errors travel
/// separately because the ownership write may already have reached storage.
#[derive(Debug)]
pub(crate) enum ActiveBuildAdmission {
    Admitted(Box<ActiveBuildState>),
    Rejected,
    DiskHeadroomRejected(DiskHeadroomRejection),
    HeldForOlderWaiter,
    SourceFenceChanged,
}

/// Bound this scheduling cache independently of the recovery scan interval.
/// Expiry permits another worker ownership probe; it does not prove settlement
/// or authorize replacing an unresolved source claim.
pub(crate) const SOURCE_FENCE_MAX_AGE: Duration = Duration::from_secs(25 * 60);
const SOURCE_FENCE_LIMIT: usize = 1024;

/// A dual-role worker refuses every sync into its live checkout of a project
/// (bd-fbtws), so selection skips that pair for hours rather than paying a
/// reservation and a refused sync per build. Expiry lets a host that stopped
/// declaring the checkout come back; another refusal fences it again.
pub(crate) const LIVE_CHECKOUT_FENCE_MAX_AGE: Duration = Duration::from_secs(6 * 60 * 60);

/// Another owner held a project's source on a worker past the admission wait
/// (bd-p3kuz). A stopped client can hold it for hours after rchd retired its
/// build; without a fence every placement there waits 60 s and is refused.
/// The fence is short because most holders finish: a worker still held when
/// it lapses costs one more probe, whose refusal fences it again.
pub(crate) const SOURCE_BUSY_FENCE_MAX_AGE: Duration = Duration::from_secs(15 * 60);

/// How much a build grew, as its worker's supervisor measured it, and whether
/// that ended the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskGrowth {
    /// The worker stopped the build for outgrowing its budget. Older clients
    /// do not say why it was stopped; theirs count as this too.
    Stopped(u64),
    /// The build ended for another reason, perhaps on a budget raised
    /// meanwhile, so the amount says nothing about the first budget.
    Reached(u64),
}

impl DiskGrowth {
    fn bytes(self) -> u64 {
        let (Self::Stopped(bytes) | Self::Reached(bytes)) = self;
        bytes
    }
}

pub struct BuildCompletion {
    pub exit_code: i32,
    pub duration_ms: Option<u64>,
    pub bytes_transferred: Option<u64>,
    /// Attributed peak allocated output, including the starting artifact pool.
    pub disk_peak_output_bytes: Option<u64>,
    /// Per-job growth from a settled worker-supervisor failure, or of a
    /// finished build that has no observation. This is only a lower bound and
    /// never establishes a successful cold or warm footprint.
    pub disk_peak_growth_bytes: Option<DiskGrowth>,
    /// Complete, versioned allocation and retained-pool observations. These
    /// never replace cold evidence without a worker-validated pool condition.
    pub disk_observation: Option<rch_common::BuildDiskObservation>,
    pub timing: Option<CommandTimingBreakdown>,
    pub cancellation: Option<BuildCancellationMetadata>,
}

/// Shared kernel birth proof. Linux durable strings remain compatible; Darwin
/// records microseconds rather than the old second-resolution ps display.
pub fn process_identity(pid: u32) -> Option<String> {
    match rch_common::process_identity::observe_process(pid) {
        rch_common::process_identity::ProcessObservation::Present(identity) => identity.to_record(),
        _ => None,
    }
}

/// Keep live-owner tests in the same PID namespace as the procfs identity
/// reader. Some test sandboxes virtualize getpid without remounting procfs;
/// their numeric getpid names a different process in that procfs mount.
#[cfg(test)]
pub(crate) fn observable_test_process_id() -> u32 {
    #[cfg(target_os = "linux")]
    let pid = std::fs::read_to_string("/proc/self/stat")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    #[cfg(not(target_os = "linux"))]
    let pid = std::process::id();
    assert!(
        process_identity(pid).is_some(),
        "live test process {pid} has no observable birth identity"
    );
    pid
}
/// Default maximum number of builds to retain.
const DEFAULT_CAPACITY: usize = 100;
/// Compact `history.jsonl` when its on-disk size exceeds 4 MiB.
const HISTORY_COMPACT_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Monotonic sequence for unique compaction temp file names.
static COMPACT_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Whether the recorded command completed successfully.
///
/// History carries a terminal exit code, not compilation-stage evidence.
/// In particular, Cargo's exit 101 can mean compilation or test failure, and
/// a signal can interrupt either stage. Never infer successful compilation
/// from the command kind. These counts follow the `BuildStats` exit-code
/// contract; stage-specific success requires separate evidence.
fn build_record_succeeded(record: &BuildRecord) -> bool {
    record.exit_code == 0
}

fn is_lane_zero(lane: &u32) -> bool {
    *lane == 0
}

/// Whether two builds compete for the same lanes of a worker. Builds of one
/// project do. Clean-overlay builds have an identity each, but those of one
/// target pool also share a source and a target there, and the later one would
/// wait for the earlier one with its slots and disk reserved (bd-ufkoa).
pub(crate) fn shares_project_lanes(a: &str, b: &str) -> bool {
    use rch_common::pooled_target_key::overlay_build_pool;
    a == b || overlay_build_pool(a).is_some_and(|pool| overlay_build_pool(b) == Some(pool))
}

/// How many builds that share `project_id`'s lanes a worker may run at once.
/// Each lane is a mirror of its own; an overlay pool has none to spare.
pub(crate) fn project_lane_limit(project_id: &str, configured: u32) -> u32 {
    if rch_common::pooled_target_key::overlay_build_pool(project_id).is_some() {
        1
    } else {
        configured.max(1)
    }
}

/// A project's occupancy on one worker, including one owner from the same
/// snapshot so diagnostics never point to a later occupant of a reused lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectLaneOccupancy {
    pub count: usize,
    pub build_id: u64,
    pub local_wrapper_id: Option<String>,
}

/// In-flight build state tracked for active build visibility.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveBuildState {
    pub id: u64,
    pub project_id: String,
    pub worker_id: String,
    pub command: String,
    /// SSH coordinates admitted for this exact build. A worker ID may be
    /// retargeted while the build runs; missing legacy coordinates stay unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) worker_endpoint: Option<WorkerEndpointSnapshot>,
    /// Exact namespace required at admission, including the resolved default
    /// for older clients. Missing pre-upgrade scope cannot authorize a new
    /// fleet-wide topology exclusion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) requested_source_topology: Option<rch_common::SourceTopology>,
    /// Pre-execution refusal published before release, retained even if an
    /// explicit revalidation repairs the mapping before completion is retried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source_topology_mismatch: Option<rch_common::SourceTopologyMismatch>,
    pub started_at: String,
    #[serde(skip, default = "Instant::now")]
    pub started_at_mono: Instant,
    /// Persisted age exceeding host monotonic uptime when recovered after a
    /// reboot or on a freshly booted host, so multi-week orphans never reset to
    /// 0s of silence on restart (bd-0grcc).
    #[serde(skip)]
    pub recovered_started_age_floor: Duration,
    /// True when this active build was recovered from durable disk state after a
    /// daemon restart rather than admitted by the current daemon incarnation.
    #[serde(skip)]
    pub recovered_from_prior_incarnation: bool,
    pub hook_pid: u32,
    #[serde(default)]
    pub hook_process_identity: Option<String>,
    /// Client wrapper identity, allowing the daemon's active build to be
    /// joined with the client-side durable lease without relying on a reusable PID.
    pub local_wrapper_id: Option<String>,
    pub remote_pgid_file: Option<String>,
    /// Recovery or an operator already retired this owner's cancellation
    /// incident. Retrying cancellation must still inspect the process but
    /// cannot put the worker back into bypass for that same incident.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) cancel_incident_retired: bool,
    pub slots: u32,
    /// Which of the worker's project lanes this build holds (bd-sgvod). Lane
    /// 0 is the canonical mirror; lane k > 0 is `<root>.rch-lane-<k>`.
    #[serde(default, skip_serializing_if = "is_lane_zero")]
    pub project_lane: u32,
    /// Guarded additional build space retained until this owner completes.
    #[serde(default)]
    pub disk_headroom_gib: u32,
    /// Worker free-space floor admitted for this owner, retained across restart.
    #[serde(default)]
    pub disk_floor_gib: u64,
    /// When the client first said that the worker's ledger has this build's
    /// disk budget: at its launch, or earlier if the worker holds the room
    /// during the upload. A probe that started before cannot safely assume
    /// this owner is represented in the worker ledger.
    /// Restarts discard samples and this process-local timing together.
    #[serde(skip)]
    disk_launch_reported_at: Option<Instant>,
    /// The client's latest word on whether the worker holds this build's room
    /// during the upload (bd-xehux.3). Every heartbeat says it again.
    #[serde(skip)]
    room_held: bool,
    /// A conditional warm allowance is part of durable ownership. Recovery
    /// must re-emit the same proof, never turn it into an unconditional budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_warm_policy: Option<rch_common::BuildDiskWarmPolicy>,
    /// Free build-disk GiB on the worker at admission (bd-wv746 footprint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_start_gib: Option<u64>,
    /// Lowest free build-disk GiB probed on the worker while this build ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_min_gib: Option<u64>,
    /// The one disk that these two figures describe, if admission judged this
    /// build on one of the worker's two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) disk_measured: Option<BuildDisk>,
    /// Another build admitted by this daemon overlapped on the same worker,
    /// so the observed growth cannot be attributed to this build alone.
    #[serde(default)]
    pub disk_shared: bool,
    pub location: BuildLocation,
    pub heartbeat_phase: BuildHeartbeatPhase,
    pub heartbeat_detail: Option<String>,
    pub heartbeat_counter: u64,
    pub heartbeat_percent: Option<f64>,
    pub heartbeat_count: u64,
    pub last_heartbeat_at: String,
    #[serde(skip, default = "Instant::now")]
    pub last_heartbeat_mono: Instant,
    #[serde(skip)]
    pub recovered_heartbeat_age_floor: Duration,
    pub last_progress_at: String,
    #[serde(skip, default = "Instant::now")]
    pub last_progress_mono: Instant,
    #[serde(skip)]
    pub recovered_progress_age_floor: Duration,
    pub detector_hook_alive: bool,
    pub detector_heartbeat_stale: bool,
    pub detector_progress_stale: bool,
    pub detector_confidence: f64,
    pub detector_build_age_secs: u64,
    pub detector_slots_owned: u32,
    pub detector_last_evaluated_at: Option<String>,
    /// Restarted ownership must not authorize signalling a reused local PID.
    #[serde(skip)]
    pub recovered: bool,
}

impl ActiveBuildState {
    /// Whether the build's command started on its remote worker.
    ///
    /// The hook reports `Execute` (flushed immediately) before it launches the
    /// remote command, then `SyncDown` and `Finalize`. A build still at
    /// `SyncUp` never ran there, so it says nothing about the worker's cache.
    pub fn remote_command_started(&self) -> bool {
        self.location == BuildLocation::Remote
            && !matches!(self.heartbeat_phase, BuildHeartbeatPhase::SyncUp)
    }

    /// Whether the worker holds this build's room during the upload. It lets go
    /// of a build that is silent for this long, which then cannot say so.
    fn worker_holds_room(&self) -> bool {
        self.room_held
            && self.heartbeat_age()
                < rch_common::timing::scale_duration(rch_common::BuildDiskBudget::HOLD_SILENCE)
    }

    /// Whether the worker's ledger has this build's disk budget. A warm budget
    /// is not in the room a worker holds: the upload reserves it by itself.
    fn disk_budget_in_ledger(&self) -> bool {
        self.remote_command_started()
            || (self.location == BuildLocation::Remote
                && self.worker_holds_room()
                && self.disk_warm_policy.is_none())
    }

    /// Whether this build's disk budget is the warm allowance that its warm
    /// policy proves, and not the cold budget.
    fn has_warm_disk_budget(&self) -> bool {
        self.disk_warm_policy.is_some_and(|policy| {
            policy.valid_for_budget(
                u64::from(self.disk_headroom_gib) * rch_common::BuildDiskBudget::GIB,
            )
        })
    }

    /// Which of the worker's build disks this build writes to. Unknown for an
    /// owner recorded without its endpoint or its source roots.
    fn build_disk(&self) -> Option<BuildDisk> {
        build_disk(
            self.requested_source_topology.as_ref(),
            self.worker_endpoint.as_ref(),
        )
    }

    /// Monotonic age since build start, preserving any persisted pre-boot age
    /// recovered across a host reboot (bd-0grcc).
    pub fn started_age_at(&self, now: Instant) -> Duration {
        self.recovered_started_age_floor
            .saturating_add(now.saturating_duration_since(self.started_at_mono))
    }

    /// Monotonic age since the last heartbeat, preserving pre-boot silence.
    pub fn heartbeat_age_at(&self, now: Instant) -> Duration {
        self.recovered_heartbeat_age_floor
            .saturating_add(now.saturating_duration_since(self.last_heartbeat_mono))
    }

    /// Monotonic age since the last observed progress, preserving pre-boot age.
    pub fn progress_age_at(&self, now: Instant) -> Duration {
        self.recovered_progress_age_floor
            .saturating_add(now.saturating_duration_since(self.last_progress_mono))
    }

    pub fn started_age(&self) -> Duration {
        self.started_age_at(Instant::now())
    }

    pub fn heartbeat_age(&self) -> Duration {
        self.heartbeat_age_at(Instant::now())
    }

    pub fn progress_age(&self) -> Duration {
        self.progress_age_at(Instant::now())
    }
}

/// Snapshot of stuck-detector evidence for an active build.
#[derive(Debug, Clone, Copy)]
pub struct StuckDetectorSnapshot {
    pub hook_alive: bool,
    pub heartbeat_stale: bool,
    pub progress_stale: bool,
    pub confidence: f64,
    pub build_age_secs: u64,
    pub slots_owned: u32,
}

/// Queued build state for builds waiting for available workers.
///
/// When all workers are busy and `queue_when_busy` is enabled,
/// builds are queued here instead of falling back to local execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueuedBuildState {
    /// Queue ID (monotonically increasing). The position goes by age.
    pub id: u64,
    /// Project identifier (hash or path).
    pub project_id: String,
    /// Command to execute.
    pub command: String,
    /// When the build was queued (ISO 8601).
    pub queued_at: String,
    /// Monotonic timestamp for duration calculations, reconstructed on restart.
    #[serde(skip, default = "Instant::now")]
    pub queued_at_mono: Instant,
    /// Hook process ID (for cancellation).
    pub hook_pid: u32,
    /// Capture at enqueue, never by adopting a PID after daemon restart.
    pub hook_process_identity: Option<String>,
    pub local_wrapper_id: Option<String>,
    /// Number of slots needed.
    pub slots_needed: u32,
    /// Exact selection constraints and the original queue timeout. Old snapshots
    /// lack this authority and remain inspectable/cancellable, not resumable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_contract: Option<QueueSelectionContract>,
    /// A later attempt may queue behind the same wrapper's completed attempt.
    /// Bind that exact receipt so a stale, unconsumed queue beside a terminal
    /// attempt never becomes replay authority during recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_attempt_id: Option<u64>,
    /// An exclusive waiter exists only in this daemon incarnation.
    #[serde(skip)]
    waiter_claim: Option<u64>,
    /// Estimated start time is advisory and must be recomputed after restart.
    #[serde(skip)]
    pub estimated_start: Option<String>,
    /// A recovered row is visible/cancellable, not a replacement live waiter.
    /// Replaying selection requires a separate, identity-fenced reattachment.
    #[serde(skip)]
    pub recovered: bool,
}

impl QueuedBuildState {
    /// Sorts the longest waiting build first, as `claim_queue_hold` does.
    fn age_order(&self) -> (Instant, u64) {
        (self.queued_at_mono, self.id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueSelectionContract {
    pub digest: [u8; 32],
    pub timeout_secs: u64,
}

/// An in-process authority to consume one queued row. It is never sent to a
/// client or recovered from disk; restart requires identity-fenced reattachment.
#[derive(Debug)]
pub struct QueuedWaiterClaim {
    queue_id: u64,
    nonce: u64,
}

/// The decision made while the queue and its owners were locked. A later
/// depth check cannot distinguish a full queue from a rejected owner.
#[derive(Debug)]
pub enum QueueRefusal {
    Full(usize),
    Cancelled,
    InvalidOwner,
    InvalidPredecessor,
    IdExhausted,
    OwnershipFailed,
    Persistence(std::io::Error),
}

/// One worker reserved for a starving queued waiter (bd-decdd). While the hold
/// is live, younger requests are not placed on that worker, so it drains until
/// the waiter's slots fit instead of being refilled by single-slot jobs.
/// Transient: a restart drops it, and the waiter claims again once eligible.
#[derive(Debug, Clone)]
struct QueueHold {
    queue_id: u64,
    worker_id: String,
    /// The holder's `queued_at_mono`; with `queue_id`, the age order.
    since: Instant,
    refreshed: Instant,
}

/// A hold not refreshed for this long is ignored (its waiter polls every second).
const QUEUE_HOLD_STALE: Duration = Duration::from_secs(30);

/// Match the release handler's slow-stage warning threshold.
pub(crate) const SLOW_OWNERSHIP_WARN: Duration = Duration::from_secs(1);

/// One ownership operation, including revalidation after a competing edit.
/// Declare before taking either lock so even early returns log after unlock.
struct OwnershipTiming {
    operation: &'static str,
    build_id: u64,
    started: Instant,
    lock_wait: Duration,
    durability_wait: Duration,
    sequence: Option<u64>,
}

impl OwnershipTiming {
    fn new(operation: &'static str, build_id: u64) -> Self {
        Self {
            operation,
            build_id,
            started: Instant::now(),
            lock_wait: Duration::ZERO,
            durability_wait: Duration::ZERO,
            sequence: None,
        }
    }

    fn lock<T>(&mut self, acquire: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let guard = acquire();
        self.lock_wait += started.elapsed();
        guard
    }
}

impl Drop for OwnershipTiming {
    fn drop(&mut self) {
        let total = self.started.elapsed();
        if total >= SLOW_OWNERSHIP_WARN {
            warn!(
                operation = self.operation,
                build_id = self.build_id,
                sequence = self.sequence,
                total_ms = total.as_millis() as u64,
                lock_wait_ms = self.lock_wait.as_millis() as u64,
                durability_wait_ms = self.durability_wait.as_millis() as u64,
                "Slow build ownership update"
            );
        }
    }
}

// Sequence numbers order snapshots within this daemon only. The durable
// schema version and restart high-water marks are independent of them.
struct OwnershipWrite {
    sequence: u64,
    path: PathBuf,
    snapshot: DurableOwnership,
    #[cfg(test)]
    fail_after_rename: bool,
    /// How often the folder is removed in the middle of this write.
    #[cfg(test)]
    folder_vanishes: u32,
}

#[derive(Default)]
struct OwnershipProgress {
    submitted: u64,
    durable: u64,
    // A snapshot is complete. A newer pending snapshot subsumes the old one.
    pending: Option<OwnershipWrite>,
}

#[cfg(test)]
type OwnershipStep = (std::ops::RangeInclusive<u64>, mpsc::Sender<()>);

#[derive(Default)]
struct OwnershipWriter {
    progress: Mutex<OwnershipProgress>,
    changed: Condvar,
    failure: OnceLock<String>,
    #[cfg(test)]
    before_write: Mutex<Option<mpsc::Sender<OwnershipStep>>>,
}

impl OwnershipWriter {
    fn fail(&self, reason: String) {
        let mut progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        self.failure.get_or_init(|| reason);
        progress.pending = None;
        self.changed.notify_all();
    }

    fn run(&self, wake: mpsc::Receiver<()>) {
        while wake.recv().is_ok() {
            let (first_sequence, write) = {
                let mut progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
                let Some(write) = progress.pending.take() else {
                    continue;
                };
                (progress.durable + 1, write)
            };
            // No state or progress lock may span serialization or filesystem I/O.
            let started = Instant::now();
            #[cfg(test)]
            if let Some(notify) = self.before_write.lock().unwrap().clone() {
                let (resume, paused) = mpsc::channel();
                if notify
                    .send((first_sequence..=write.sequence, resume))
                    .is_ok()
                {
                    let _ = paused.recv_timeout(Duration::from_secs(30));
                }
            }
            let sequence = write.sequence;
            let result = write.commit();
            let elapsed = started.elapsed();
            if let Err(error) = &result {
                self.fail(error.to_string());
            } else {
                let mut progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
                progress.durable = sequence;
                self.changed.notify_all();
            }
            // Wake waiters before logging. A single physical commit may
            // account for several waiting admissions and heartbeats.
            if elapsed >= SLOW_OWNERSHIP_WARN {
                warn!(
                    first_sequence,
                    last_sequence = sequence,
                    write_ms = elapsed.as_millis() as u64,
                    success = result.is_ok(),
                    "Slow ownership snapshot write"
                );
            }
            if result.is_err() {
                return;
            }
        }
    }
}

/// Existing handlers transfer slots and circuit permits without an async
/// cancellation point. Hand Tokio's executor thread back while synchronously
/// waiting for the journal. Startup and synchronous callers have no runtime.
fn wait_for_ownership<T>(wait: impl FnOnce() -> T) -> T {
    if tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(wait)
    } else {
        wait()
    }
}

#[derive(Default)]
struct OwnershipJournal {
    // A queue move or terminal receipt is a projection until committed. Keep
    // later mutations from snapshotting the old membership in that interval.
    // Readers and ordinary progress heartbeats never wait on this mutex.
    edit: Mutex<()>,
    writer: Arc<OwnershipWriter>,
    // Only the history owns the sender. Dropping it drains the last pending
    // write and terminates the worker, even with no further mutations.
    service: OnceLock<std::io::Result<OwnershipService>>,
}

struct OwnershipService {
    wake: mpsc::SyncSender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl Drop for OwnershipJournal {
    fn drop(&mut self) {
        if let Some(Ok(service)) = self.service.take() {
            // An advisory checkpoint can outlive its caller. Drain it before
            // a new history is allowed to reuse this path and temporary file.
            drop(service.wake);
            let _ = service.thread.join();
        }
    }
}

impl OwnershipJournal {
    fn edit(&self) -> MutexGuard<'_, ()> {
        self.edit.try_lock().unwrap_or_else(|_| {
            wait_for_ownership(|| self.edit.lock().unwrap_or_else(|e| e.into_inner()))
        })
    }

    /// Called in snapshot order under the active lock. Only the wakeup is
    /// sent through the channel, so a busy writer never blocks a publisher.
    fn submit(&self, mut write: OwnershipWrite) -> std::io::Result<u64> {
        let service = self.service.get_or_init(|| {
            let (sender, receiver) = mpsc::sync_channel(1);
            let writer = Arc::clone(&self.writer);
            let thread = std::thread::Builder::new()
                .name("rch-ownership".into())
                .spawn(move || {
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        writer.run(receiver)
                    }))
                    .is_err()
                    {
                        writer.fail("ownership writer panicked".into());
                    }
                })?;
            Ok(OwnershipService {
                wake: sender,
                thread,
            })
        });
        let service = service.as_ref().map_err(|error| {
            self.writer.fail(error.to_string());
            std::io::Error::other(error.to_string())
        })?;
        let mut progress = self
            .writer
            .progress
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(reason) = self.writer.failure.get() {
            return Err(std::io::Error::other(reason.clone()));
        }
        let Some(sequence) = progress.submitted.checked_add(1) else {
            drop(progress);
            self.writer.fail("ownership sequence exhausted".into());
            return Err(std::io::Error::other("ownership sequence exhausted"));
        };
        progress.submitted = sequence;
        write.sequence = sequence;
        progress.pending = Some(write);
        #[cfg(test)]
        self.writer.changed.notify_all();
        drop(progress);
        if let Err(mpsc::TrySendError::Disconnected(())) = service.wake.try_send(()) {
            self.writer.fail("ownership writer stopped".into());
            return Err(std::io::Error::other("ownership writer stopped"));
        }
        Ok(sequence)
    }

    fn wait(&self, sequence: u64, timing: Option<&mut OwnershipTiming>) -> std::io::Result<()> {
        if sequence == 0 {
            return Ok(());
        }
        let started = Instant::now();
        let result = wait_for_ownership(|| {
            let mut progress = self
                .writer
                .progress
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            while progress.durable < sequence {
                if let Some(reason) = self.writer.failure.get() {
                    return Err(std::io::Error::other(reason.clone()));
                }
                progress = self
                    .writer
                    .changed
                    .wait(progress)
                    .unwrap_or_else(|e| e.into_inner());
            }
            Ok(())
        });
        if let Some(timing) = timing {
            timing.sequence = Some(sequence);
            timing.durability_wait = started.elapsed();
        }
        result
    }
}

type ActiveWrite<'a> = RwLockWriteGuard<'a, HashMap<u64, ActiveBuildState>>;

/// Opaque, so that printing a worker neither takes these locks nor lists every
/// build.
impl std::fmt::Debug for BuildHistory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BuildHistory")
            .finish_non_exhaustive()
    }
}

/// Build history manager.
///
/// Thread-safe ring buffer of recent builds with optional persistence.
pub struct BuildHistory {
    /// Ring buffer of recent builds.
    records: RwLock<VecDeque<BuildRecord>>,
    /// Active builds (in-flight).
    active: RwLock<HashMap<u64, ActiveBuildState>>,
    /// Latest release of a positive remote disk budget. Access only while
    /// holding `active`, so completion cannot race admission's capacity check.
    /// Transient: startup loads history before probing workers, and WorkerState
    /// never restores capacity observations from disk.
    disk_budget_completed_at: Mutex<HashMap<String, Instant>>,
    /// Failed remote builds whose client lease may still own worker source
    /// (bd-jqhno). Rebuilt from recent terminal receipts after a restart.
    source_fences: Mutex<Vec<SourceFence>>,
    /// (project, worker) pairs whose live checkout refused a source sync, and
    /// when (bd-fbtws). Transient.
    live_checkout_fences: Mutex<HashMap<(String, String), Instant>>,
    /// (project, worker) pairs whose source another owner held past the
    /// admission wait, and when (bd-p3kuz). Transient.
    source_busy_fences: Mutex<HashMap<(String, String), Instant>>,
    /// Access while holding `active` for writes, like durable ownership.
    source_topology_fences: Mutex<Vec<SourceTopologyFence>>,
    /// Queued builds (waiting for workers). Membership changes take `active`
    /// first, so queue departure, cancellation and admission share one commit.
    queued: RwLock<VecDeque<QueuedBuildState>>,
    /// At most one worker reserved for the oldest starving waiter (bd-decdd).
    /// Never held while taking `queued`.
    queue_hold: Mutex<Option<QueueHold>>,
    /// What stopped each waiting build in its latest selection round, by queue ID.
    /// Kept out of `queued`, whose rows are journaled. Never held while taking `queued`.
    queue_blockers: Mutex<HashMap<u64, Vec<SelectionBlocker>>>,
    /// Builds that run over an SSH connection of this daemon's pool right now
    /// (bd-xpan4.4). Transient: such a connection ends with the daemon.
    lent_connections: Mutex<HashSet<u64>>,
    /// Maximum capacity for history.
    capacity: usize,
    /// Maximum queue depth (0 = unlimited).
    max_queue_depth: usize,
    /// When the full queue last said so in the log. Taken while `queued` is
    /// held, and holds nothing else.
    queue_full_warnings: Mutex<QueueFullWarnings>,
    /// Next build ID.
    next_id: AtomicU64,
    /// Next queue ID.
    next_queue_id: AtomicU64,
    next_waiter_claim: AtomicU64,
    /// Persistence path (optional).
    persistence_path: Option<PathBuf>,
    /// Serializes JSONL appends with atomic compaction renames.
    history_io_lock: Arc<Mutex<()>>,
    /// Monotonic sequence assigned to each recorded build under `records`.
    next_record_seq: AtomicU64,
    /// Highest sequence reflected in `records`.
    latest_record_seq: AtomicU64,
    /// Highest sequence durably included in the latest compacted `history.jsonl`.
    compacted_through_seq: Arc<AtomicU64>,
    /// Count of JSONL records appended (or inherited on load) since last compaction.
    appends_since_compaction: AtomicUsize,
    /// Terminal receipts share the atomic ownership commit, not the JSONL log.
    terminal: RwLock<HashMap<u64, TerminalOwnership>>,
    /// Never evict an intent while a delayed same-identity admission can arrive.
    cancelled_wrappers: RwLock<HashSet<String>>,
    /// When each active build's heartbeat was last submitted for persistence.
    heartbeat_persisted: Mutex<HashMap<u64, Instant>>,
    /// Learned per-project build-disk growth (bd-wv746). Advisory only.
    /// Every queued build looks its budget up for every worker every one to
    /// five seconds, so lookups share the lock (bd-27vpy).
    footprints: RwLock<FootprintBook>,
    /// A duplicate release may resume a fault, but never race the first
    /// completion's slot release or its quarantine acknowledgment.
    release_lock: tokio::sync::Mutex<()>,
    journal: OwnershipJournal,
    #[cfg(test)]
    fail_after_ownership_rename: std::sync::atomic::AtomicBool,
    /// Consumed by the next ownership write.
    #[cfg(test)]
    ownership_folder_vanishes: std::sync::atomic::AtomicU32,
}

/// One build's use of a daemon-owned SSH connection, from grant to return.
pub(crate) struct ConnectionLoan<'a> {
    history: &'a BuildHistory,
    build_id: u64,
}

impl Drop for ConnectionLoan<'_> {
    fn drop(&mut self) {
        self.history.lock_lent_connections().remove(&self.build_id);
    }
}

/// Default maximum queue depth.
const DEFAULT_MAX_QUEUE_DEPTH: usize = 100;

/// How often a full queue says so in the log, with the number of builds it
/// turned away since the last line (bd-spkom). One line per refusal reached
/// 586 a minute on mac-studio (2.1.50, 2026-12-24): 41% of its log.
const QUEUE_FULL_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// The builds a full queue turned away since its last warning.
#[derive(Debug, Default)]
struct QueueFullWarnings {
    last: Option<Instant>,
    refused: u64,
}

impl QueueFullWarnings {
    /// Counts one refusal. When a line is due (the first refusal, then at
    /// most once per interval), returns how many builds it reports.
    fn refuse(&mut self, now: Instant) -> Option<u64> {
        self.refused += 1;
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < QUEUE_FULL_WARNING_INTERVAL)
        {
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.refused))
    }
}

/// A stopped build grew to at least its whole budget. This times that growth,
/// plus the 25% margin of every budget, doubles what the next run may use.
const STOPPED_GROWTH_FACTOR: f64 = 1.6;

fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The first ID of a daemon that starts at `epoch_secs`. The second puts it
/// above every ID of an earlier daemon here, whose remote processes may still
/// run. The random 23 bits keep it apart from another dispatcher's daemon that
/// starts in the same second: a worker knows a launch by this ID and refuses
/// the second one as a repeat (bd-gyzcv).
fn first_id(epoch_secs: u64) -> u64 {
    (epoch_secs << 24) | u64::from(rand::random::<u32>() >> 9)
}

impl BuildHistory {
    /// Create a new build history with the given capacity.
    pub fn new(capacity: usize) -> Self {
        let initial_id = first_id(epoch_secs());

        Self {
            records: RwLock::new(VecDeque::with_capacity(capacity)),
            active: RwLock::new(HashMap::new()),
            disk_budget_completed_at: Mutex::new(HashMap::new()),
            source_fences: Mutex::new(Vec::new()),
            live_checkout_fences: Mutex::new(HashMap::new()),
            source_busy_fences: Mutex::new(HashMap::new()),
            source_topology_fences: Mutex::new(Vec::new()),
            queued: RwLock::new(VecDeque::new()),
            queue_hold: Mutex::new(None),
            queue_blockers: Mutex::new(HashMap::new()),
            lent_connections: Mutex::new(HashSet::new()),
            capacity,
            max_queue_depth: DEFAULT_MAX_QUEUE_DEPTH,
            queue_full_warnings: Mutex::new(QueueFullWarnings::default()),
            next_id: AtomicU64::new(initial_id),
            next_queue_id: AtomicU64::new(QUEUE_ID_NAMESPACE | initial_id),
            next_waiter_claim: AtomicU64::new(1),
            persistence_path: None,
            history_io_lock: Arc::new(Mutex::new(())),
            next_record_seq: AtomicU64::new(0),
            latest_record_seq: AtomicU64::new(0),
            compacted_through_seq: Arc::new(AtomicU64::new(0)),
            appends_since_compaction: AtomicUsize::new(0),
            terminal: RwLock::new(HashMap::new()),
            cancelled_wrappers: RwLock::new(HashSet::new()),
            heartbeat_persisted: Mutex::new(HashMap::new()),
            footprints: RwLock::new(FootprintBook::default()),
            release_lock: tokio::sync::Mutex::new(()),
            journal: OwnershipJournal::default(),
            #[cfg(test)]
            fail_after_ownership_rename: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            ownership_folder_vanishes: std::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Create a new build history with default capacity.
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }

    /// Set the maximum queue depth.
    pub fn with_max_queue_depth(mut self, depth: usize) -> Self {
        self.max_queue_depth = depth;
        self
    }

    /// Enable persistence to the given path.
    pub fn with_persistence(mut self, path: PathBuf) -> Self {
        self.persistence_path = Some(path);
        self
    }
    pub fn ownership_failed(&self) -> bool {
        self.journal.writer.failure.get().is_some()
    }

    /// Pause after taking a specific snapshot, before touching the file.
    /// The caller can inspect concurrent readers and resume the real commit.
    #[cfg(test)]
    pub(crate) fn pause_ownership_writes(&self) -> mpsc::Receiver<OwnershipStep> {
        let (notify, paused) = mpsc::channel();
        *self.journal.writer.before_write.lock().unwrap() = Some(notify);
        paused
    }

    /// The original persistence failure stays distinct from maintenance
    /// ownership. Releasing or recovering a maintenance lease cannot clear it.
    pub fn ownership_failure_reason(&self) -> Option<String> {
        self.journal.writer.failure.get().cloned()
    }

    /// Get the next build ID.
    pub fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Record a completed build.
    ///
    /// Returns a handle to the persistence task if persistence is enabled.
    pub fn record(&self, record: BuildRecord) -> Option<tokio::task::JoinHandle<()>> {
        debug!(
            "Recording build {}: {} ({:?}, {} ms)",
            record.id, record.command, record.location, record.duration_ms
        );

        // Prepare for persistence before locking
        let persistence_task = self
            .persistence_path
            .as_ref()
            .map(|path| (path.clone(), record.clone()));

        // Update memory state under lock
        let seq = {
            let mut records = self.records.write().unwrap_or_else(|e| e.into_inner());

            // Evict oldest if at capacity
            if records.len() >= self.capacity {
                records.pop_front();
            }

            records.push_back(record);
            let seq = self.next_record_seq.fetch_add(1, Ordering::SeqCst) + 1;
            self.latest_record_seq.store(seq, Ordering::Release);
            self.appends_since_compaction
                .fetch_add(1, Ordering::Relaxed);
            seq
        };

        // Persist asynchronously on the blocking pool so appends serialize cleanly
        // with atomic compaction without stalling Tokio worker threads.
        if let Some((path, record)) = persistence_task {
            let io_lock = Arc::clone(&self.history_io_lock);
            let compacted_through_seq = Arc::clone(&self.compacted_through_seq);
            Some(tokio::task::spawn_blocking(move || {
                if let Err(e) =
                    Self::persist_record_sync(&path, &record, seq, &io_lock, &compacted_through_seq)
                {
                    warn!("Failed to persist build record: {}", e);
                }
            }))
        } else {
            None
        }
    }

    /// Register a new active build and return its state.
    pub fn start_active_build(
        &self,
        project_id: String,
        worker_id: String,
        command: String,
        hook_pid: u32,
        slots: u32,
        location: BuildLocation,
    ) -> ActiveBuildState {
        self.start_active_build_with_wrapper(
            project_id, worker_id, command, hook_pid, None, slots, location,
        )
    }

    /// Register an active build while preserving the client durable-lease id.
    #[allow(clippy::too_many_arguments)] // Mirrors the existing explicit active-build registration contract plus correlation id.
    pub fn start_active_build_with_wrapper(
        &self,
        project_id: String,
        worker_id: String,
        command: String,
        hook_pid: u32,
        local_wrapper_id: Option<String>,
        slots: u32,
        location: BuildLocation,
    ) -> ActiveBuildState {
        let id = self.next_id();
        let started_at = Utc::now().to_rfc3339();
        let started_at_mono = Instant::now();
        let state = ActiveBuildState {
            id,
            project_id,
            worker_id,
            command,
            worker_endpoint: None,
            requested_source_topology: None,
            source_topology_mismatch: None,
            started_at: started_at.clone(),
            hook_process_identity: process_identity(hook_pid),
            started_at_mono,
            recovered_started_age_floor: Duration::ZERO,
            recovered_from_prior_incarnation: false,
            hook_pid,
            local_wrapper_id,
            remote_pgid_file: None,
            cancel_incident_retired: false,
            slots,
            project_lane: 0,
            disk_headroom_gib: 0,
            disk_floor_gib: 0,
            disk_warm_policy: None,
            disk_free_start_gib: None,
            disk_free_min_gib: None,
            disk_measured: None,
            disk_shared: false,
            location,
            heartbeat_phase: BuildHeartbeatPhase::SyncUp,
            disk_launch_reported_at: None,
            room_held: false,
            heartbeat_detail: Some("build_started".to_string()),
            heartbeat_counter: 0,
            heartbeat_percent: None,
            heartbeat_count: 0,
            last_heartbeat_at: started_at.clone(),
            last_heartbeat_mono: started_at_mono,
            recovered_heartbeat_age_floor: Duration::ZERO,
            last_progress_at: started_at,
            last_progress_mono: started_at_mono,
            recovered_progress_age_floor: Duration::ZERO,
            detector_hook_alive: true,
            detector_heartbeat_stale: false,
            detector_progress_stale: false,
            detector_confidence: 0.0,
            detector_build_age_secs: 0,
            detector_slots_owned: slots,
            detector_last_evaluated_at: None,
            recovered: false,
        };

        let mut timing = OwnershipTiming::new("admission", id);
        let edit = timing.lock(|| self.journal.edit());
        let mut active = self.active_write_for_update(Some(&mut timing));
        active.insert(id, state.clone());
        self.persist_ownership(active, edit, Some(&mut timing))
            .expect("persist active build before exposing ownership");
        state
    }

    /// Try to register a new active build, failing if the same worker already
    /// has a live build for the same project.
    pub fn try_start_active_build(
        &self,
        project_id: String,
        worker_id: String,
        command: String,
        hook_pid: u32,
        slots: u32,
        location: BuildLocation,
    ) -> Option<ActiveBuildState> {
        self.try_start_active_build_with_wrapper(
            project_id, worker_id, command, hook_pid, None, slots, location,
        )
        .expect("persist active build before exposing ownership")
    }

    /// Try to register an active build with a client durable-lease id.
    #[allow(clippy::too_many_arguments)] // Mirrors the existing explicit active-build registration contract plus correlation id.
    pub fn try_start_active_build_with_wrapper(
        &self,
        project_id: String,
        worker_id: String,
        command: String,
        hook_pid: u32,
        local_wrapper_id: Option<String>,
        slots: u32,
        location: BuildLocation,
    ) -> std::io::Result<Option<ActiveBuildState>> {
        self.try_start_active_build_with_waiter(
            project_id,
            worker_id,
            command,
            hook_pid,
            local_wrapper_id,
            slots,
            location,
            None,
            DiskHeadroomAdmission::default(),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_start_active_build_with_waiter(
        &self,
        project_id: String,
        worker_id: String,
        command: String,
        hook_pid: u32,
        local_wrapper_id: Option<String>,
        slots: u32,
        location: BuildLocation,
        waiter: Option<&QueuedWaiterClaim>,
        disk: DiskHeadroomAdmission,
        worker_endpoint: Option<WorkerEndpointSnapshot>,
    ) -> std::io::Result<Option<ActiveBuildState>> {
        self.try_start_active_build_in_lanes(
            project_id,
            worker_id,
            command,
            hook_pid,
            local_wrapper_id,
            slots,
            location,
            waiter,
            disk,
            worker_endpoint,
            None,
            1,
        )
        .map(|admission| match admission {
            ActiveBuildAdmission::Admitted(state) => Some(*state),
            ActiveBuildAdmission::Rejected
            | ActiveBuildAdmission::DiskHeadroomRejected(_)
            | ActiveBuildAdmission::HeldForOlderWaiter
            | ActiveBuildAdmission::SourceFenceChanged => None,
        })
    }

    /// Admit a build into the lowest free of the worker's `project_lanes`
    /// lanes for this project (bd-sgvod). One lane is the historical rule:
    /// at most one active build of a project per worker.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_start_active_build_in_lanes(
        &self,
        project_id: String,
        worker_id: String,
        command: String,
        hook_pid: u32,
        local_wrapper_id: Option<String>,
        slots: u32,
        location: BuildLocation,
        waiter: Option<&QueuedWaiterClaim>,
        mut disk: DiskHeadroomAdmission,
        worker_endpoint: Option<WorkerEndpointSnapshot>,
        requested_source_topology: Option<rch_common::SourceTopology>,
        project_lanes: u32,
    ) -> std::io::Result<ActiveBuildAdmission> {
        if disk.warm_policy.is_some()
            && (location != BuildLocation::Remote || worker_endpoint.is_none())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "warm disk admission requires a remote worker endpoint",
            ));
        }
        if worker_endpoint.as_ref().is_some_and(|endpoint| {
            endpoint.config.id.as_str() != worker_id || location != BuildLocation::Remote
        }) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "active build endpoint does not match its remote worker",
            ));
        }
        if let Some(topology) = &requested_source_topology {
            topology
                .validate()
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
            if location != BuildLocation::Remote || worker_endpoint.is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "source topology admission requires the remote worker endpoint",
                ));
            }
        }
        let id = self.next_id();
        if id >= QUEUE_ID_NAMESPACE {
            return Err(std::io::Error::other(
                "active build identifier namespace exhausted",
            ));
        }
        let started_at = Utc::now().to_rfc3339();
        let started_at_mono = Instant::now();
        let writes_to = build_disk(requested_source_topology.as_ref(), worker_endpoint.as_ref());
        disk.capacity = disk.capacity.map(|sample| sample.on(writes_to));
        let disk_free_start_gib = if location == BuildLocation::Remote {
            disk.capacity
                .as_ref()
                .and_then(|sample| sample.current_free_gib(&worker_id))
        } else {
            None
        };
        let mut state = ActiveBuildState {
            id,
            project_id,
            worker_id,
            command,
            worker_endpoint,
            requested_source_topology,
            started_at: started_at.clone(),
            source_topology_mismatch: None,
            hook_process_identity: process_identity(hook_pid),
            started_at_mono,
            recovered_started_age_floor: Duration::ZERO,
            recovered_from_prior_incarnation: false,
            hook_pid,
            local_wrapper_id,
            remote_pgid_file: None,
            cancel_incident_retired: false,
            slots,
            project_lane: 0,
            disk_headroom_gib: disk.requested_gib,
            disk_floor_gib: disk.floor_gib,
            disk_warm_policy: disk.warm_policy,
            disk_free_start_gib,
            disk_free_min_gib: None,
            disk_measured: disk.disk(),
            disk_shared: false,
            location,
            heartbeat_phase: BuildHeartbeatPhase::SyncUp,
            disk_launch_reported_at: None,
            room_held: false,
            heartbeat_detail: Some("build_started".to_string()),
            heartbeat_counter: 0,
            heartbeat_percent: None,
            heartbeat_count: 0,
            last_heartbeat_at: started_at.clone(),
            last_heartbeat_mono: started_at_mono,
            recovered_heartbeat_age_floor: Duration::ZERO,
            last_progress_at: started_at,
            last_progress_mono: started_at_mono,
            recovered_progress_age_floor: Duration::ZERO,
            detector_hook_alive: true,
            detector_heartbeat_stale: false,
            detector_progress_stale: false,
            detector_confidence: 0.0,
            detector_build_age_secs: 0,
            detector_slots_owned: slots,
            detector_last_evaluated_at: None,
            recovered: false,
        };

        let mut timing = OwnershipTiming::new("admission", id);
        let edit = timing.lock(|| self.journal.edit());
        let mut active = self.active_write_for_update(Some(&mut timing));
        if self.ownership_failed() {
            return Ok(ActiveBuildAdmission::Rejected);
        }
        // Completion publishes a source fence under this same active lock
        // before removing its old owner. A selector may have taken an empty
        // exclusion snapshot before awaiting worker admission. Do not commit
        // a successor against the newly fenced source; let the caller release
        // its provisional slots and reconcile leases outside these locks.
        if state.location == BuildLocation::Remote
            && self
                .source_fences
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .iter()
                .any(|fence| {
                    fence.project_id == state.project_id
                        && fence.worker_id == state.worker_id
                        && fence.created.elapsed() < SOURCE_FENCE_MAX_AGE
                })
        {
            return Ok(ActiveBuildAdmission::SourceFenceChanged);
        }
        // Selection is advisory until this ownership commit. A refusing
        // attempt may have published a permanent exclusion while this caller
        // awaited a worker slot. Report publication takes this same active
        // lock, so a known-incompatible mapping cannot win that race.
        if let (Some(topology), Some(endpoint)) = (
            state.requested_source_topology.as_ref(),
            state.worker_endpoint.as_ref(),
        ) && self
            .source_topology_fences
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .any(|fence| {
                fence.endpoint.matches_config(&endpoint.config)
                    && &fence.mismatch.topology == topology
            })
        {
            return Ok(ActiveBuildAdmission::Rejected);
        }
        // Completion publishes its terminal disk intent under this same
        // active lock, before it can await the separate bypass-store lock.
        // Recovery may meanwhile have promoted the worker from an older
        // healthy probe. Its transient lifecycle must not authorize a new
        // build while the newer fault is still awaiting durable quarantine.
        let pending_disk_fault = state.worker_endpoint.as_ref().map_or_else(
            || self.has_pending_disk_fault(&state.worker_id),
            |endpoint| {
                self.has_pending_disk_fault_for_endpoint(&WorkerEndpointIdentity::from_config(
                    &endpoint.config,
                ))
            },
        );
        if pending_disk_fault {
            return Ok(ActiveBuildAdmission::Rejected);
        }
        // This lock also serializes completion. Two selectors may have seen
        // the same free-space sample; only durable admission spends its budget.
        if let Err(reason) = self.check_disk_headroom_locked(&active, &state.worker_id, &disk) {
            return Ok(ActiveBuildAdmission::DiskHeadroomRejected(reason));
        }
        {
            let queue = self.queued.read().unwrap_or_else(|e| e.into_inner());
            let owned_row = queue.iter().find(|row| {
                row.local_wrapper_id.is_some() && row.local_wrapper_id == state.local_wrapper_id
            });
            if let Some(claim) = waiter {
                let Some(row) = queue.iter().find(|row| row.id == claim.queue_id) else {
                    return Ok(ActiveBuildAdmission::Rejected);
                };
                if row.waiter_claim != Some(claim.nonce)
                    || row.recovered
                    || row.local_wrapper_id != state.local_wrapper_id
                    || row.hook_pid != state.hook_pid
                    || row.hook_process_identity != state.hook_process_identity
                    || row.project_id != state.project_id
                    || row.command != state.command
                {
                    return Ok(ActiveBuildAdmission::Rejected);
                }
            } else if owned_row.is_some_and(|row| row.selection_contract.is_some()) {
                // A new request cannot steal a queued request's authority, even
                // when a worker became free between the two requests.
                return Ok(ActiveBuildAdmission::Rejected);
            }
        }
        if state
            .local_wrapper_id
            .as_deref()
            .is_some_and(|id| self.wrapper_cancelled(id))
        {
            return Ok(ActiveBuildAdmission::Rejected);
        }
        if state.local_wrapper_id.as_deref().is_some_and(|wrapper| {
            wrapper.is_empty()
                || active
                    .values()
                    .any(|existing| existing.local_wrapper_id.as_deref() == Some(wrapper))
        }) {
            // A durable wrapper identity is a single live execution authority.
            // Allowing the same wrapper onto two workers makes a lost selection
            // reply or retry indistinguishable from duplicate execution.
            return Ok(ActiveBuildAdmission::Rejected);
        }
        // Lanes are separate worker mirrors, locks and targets (bd-sgvod), so
        // a project may hold one active build per lane on a worker.
        let used_lanes: Vec<u32> = active
            .values()
            .filter(|existing| {
                shares_project_lanes(&existing.project_id, &state.project_id)
                    && existing.worker_id == state.worker_id
            })
            .map(|existing| existing.project_lane)
            .collect();
        let project_lanes = project_lane_limit(&state.project_id, project_lanes);
        match (0..project_lanes).find(|lane| !used_lanes.contains(lane)) {
            Some(lane) => state.project_lane = lane,
            None => return Ok(ActiveBuildAdmission::Rejected),
        }
        if state.location == BuildLocation::Remote {
            // A waiter can claim or move a hold while selection is probing.
            // claim_queue_hold takes the active lock before publishing, so a
            // younger request cannot commit ownership across that change.
            if self.queue_hold_against(waiter).as_deref() == Some(state.worker_id.as_str()) {
                return Ok(ActiveBuildAdmission::HeldForOlderWaiter);
            }
            // Overlapping builds on one worker share its free-space drop, so
            // none of them can attribute that growth to itself (bd-wv746).
            for other in active.values_mut().filter(|other| {
                other.location == BuildLocation::Remote && other.worker_id == state.worker_id
            }) {
                other.disk_shared = true;
                state.disk_shared = true;
            }
        }
        active.insert(id, state.clone());
        if let Some(claim) = waiter {
            let mut remaining = self
                .queued
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            remaining.retain(|row| row.id != claim.queue_id);
            self.commit_queue(active, remaining, None, Some(&mut timing))?;
        } else {
            self.persist_ownership(active, edit, Some(&mut timing))?;
        }
        Ok(ActiveBuildAdmission::Admitted(Box::new(state)))
    }

    #[cfg(test)]
    pub(crate) fn reserved_disk_headroom_gib(&self, worker_id: &str) -> u64 {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        reserved_disk_headroom(&active, worker_id, None)
    }

    /// Snapshot effective disk reservations (in GiB) held by active remote builds
    /// on a specific worker, combining authoritative `disk_headroom_gib` (and
    /// recovered-build priors) with any larger pending learned footprint. With a
    /// `disk`, only those of builds that take room from it.
    pub(crate) fn active_disk_reservations_for_worker(
        &self,
        worker_id: &str,
        disk: Option<BuildDisk>,
    ) -> Vec<(u64, f64, String)> {
        self.active_disk_reservations_filtered(Some((worker_id, disk)))
            .into_iter()
            .map(|(build_id, _worker_id, reserved_gb, project_id)| {
                (build_id, reserved_gb, project_id)
            })
            .collect()
    }

    /// Snapshot effective disk reservations (in GiB) held by active remote builds
    /// across all workers: `(build_id, worker_id, reserved_gb, project_id)`.
    pub(crate) fn active_disk_reservations(&self) -> Vec<(u64, String, f64, String)> {
        self.active_disk_reservations_filtered(None)
    }

    fn active_disk_reservations_filtered(
        &self,
        filter: Option<(&str, Option<BuildDisk>)>,
    ) -> Vec<(u64, String, f64, String)> {
        let active_rows: Vec<(u64, String, String, String, f64, f64)> = self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|state| {
                state.location == BuildLocation::Remote
                    && filter.is_none_or(|(worker_id, disk)| {
                        state.worker_id == worker_id
                            && BuildDisk::may_share(disk, state.build_disk())
                    })
            })
            .map(|state| {
                let authoritative = active_disk_reservation_gib(state) as f64;
                let grown = match (state.disk_free_start_gib, state.disk_free_min_gib) {
                    (Some(start), Some(min)) => start.saturating_sub(min) as f64,
                    _ => 0.0,
                };
                (
                    state.id,
                    state.worker_id.clone(),
                    state.project_id.clone(),
                    state.command.clone(),
                    authoritative,
                    grown,
                )
            })
            .collect();

        if active_rows.is_empty() {
            return Vec::new();
        }

        let now = Utc::now().timestamp();
        let book = self.footprints.read().unwrap_or_else(|e| e.into_inner());
        active_rows
            .into_iter()
            .filter_map(
                |(build_id, worker_id, project_id, command, authoritative, grown)| {
                    let pending =
                        Self::learned_footprint_from_book(&book, &project_id, &command, now)
                            .map(|footprint| (footprint - grown).max(0.0))
                            .unwrap_or(0.0);
                    let reserved_gb = authoritative.max(pending);
                    (reserved_gb > 0.0).then_some((build_id, worker_id, reserved_gb, project_id))
                },
            )
            .collect()
    }

    /// Feed a worker's capacity sample into every remote build running there,
    /// each with the figure that its admission compared.
    pub(crate) fn observe_build_sample(&self, worker_id: &str, sample: &DiskCapacityObservation) {
        self.observe_free_space(worker_id, sample.observed_at(), |state| {
            sample.current_free_gib_like(worker_id, state.disk_measured)
        });
    }

    #[cfg(test)]
    pub(crate) fn observe_build_disk(&self, worker_id: &str, free_gib: u64, observed_at: Instant) {
        self.observe_free_space(worker_id, observed_at, |_| Some(free_gib));
    }

    /// Only probes taken after a build's admission can describe its growth.
    fn observe_free_space(
        &self,
        worker_id: &str,
        observed_at: Instant,
        free_gib: impl Fn(&ActiveBuildState) -> Option<u64>,
    ) {
        let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
        for state in active.values_mut().filter(|state| {
            state.location == BuildLocation::Remote
                && state.worker_id == worker_id
                && state.disk_free_start_gib.is_some()
                && observed_at > state.started_at_mono
        }) {
            let Some(free_gib) = free_gib(state) else {
                continue;
            };
            state.disk_free_min_gib = Some(
                state
                    .disk_free_min_gib
                    .map_or(free_gib, |min| min.min(free_gib)),
            );
        }
    }

    /// Exact successful empty-baseline output can establish a small requirement.
    /// Warmed runs and legacy df deltas may raise the cold prior, never lower
    /// it without a separate retained-pool condition. A project family with a
    /// full window of samples replaces a larger cold prior with its own
    /// high-water (bd-e4yxe), except for a command or package set the worker
    /// stopped at its budget. Stopped work gets at least twice that budget. The
    /// project's heaviest run raises it further only if the command names
    /// neither a package set (bd-r7stp) nor a script (bd-n8scr). In a row that
    /// several commands share, an old heavy run stops counting after seven
    /// newer ones (`FootprintBook::shared_estimate_gib`).
    /// An unclassified job measured under its exact command is funded from
    /// that history, never below the cold prior: its family pools unrelated
    /// jobs. While its largest sample is the worker stopping it at its budget,
    /// it is funded like any partial observation, from its family as well. A
    /// job that runs a script has the family of that script.
    pub(crate) fn learned_footprint_gib(&self, project_id: &str, command: &str) -> Option<f64> {
        let now = Utc::now().timestamp();
        let book = self.footprints.read().unwrap_or_else(|e| e.into_inner());
        Self::learned_footprint_from_book(&book, project_id, command, now)
    }

    fn learned_footprint_from_book(
        book: &FootprintBook,
        project_id: &str,
        command: &str,
        now: i64,
    ) -> Option<f64> {
        let cold = cold_job_footprint_gib(command);
        let exact_key = footprint_key(project_id, command);
        let exact = book.admission_estimate_gib(&exact_key, now, cold);
        let exact_stopped = book.high_water_budget_stopped(&exact_key, now);
        if exact.is_some() && !exact_stopped && unclassified_footprint_command(command) {
            // An unclassified job's family, like the legacy per-kind book,
            // pools every unclassified job of the project, so its high-water
            // is the largest of them, not this one. The job's own samples fund
            // it even when none is complete, never below the cold prior.
            return exact;
        }
        // A job whose largest sample is the worker stopping it at its budget
        // proved only that it needs more. A quarter more would be stopped again
        // until the budget climbed past its need, one wasted run per step (a
        // gate row whose own history came from early-ended runs, mt-wqli70).
        // It takes the partial-evidence rule below instead: its own high-water
        // raised to its family's and to the floor for stopped work, until a
        // larger unstopped sample replaces it.
        let family_key = family_footprint_key(project_id, command);
        let legacy_key = legacy_footprint_key(project_id, command);
        let package_key = package_family_footprint_key(project_id, command);
        // An old run of another command no longer speaks for a package set or a
        // project (bd-xpan4.13). The arguments of a script can decide its work,
        // so an unclassified job's rows keep their largest run for 30 days.
        let shared_estimate = |key: &str| {
            if unclassified_footprint_command(command) {
                book.estimate_gib(key, now)
            } else {
                book.shared_estimate_gib(key, now)
            }
        };
        let stopped_at = exact_stopped
            .then(|| book.estimate_gib(&exact_key, now))
            .flatten()
            .into_iter()
            .chain(
                package_key
                    .as_ref()
                    .and_then(|key| book.shared_budget_stop_gib(key, now)),
            )
            .reduce(f64::max);
        // The cold prior guesses for a project nobody has measured. A narrow
        // `cargo test` reserved 30 GiB for builds that grew 1 to 2 GiB, because
        // on a busy worker no sample is ever complete. A stop is never replayed,
        // so the stopped work gets the prior back at once. The prior and the
        // family can both be as small as the budget that was just too small, so
        // the next budget is also at least twice that one (bd-xpan4.3).
        let floor = if let Some(stopped_at) = stopped_at {
            cold.max(stopped_at * STOPPED_GROWTH_FACTOR)
        } else if unclassified_footprint_command(command) {
            cold
        } else {
            book.full_window_estimate_gib(&family_key, now)
                .map_or(cold, |largest| largest.min(cold))
        };
        // A smaller successful build cannot tell us how much the stopped
        // run would have needed. Both exact shortcuts must respect the stop.
        let estimate = exact
            .filter(|_| !exact_stopped && book.has_complete_observation(&exact_key, now))
            .or_else(|| {
                // Narrow Cargo requests use their own package set (bd-e4yxe).
                // The project's heaviest test says little about a set nobody
                // has measured: it asked 49 GiB for the first test of a small
                // crate (bd-xpan4.9). It says no more after a stop. With that
                // figure no worker could take the set, so no run could end the
                // stop (bd-r7stp). The floor above doubles the budget, and a
                // build that needs more asks its worker while it runs.
                //
                // The same goes for a script: one of 38 GiB kept the project's
                // other scripts off every worker with less room, so they never
                // got a measurement of their own (bd-n8scr).
                let script_key = script_family_footprint_key(project_id, command);
                let runs_script = script_key.is_some();
                let project_family = shared_estimate(&family_key);
                let mut family = match package_key.or(script_key) {
                    Some(key) => shared_estimate(&key)
                        .or_else(|| project_family.map(|largest| largest.min(cold))),
                    None => project_family,
                };
                // The older rows of a kind pool every script of the project.
                if !runs_script && rch_common::BuildDiskBudget::has_wide_scope(command) {
                    for key in std::iter::once(unscoped_family_footprint_key(project_id, command))
                        .chain(legacy_scoped_family_footprint_keys(project_id, command))
                    {
                        if let Some(previous) = book.estimate_gib(&key, now) {
                            family = Some(family.map_or(previous, |growth| growth.max(previous)));
                        }
                    }
                }
                // A warmed or partial exact observation is only a lower bound.
                // It cannot overrule larger applicable family evidence.
                book.estimate_gib(&exact_key, now)
                    .into_iter()
                    .chain(family)
                    .reduce(f64::max)
                    .map(|growth| growth.max(floor))
            });
        let legacy = book
            .estimate_gib(&legacy_key, now)
            .map(|growth| growth.max(cold));
        match (estimate, legacy) {
            (Some(current), Some(legacy)) => Some(current.max(legacy)),
            (current, legacy) => current.or(legacy),
        }
    }

    /// Inspect learned evidence without touching active reservations or worker
    /// ownership. Command estimates use the same production admission policy.
    pub fn footprint_snapshot(&self, project: &str, command: Option<&str>) -> FootprintSnapshot {
        // An unclassified command can still be dispatched as an explicit
        // job. Only a project-wide listing should omit the command prior.
        let cold_prior_gib = command.map(cold_job_footprint_gib);
        let (observed_unix, records, learned_gib) = {
            let book = self
                .footprints
                .read()
                .unwrap_or_else(|error| error.into_inner());
            let now = Utc::now().timestamp();
            (
                now,
                book.snapshot_records(project, command, now),
                command.and_then(|command| {
                    Self::learned_footprint_from_book(&book, project, command, now)
                }),
            )
        };
        FootprintSnapshot {
            project: footprint_project(project).to_owned(),
            command: command.map(|command| command.trim().to_owned()),
            observed_unix,
            persistence_enabled: self.persistence_path.is_some(),
            cold_prior_gib,
            learned_gib,
            growth_budget_gib: learned_gib
                .or(cold_prior_gib)
                .map(rch_common::BuildDiskBudget::growth_budget_gib),
            records,
        }
    }

    /// Forget only explicitly selected evidence. A persistent history commits
    /// its candidate book to disk before publishing the reset in memory.
    /// Neither success nor failure changes any live or queued reservation.
    pub fn forget_footprints(
        &self,
        project: &str,
        command: Option<&str>,
    ) -> std::io::Result<FootprintReset> {
        validate_selection(project, command)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let mut book = self
            .footprints
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let mut candidate = book.clone();
        let mut reset = candidate.forget_selection(project, command);
        if reset.removed_entries == 0 {
            // Do not replace an unreadable on-disk book with an empty no-op.
            return Ok(reset);
        }
        if let Some(path) = self.persistence_path.as_deref().map(footprint_path) {
            candidate.persist(&path)?;
            reset.persisted = true;
        }
        *book = candidate;
        Ok(reset)
    }

    /// Candidate-specific incremental evidence is a conditional alternative
    /// to cold sizing, not a reduction of the project's cold high-water mark.
    pub(crate) fn learned_warm_footprint(
        &self,
        project_id: &str,
        command: &str,
        endpoint: &WorkerEndpointIdentity,
    ) -> Option<(f64, [Option<rch_common::BuildDiskPool>; 8])> {
        let key = warm_footprint_key(project_id, command, endpoint);
        self.footprints
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .warm_estimate(&key, Utc::now().timestamp())
    }

    /// Footprint learning ignores builds whose remote command never started
    /// (preparation-only completions), so fixtures that seed a footprint must
    /// first report the execute phase, as the hook does at remote exec start.
    #[cfg(test)]
    pub(crate) fn record_test_remote_execution(&self, state: &ActiveBuildState) {
        self.record_build_heartbeat(BuildHeartbeatRequest {
            build_id: state.id,
            worker_id: rch_common::WorkerId::new(&state.worker_id),
            hook_pid: None,
            local_wrapper_id: state.local_wrapper_id.clone(),
            remote_pgid_file: None,
            room_held: false,
            phase: BuildHeartbeatPhase::Execute,
            detail: None,
            progress_counter: Some(1),
            progress_percent: None,
        })
        .expect("completed build fixture entered execution");
    }

    /// Diagnostic estimate only: this never releases an active reservation.
    /// Learned growth minus a worker's observed drop is not admission credit.
    #[cfg(test)]
    pub(crate) fn pending_footprint_gib(&self, worker_id: &str) -> f64 {
        let builds: Vec<(String, String, f64)> = self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|state| state.location == BuildLocation::Remote && state.worker_id == worker_id)
            .map(|state| {
                let grown = match (state.disk_free_start_gib, state.disk_free_min_gib) {
                    (Some(start), Some(min)) => start.saturating_sub(min) as f64,
                    _ => 0.0,
                };
                (state.project_id.clone(), state.command.clone(), grown)
            })
            .collect();
        builds
            .into_iter()
            .filter_map(|(project, command, grown)| {
                self.learned_footprint_gib(&project, &command)
                    .map(|footprint| (footprint - grown).max(0.0))
            })
            .sum()
    }

    /// Attribute allocations to this invocation, never to the retained pool's
    /// entire history. Only a successful observation with an empty baseline
    /// establishes complete cold evidence; a warmed run alone retains the cold
    /// prior unless a separate, exact retained-pool proof qualifies a warm
    /// allowance.
    /// Total-only receipts cannot establish either kind of evidence. Growth
    /// without an observation and eligible unshared filesystem deltas remain
    /// incomplete lower bounds; neither can prove a successful cold footprint.
    /// The growth comes first: other machines' builds write to the same disk.
    fn learn_footprint(
        &self,
        state: &ActiveBuildState,
        exit_code: i32,
        disk_peak_output_bytes: Option<u64>,
        disk_growth: Option<DiskGrowth>,
        disk_observation: Option<rch_common::BuildDiskObservation>,
        cancelled: bool,
    ) {
        if !state.remote_command_started() {
            return;
        }
        let now = Utc::now().timestamp();
        let mut book = self.footprints.write().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        let observation = disk_observation.filter(|observation| {
            !cancelled
                && exit_code != 130
                && state
                    .worker_endpoint
                    .as_ref()
                    .is_none_or(|endpoint| !endpoint.source_was_retargeted())
                && disk_peak_output_bytes
                    .is_some_and(|peak| peak > 0 && observation.valid_for_peak(peak))
        });
        if let Some(endpoint) = state.worker_endpoint.as_ref() {
            let key = warm_footprint_key(
                &state.project_id,
                &state.command,
                &WorkerEndpointIdentity::from_config(&endpoint.config),
            );
            if let Some(observation) = observation {
                book.record_pool(&key, &observation, now, exit_code == 0);
                changed = true;
            } else {
                changed |= book.invalidate_pools(&key);
            }
        }
        // Cancelled output cannot establish a complete cold or warm build.
        // Its former warm anchor was invalidated before this early return.
        if cancelled || exit_code == 130 {
            if changed {
                self.persist_footprints(&mut book, now);
            }
            return;
        }
        let unshared_df = if !state.disk_shared
            && state
                .worker_endpoint
                .as_ref()
                .is_none_or(|endpoint| !endpoint.source_was_retargeted())
        {
            state
                .disk_free_start_gib
                .zip(state.disk_free_min_gib)
                .map(|(start, min)| start.saturating_sub(min) as f64)
        } else {
            None
        };
        // A worker's free-space counter includes every writer on its filesystem.
        // Keep that bound for its conditional pool above, but do not export a
        // known neighbour's possible allocation into the project's cold history.
        let cold_sample = observation
            .zip(disk_peak_output_bytes)
            .map(|(sample, peak)| {
                if !state.disk_shared {
                    return (sample.additional_bytes(), sample.baseline_output_bytes == 0);
                }
                let output_added = sample
                    .peak_added_output_bytes
                    .max(peak - sample.baseline_output_bytes);
                let non_pool_baseline =
                    sample.baseline_output_bytes - sample.baseline_pool.retained_bytes;
                // Concurrent cleanup can mask allocations outside the scanned
                // roots, even when free space did not fall. This is a lower bound.
                (non_pool_baseline.saturating_add(output_added), false)
            });
        let attributed_growth = cold_sample.map(|(growth, _)| growth).or_else(|| {
            disk_growth.map(DiskGrowth::bytes).filter(|_| {
                state
                    .worker_endpoint
                    .as_ref()
                    .is_some_and(|endpoint| !endpoint.source_was_retargeted())
            })
        });
        let growth = attributed_growth
            .map(|bytes| (bytes as f64 / rch_common::BuildDiskBudget::GIB as f64).max(1.0))
            .or(unshared_df);
        let complete = exit_code == 0 && cold_sample.is_some_and(|(_, complete)| complete);
        // The worker's disk supervisor stops a build whose growth passes its
        // reservation and reports that growth with exit 137. A floor stop
        // caused by other writers usually ends below the reservation.
        let budget_stopped = exit_code == 137
            && state.disk_headroom_gib > 0
            && disk_growth.is_some_and(|growth| {
                matches!(growth, DiskGrowth::Stopped(bytes)
                    if bytes >= u64::from(state.disk_headroom_gib) * rch_common::BuildDiskBudget::GIB)
            });
        if budget_stopped {
            // Nothing else in this log says that a worker stopped a build, or
            // whether the budget it outgrew was a warm one (bd-66vo4).
            warn!(
                build_id = state.id,
                "Worker {} stopped build {} for {}: it grew {:.1} GiB, past its {} disk budget of {} GiB",
                state.worker_id,
                state.id,
                state.project_id,
                disk_growth.map_or(0, DiskGrowth::bytes) as f64
                    / rch_common::BuildDiskBudget::GIB as f64,
                if state.has_warm_disk_budget() {
                    "warm"
                } else {
                    "cold"
                },
                state.disk_headroom_gib,
            );
        }
        if let Some(growth) = growth {
            let exact_key = footprint_key(&state.project_id, &state.command);
            let family_key = family_footprint_key(&state.project_id, &state.command);
            changed |= if budget_stopped {
                book.record_budget_stop(&exact_key, growth, now)
            } else {
                book.record(&exact_key, growth, now, complete)
            };
            changed |= book.record(&family_key, growth, now, false);
            if let Some(package_key) =
                package_family_footprint_key(&state.project_id, &state.command)
            {
                // A stop stays marked here: it sends the package set back to
                // the project-wide family until a larger build or several
                // smaller ones have finished.
                changed |= if budget_stopped {
                    book.record_budget_stop(&package_key, growth, now)
                } else {
                    book.record_finished_in_set(&package_key, growth, now)
                };
            } else if let Some(script_key) =
                script_family_footprint_key(&state.project_id, &state.command)
            {
                changed |= book.record(&script_key, growth, now, false);
            }
            debug!(
                build_id = state.id,
                project = %state.project_id,
                worker = %state.worker_id,
                growth_gib = growth,
                complete,
                budget_stopped,
                "learned attributed remote build disk allocation"
            );
        }
        if changed {
            self.persist_footprints(&mut book, now);
        }
    }

    /// Learn what a build's largest process, or all of them, held. Unlike the
    /// disk figures it holds whatever became of the build: one that was killed
    /// for memory needs at least as much the next time (bd-4uo9p).
    pub(crate) fn learn_memory(&self, state: &ActiveBuildState, of: MemoryOf, bytes: u64) {
        let now = Utc::now().timestamp();
        let mut book = self.footprints.write().unwrap_or_else(|e| e.into_inner());
        if book.record_memory(of, &state.project_id, &state.command, bytes, now) {
            self.persist_footprints(&mut book, now);
        }
    }

    /// The bytes that this command is known to need.
    pub(crate) fn known_memory(
        &self,
        of: MemoryOf,
        project_id: &str,
        command: &str,
    ) -> Option<u64> {
        let book = self.footprints.read().unwrap_or_else(|e| e.into_inner());
        book.known_memory(of, project_id, command, Utc::now().timestamp())
    }

    fn persist_footprints(&self, book: &mut FootprintBook, now: i64) {
        book.prune(now);
        if let Some(path) = self.persistence_path.as_deref().map(footprint_path)
            && let Err(error) = book.persist(&path)
        {
            warn!(path = %path.display(), %error, "could not persist build footprints");
        }
    }

    /// Slots of this daemon's builds that the ledger of `worker_id` counts:
    /// those whose command runs there (from a moment later, see
    /// `DiskCapacityObservation::ledger_cpu`), and those whose room the worker
    /// holds during the upload. Any other uploading build is not in the ledger
    /// yet, and one copying its results back no longer is.
    pub(crate) fn running_slots(&self, worker_id: &str) -> u32 {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        active
            .values()
            .filter(|state| {
                state.location == BuildLocation::Remote
                    && state.worker_id == worker_id
                    && match state.heartbeat_phase {
                        BuildHeartbeatPhase::SyncUp => state.worker_holds_room(),
                        BuildHeartbeatPhase::Execute => true,
                        _ => false,
                    }
            })
            .fold(0, |slots, state| slots.saturating_add(state.slots))
    }

    /// Target pools of this daemon's clean-overlay builds on `worker_id`, in
    /// whatever phase: each has the pool's source folder, or waits for it.
    pub(crate) fn overlay_pools(&self, worker_id: &str) -> HashSet<String> {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        active
            .values()
            .filter(|state| state.worker_id == worker_id)
            .filter_map(|state| {
                rch_common::pooled_target_key::overlay_build_pool(&state.project_id)
            })
            .map(str::to_owned)
            .collect()
    }

    /// Advisory selection uses the same budget and completion boundary checked
    /// again by authoritative admission under the same ownership lock.
    #[cfg(test)]
    pub(crate) fn check_disk_headroom(
        &self,
        worker_id: &str,
        disk: &DiskHeadroomAdmission,
    ) -> Result<(), DiskHeadroomRejection> {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        self.check_disk_headroom_locked(&active, worker_id, disk)
    }

    /// Classify a refusal for the durable wait queue without weakening the
    /// admission check. The ownership lock keeps reservations and completion
    /// cutoffs consistent while asking whether this request fits on its own.
    pub(crate) fn disk_headroom_availability(
        &self,
        worker_id: &str,
        disk: &DiskHeadroomAdmission,
    ) -> DiskHeadroomAvailability {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        let Err(failure) = self.check_disk_headroom_locked(&active, worker_id, disk) else {
            return DiskHeadroomAvailability::Available;
        };
        match failure {
            DiskHeadroomRejection::Insufficient { .. }
            | DiskHeadroomRejection::CargoCacheFull { .. }
                if (disk.charges_held_reservations()
                    || builds_on_disk(&active, worker_id, disk.disk())
                        .next()
                        .is_some())
                    && disk
                        .without_held_reservations()
                        .check_after_completion(worker_id, 0, 0, None)
                        .is_ok() =>
            {
                // The real check already validated the completion cutoff. Use
                // this request's floor: a larger competing floor retires with
                // that owner, just like its whole growth reservation. Room the
                // worker holds for other dispatchers expires the same way.
                DiskHeadroomAvailability::Reserved(failure)
            }
            DiskHeadroomRejection::Stale if disk.last_sample_fits_alone(worker_id) => {
                // The sample is past its completion fence, age or generation,
                // but last showed room for this request by itself. Only an
                // existing durable waiter may wait for the next probe; neither
                // new requests nor authoritative admission trust it. A probe
                // that is late or failing on a worker health still lists must
                // not refuse a request inside its own queue deadline
                // (bd-cdlw9: 1 h 44 min queued on trj, then RCH-I001).
                DiskHeadroomAvailability::AwaitingProbe(failure)
            }
            _ => DiskHeadroomAvailability::Unavailable(failure),
        }
    }

    fn check_disk_headroom_locked(
        &self,
        active: &HashMap<u64, ActiveBuildState>,
        worker_id: &str,
        disk: &DiskHeadroomAdmission,
    ) -> Result<(), DiskHeadroomRejection> {
        if (disk.requested_gib > 0 || disk.floor_gib > 0) && self.ownership_failed() {
            return Err(DiskHeadroomRejection::Unknown);
        }
        let own = own_disk_charges(active, worker_id, disk);
        let disk = DiskHeadroomAdmission {
            floor_gib: own.floor_gib,
            ..disk.clone()
        };
        disk.check_after_completion(
            worker_id,
            own.reserved_gib,
            own.pending_gib,
            self.disk_budget_completed(worker_id),
        )
    }

    fn disk_budget_completed(&self, worker_id: &str) -> Option<Instant> {
        self.disk_budget_completed_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(worker_id)
            .copied()
    }

    /// Whether this request would not fit on the worker even if every build of
    /// this daemon left it: other dispatchers' builds take the space, and a
    /// queue hold cannot make them leave (bd-8oubc). A stale sample does not
    /// say so.
    ///
    /// All budgets of this daemon's builds come off the ledger in full. It does
    /// not tell how much of them is written, and it can have an uploading build
    /// before this daemon knows that. Too much taken off only keeps a hold that
    /// does not help, until those builds end. Too little would count this
    /// daemon's own builds as others'.
    pub(crate) fn disk_filled_by_others(
        &self,
        worker_id: &str,
        disk: &DiskHeadroomAdmission,
    ) -> bool {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        let own = own_disk_charges(&active, worker_id, disk);
        let others = disk.without_reservations_of(own.reserved_gib);
        matches!(
            others.check_after_completion(worker_id, 0, 0, self.disk_budget_completed(worker_id)),
            Err(DiskHeadroomRejection::Insufficient { .. }
                | DiskHeadroomRejection::CargoCacheFull { .. })
        )
    }

    /// The inverse of [`Self::check_disk_headroom_locked`] for a build its
    /// worker refused before launch: the least space the worker's own ledger
    /// must hold beyond this daemon's reservations there (other dispatchers'
    /// live budgets, or a larger floor) for `sampled_free_gib`, the space
    /// admission funded the refused build from, to have been short. Call it
    /// after the refused build left the active set.
    pub(crate) fn unseen_disk_reservation_gib(
        &self,
        worker_id: &str,
        sampled_free_gib: u64,
        refused: &RefusedDiskPlacement,
    ) -> u64 {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        let floor_gib = builds_on_disk(&active, worker_id, refused.disk)
            .map(|state| state.disk_floor_gib)
            .fold(refused.floor_gib, u64::max);
        sampled_free_gib.saturating_add(1).saturating_sub(
            reserved_disk_headroom(&active, worker_id, refused.disk)
                .saturating_add(refused.growth_gib.into())
                .saturating_add(floor_gib),
        )
    }

    /// Record a heartbeat/progress update for an active build.
    ///
    /// Returns the updated active state if the build exists.
    pub fn record_build_heartbeat(
        &self,
        heartbeat: BuildHeartbeatRequest,
    ) -> Option<ActiveBuildState> {
        let mut timing = OwnershipTiming::new("heartbeat", heartbeat.build_id);
        self.update_heartbeat(heartbeat, self.journal.edit.try_lock().ok(), &mut timing)
    }

    fn update_heartbeat(
        &self,
        heartbeat: BuildHeartbeatRequest,
        edit: Option<MutexGuard<'_, ()>>,
        timing: &mut OwnershipTiming,
    ) -> Option<ActiveBuildState> {
        if self.ownership_failed() {
            return None;
        }
        let now = Instant::now();
        let now_rfc3339 = Utc::now().to_rfc3339();

        let mut active = self.active_write_for_update(Some(timing));
        let state = active.get_mut(&heartbeat.build_id)?;

        // Ignore worker mismatch updates to avoid cross-build contamination.
        if state.worker_id != heartbeat.worker_id.as_str() {
            return None;
        }

        // A durable identity can never be replaced or omitted when reattaching.
        if state.local_wrapper_id.is_some() && state.local_wrapper_id != heartbeat.local_wrapper_id
        {
            return None;
        }
        if state.recovered && state.local_wrapper_id.is_none() {
            return None;
        }
        if heartbeat.remote_pgid_file.as_ref().is_some_and(|path| {
            state
                .remote_pgid_file
                .as_ref()
                .is_some_and(|recorded| recorded != path)
        }) {
            return None;
        }
        // A heartbeat describes the original wrapper; it is not a process
        // handoff. A delayed message can outlive that process and its PID can
        // already belong to somebody else. Never capture the new occupant's
        // identity or replace the recorded PID from the message.
        if heartbeat
            .hook_pid
            .filter(|pid| *pid > 0)
            .is_some_and(|pid| pid != state.hook_pid)
        {
            return None;
        }
        if let Some(identity) = state.hook_process_identity.as_ref()
            && process_identity(state.hook_pid).as_ref() != Some(identity)
        {
            return None;
        }
        if state.recovered && state.hook_process_identity.is_none() {
            return None;
        }
        let identity_changed = heartbeat
            .local_wrapper_id
            .as_ref()
            .is_some_and(|wrapper| state.local_wrapper_id.as_ref() != Some(wrapper))
            || heartbeat
                .remote_pgid_file
                .as_ref()
                .filter(|path| !path.trim().is_empty())
                .is_some_and(|path| state.remote_pgid_file.as_ref() != Some(path));
        // A new execution phase or process identity transfers recovery
        // evidence. Revalidate it after a concurrent terminal/queue move.
        // Ordinary progress never waits for the move or the writer.
        if edit.is_none() && (identity_changed || state.heartbeat_phase != heartbeat.phase) {
            drop(active);
            let edit = timing.lock(|| self.journal.edit());
            return self.update_heartbeat(heartbeat, Some(edit), timing);
        }
        if let Some(local_wrapper_id) = heartbeat.local_wrapper_id {
            state.local_wrapper_id = Some(local_wrapper_id);
        }
        if let Some(remote_pgid_file) = heartbeat
            .remote_pgid_file
            .filter(|path| !path.trim().is_empty())
        {
            state.remote_pgid_file = Some(remote_pgid_file);
        }

        let previous_phase = state.heartbeat_phase.clone();
        let previous_counter = state.heartbeat_counter;
        let previous_percent = state.heartbeat_percent;
        let previous_detail = state.heartbeat_detail.clone();

        // A launch takes over the room that its worker still holds, so probes
        // since the hold go on counting. A hold lost before the launch does not
        // carry over, and neither does one that ends without a launch.
        let was_in_ledger = state.remote_command_started()
            || (heartbeat.room_held && state.disk_budget_in_ledger());
        state.heartbeat_phase = heartbeat.phase;
        state.room_held = heartbeat.room_held;
        if !was_in_ledger && state.disk_budget_in_ledger() {
            state.disk_launch_reported_at = Some(Instant::now());
        }
        state.heartbeat_detail = heartbeat.detail;
        if let Some(counter) = heartbeat.progress_counter {
            state.heartbeat_counter = state.heartbeat_counter.max(counter);
        }
        if let Some(percent) = heartbeat.progress_percent {
            // `f64::clamp` returns NaN when given NaN — so a worker sending
            // `NaN` would poison the heartbeat state, making every
            // subsequent percent comparison `false` (NaN never compares >)
            // and leaving status displays to render "NaN%". Drop invalid
            // values silently; a progress report with no number is better
            // than a stuck progress bar for the rest of the build.
            if percent.is_finite() {
                state.heartbeat_percent = Some(percent.clamp(0.0, 100.0));
            }
        }
        state.heartbeat_count = state.heartbeat_count.saturating_add(1);
        state.last_heartbeat_at = now_rfc3339.clone();
        state.last_heartbeat_mono = now;
        state.recovered_heartbeat_age_floor = Duration::ZERO;

        // Progress evidence can come from phase transitions, increasing counters,
        // percent improvements, or detail updates.
        let counter_progressed = state.heartbeat_counter > previous_counter;
        let percent_progressed = match (previous_percent, state.heartbeat_percent) {
            (Some(before), Some(after)) => after > before + f64::EPSILON,
            (None, Some(_)) => true,
            _ => false,
        };
        let detail_changed = state.heartbeat_detail != previous_detail;
        let phase_changed = state.heartbeat_phase != previous_phase;

        if counter_progressed || percent_progressed || detail_changed || phase_changed {
            state.last_progress_at = now_rfc3339;
            state.last_progress_mono = now;
            state.recovered_progress_age_floor = Duration::ZERO;
        }

        let updated = state.clone();
        let Some(edit) = edit else {
            return Some(updated);
        };
        let mut persisted = self
            .heartbeat_persisted
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        persisted.retain(|id, _| active.contains_key(id));
        let due = identity_changed
            || phase_changed
            || persisted
                .get(&heartbeat.build_id)
                .is_none_or(|at| now.duration_since(*at) >= HEARTBEAT_PERSIST_INTERVAL);
        if due {
            persisted.insert(heartbeat.build_id, now);
            drop(persisted);
            let result = if identity_changed || phase_changed {
                self.persist_ownership(active, edit, Some(timing))
            } else {
                // This checkpoint changes no authority. The writer will
                // close admission and surface any failure on the next beat.
                self.snapshot_ownership(
                    &active,
                    None,
                    &self.queued.read().unwrap_or_else(|e| e.into_inner()),
                    None,
                )
                .map(|_| ())
            };
            if let Err(error) = result {
                warn!("Unable to persist build heartbeat: {error}");
                return None;
            }
        }
        Some(updated)
    }

    /// Transfer deduplication evidence to the active owner before retiring a
    /// worker bypass. Both paths take the bypass store lock before this lock.
    /// Completed and unrelated owners need no entry, including fresh builds
    /// with the same worker or an ID reused by an imported ownership journal.
    pub(crate) fn retain_cancel_incidents(
        &self,
        record: &rch_common::BypassRecord,
    ) -> std::io::Result<()> {
        let Some(json) = record.details.get("process_observation_incidents") else {
            return Ok(());
        };
        let incidents: HashSet<String> = serde_json::from_str(json)?;
        let _edit = self.journal.edit();
        let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
        let mut changed = Vec::new();
        for owner in active.values_mut() {
            if !owner.cancel_incident_retired
                && owner.worker_id == record.worker_id
                && incidents.contains(&format!("cancel:{}:{}", owner.id, owner.started_at))
            {
                owner.cancel_incident_retired = true;
                changed.push(owner.id);
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        if let Err(error) = self.commit_in_place(active) {
            let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
            for id in changed {
                active
                    .get_mut(&id)
                    .expect("active lock is held")
                    .cancel_incident_retired = false;
            }
            return Err(error);
        }
        Ok(())
    }

    /// Record the latest stuck-detector evidence snapshot for an active build.
    pub fn record_stuck_detector_snapshot(
        &self,
        build_id: u64,
        snapshot: StuckDetectorSnapshot,
    ) -> Option<ActiveBuildState> {
        let now_rfc3339 = Utc::now().to_rfc3339();
        let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
        let state = active.get_mut(&build_id)?;

        state.detector_hook_alive = snapshot.hook_alive;
        state.detector_heartbeat_stale = snapshot.heartbeat_stale;
        state.detector_progress_stale = snapshot.progress_stale;
        state.detector_confidence = snapshot.confidence.clamp(0.0, 1.0);
        state.detector_build_age_secs = snapshot.build_age_secs;
        state.detector_slots_owned = snapshot.slots_owned;
        state.detector_last_evaluated_at = Some(now_rfc3339);

        Some(state.clone())
    }

    /// Complete an active build, moving it into history.
    pub fn finish_active_build(
        &self,
        build_id: u64,
        exit_code: i32,
        duration_ms: Option<u64>,
        bytes_transferred: Option<u64>,
        timing: Option<CommandTimingBreakdown>,
    ) -> Option<BuildRecord> {
        let state = self.active_build(build_id)?;
        self.complete_durable(
            build_id,
            &state.worker_id,
            state.local_wrapper_id.as_deref(),
            BuildCompletion {
                exit_code,
                duration_ms,
                bytes_transferred,
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                timing,
                cancellation: None,
            },
        )
        .expect("persist terminal ownership before release")
        .map(|(_, record)| record)
    }

    /// Cancel an active build, moving it into history with a cancel exit code.
    pub fn cancel_active_build(
        &self,
        build_id: u64,
        bytes_transferred: Option<u64>,
        cancellation: Option<BuildCancellationMetadata>,
    ) -> Option<BuildRecord> {
        let state = self.active_build(build_id)?;
        self.complete_durable(
            build_id,
            &state.worker_id,
            state.local_wrapper_id.as_deref(),
            BuildCompletion {
                exit_code: 130,
                duration_ms: None,
                bytes_transferred,
                disk_peak_output_bytes: None,
                disk_peak_growth_bytes: None,
                disk_observation: None,
                timing: None,
                cancellation,
            },
        )
        .expect("persist terminal ownership before release")
        .map(|(_, record)| record)
    }

    /// Get a specific active build by ID.
    pub fn active_build(&self, build_id: u64) -> Option<ActiveBuildState> {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&build_id)
            .cloned()
    }

    /// Get all active builds.
    pub fn active_builds(&self) -> Vec<ActiveBuildState> {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Check whether a worker already has an active build for the same project.
    pub fn has_active_build_for_project_on_worker(
        &self,
        project_id: &str,
        worker_id: &str,
    ) -> bool {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|state| state.project_id == project_id && state.worker_id == worker_id)
    }

    /// Active builds that share `project_id`'s lanes, per worker (bd-sgvod).
    pub(crate) fn project_lane_occupancy(
        &self,
        project_id: &str,
    ) -> HashMap<String, ProjectLaneOccupancy> {
        let mut occupancy = HashMap::new();
        for state in self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|state| shares_project_lanes(&state.project_id, project_id))
        {
            let wrapper = state
                .local_wrapper_id
                .as_deref()
                .filter(|id| canonical_wrapper(id));
            let entry =
                occupancy
                    .entry(state.worker_id.clone())
                    .or_insert_with(|| ProjectLaneOccupancy {
                        count: 0,
                        build_id: state.id,
                        local_wrapper_id: wrapper.map(str::to_owned),
                    });
            entry.count += 1;
            // Prefer a journal the operator can inspect. Use a stable tie
            // breaker independent of hash iteration order.
            if (wrapper.is_none(), state.id) < (entry.local_wrapper_id.is_none(), entry.build_id) {
                entry.build_id = state.id;
                entry.local_wrapper_id = wrapper.map(str::to_owned);
            }
        }
        occupancy
    }

    /// Return worker IDs currently running an active build for the given project.
    pub fn active_workers_for_project(&self, project_id: &str) -> HashSet<String> {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|state| state.project_id == project_id)
            .map(|state| state.worker_id.clone())
            .collect()
    }

    /// Workers fenced for `project_id` by a failed build whose client lease
    /// still owns worker source. `owns_source(wrapper)` reads that lease; a
    /// fence ends when it answers no, or after [`SOURCE_FENCE_MAX_AGE`].
    #[cfg(test)]
    pub fn source_fenced_workers(
        &self,
        project_id: &str,
        owns_source: impl Fn(&str) -> bool,
    ) -> HashSet<String> {
        self.source_fence_owners(project_id, owns_source)
            .into_keys()
            .collect()
    }

    /// One still-owning wrapper per excluded worker, in fence creation order.
    /// A recovery command for any one of these wrappers addresses a real hold.
    pub fn source_fence_owners(
        &self,
        project_id: &str,
        owns_source: impl Fn(&str) -> bool,
    ) -> HashMap<String, String> {
        let candidates: Vec<SourceFence> = {
            let mut fences = self.source_fences.lock().unwrap_or_else(|e| e.into_inner());
            fences.retain(|fence| fence.created.elapsed() < SOURCE_FENCE_MAX_AGE);
            fences
                .iter()
                .filter(|fence| fence.project_id == project_id)
                .cloned()
                .collect()
        };
        if candidates.is_empty() {
            return HashMap::new();
        }
        // Lease reads happen outside the lock.
        let (held, released): (Vec<_>, Vec<_>) = candidates
            .into_iter()
            .partition(|fence| owns_source(&fence.wrapper));
        if !released.is_empty() {
            self.source_fences
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|fence| {
                    !released.iter().any(|gone| {
                        gone.build_id == fence.build_id
                            && gone.wrapper == fence.wrapper
                            && gone.worker_id == fence.worker_id
                    })
                });
        }
        let mut owners = HashMap::new();
        for fence in held {
            owners.entry(fence.worker_id).or_insert(fence.wrapper);
        }
        owners
    }

    /// Keep `project_id` off `worker_id`: its live checkout refused a sync.
    pub fn fence_live_checkout(&self, project_id: &str, worker_id: &str) {
        if project_id.is_empty() || worker_id.is_empty() {
            return;
        }
        let updated = {
            let mut fences = self
                .live_checkout_fences
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            fences.retain(|_, created| created.elapsed() < LIVE_CHECKOUT_FENCE_MAX_AGE);
            let key = (project_id.to_owned(), worker_id.to_owned());
            if !fences.contains_key(&key) && fences.len() >= SOURCE_FENCE_LIMIT {
                return;
            }
            fences.insert(key, Instant::now());
            true
        };
        if updated {
            self.persist_live_checkout_fences();
        }
    }

    /// Persist advisory live-checkout fences to a sibling sidecar file so a
    /// daemon restart or upgrade does not immediately re-route projects back
    /// onto dual-role live-checkout hosts (`bd-1tash`).
    fn persist_live_checkout_fences(&self) {
        let Some(history_path) = self.persistence_path.as_deref() else {
            return;
        };
        let _io_guard = self
            .history_io_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now_unix = Utc::now().timestamp();
        let snapshot = {
            let mut fences = self
                .live_checkout_fences
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            fences.retain(|_, created| created.elapsed() < LIVE_CHECKOUT_FENCE_MAX_AGE);
            let mut entries: Vec<PersistedLiveCheckoutFence> = fences
                .iter()
                .map(|((project_id, worker_id), created)| {
                    let elapsed = i64::try_from(created.elapsed().as_secs()).unwrap_or(i64::MAX);
                    PersistedLiveCheckoutFence {
                        project_id: project_id.clone(),
                        worker_id: worker_id.clone(),
                        fenced_at_unix_secs: now_unix.saturating_sub(elapsed),
                    }
                })
                .collect();
            entries.sort_by(|a, b| {
                a.project_id
                    .cmp(&b.project_id)
                    .then_with(|| a.worker_id.cmp(&b.worker_id))
            });
            PersistedLiveCheckoutFences {
                version: LIVE_CHECKOUT_FENCES_VERSION,
                fences: entries,
            }
        };
        let path = live_checkout_fence_path(history_path);
        if let Err(error) = write_live_checkout_fences_atomic(&path, &snapshot) {
            warn!(
                path = %path.display(),
                %error,
                "Failed to persist advisory live-checkout fences"
            );
        }
    }

    /// Workers whose live checkout of `project_id` refused a recent sync.
    pub fn live_checkout_fenced_workers(&self, project_id: &str) -> HashSet<String> {
        let mut fences = self
            .live_checkout_fences
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        fences.retain(|_, created| created.elapsed() < LIVE_CHECKOUT_FENCE_MAX_AGE);
        fences
            .keys()
            .filter(|(project, _)| project == project_id)
            .map(|(_, worker)| worker.clone())
            .collect()
    }

    /// Keep `project_id` off `worker_id` while another owner holds its source.
    pub fn fence_source_busy(&self, project_id: &str, worker_id: &str) {
        let mut fences = self
            .source_busy_fences
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        fences.retain(|_, created| created.elapsed() < SOURCE_BUSY_FENCE_MAX_AGE);
        if fences.len() >= SOURCE_FENCE_LIMIT {
            return;
        }
        fences.insert(
            (project_id.to_owned(), worker_id.to_owned()),
            Instant::now(),
        );
    }

    /// Workers where another owner recently held `project_id`'s source.
    pub fn source_busy_fenced_workers(&self, project_id: &str) -> HashSet<String> {
        self.source_busy_workers_matching(|project| project == project_id)
    }

    /// Clean-overlay jobs have unique ownership IDs but may reuse the same
    /// pair. Another invocation's refusal is only a preference: the toolchain,
    /// features or source layout could select a different pool (bd-d9w5j).
    /// A job of the same pool uses the same pair even when it was started from
    /// another folder of the repository, which gives it another project name.
    pub(crate) fn source_busy_overlay_workers(&self, project_id: &str) -> HashSet<String> {
        use rch_common::pooled_target_key::overlay_build_pool;
        let base = footprint_project(project_id);
        let Some(pool) = overlay_build_pool(project_id) else {
            return HashSet::new();
        };
        self.source_busy_workers_matching(|project| {
            overlay_build_pool(project)
                .is_some_and(|other| other == pool || footprint_project(project) == base)
        })
    }

    fn source_busy_workers_matching(&self, matches: impl Fn(&str) -> bool) -> HashSet<String> {
        let mut fences = self
            .source_busy_fences
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        fences.retain(|_, created| created.elapsed() < SOURCE_BUSY_FENCE_MAX_AGE);
        fences
            .keys()
            .filter(|(project, _)| matches(project))
            .map(|(_, worker)| worker.clone())
            .collect()
    }

    /// Publish permanent topology evidence before the refusing attempt can
    /// release its reservation. Only that attempt's exact pre-execution owner
    /// may do so; a duplicate release cannot invent a new terminal fault.
    pub(crate) fn record_source_topology_mismatch(
        &self,
        build_id: u64,
        worker_id: &str,
        wrapper: Option<&str>,
        mismatch: &rch_common::SourceTopologyMismatch,
    ) -> std::io::Result<()> {
        mismatch
            .validate()
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let _edit = self.journal.edit();
        let mut active = self
            .active
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let Some(state) = active.get_mut(&build_id) else {
            let terminal = self
                .terminal
                .read()
                .unwrap_or_else(|error| error.into_inner());
            if terminal.get(&build_id).is_some_and(|receipt| {
                receipt.record.worker_id.as_deref() == Some(worker_id)
                    && receipt.local_wrapper_id.as_deref() == wrapper
                    && (receipt.source_topology_mismatch.as_ref() == Some(mismatch)
                        // Cancellation may win the completion race before a
                        // delayed refusal arrives. Its receipt is authoritative;
                        // acknowledge it without inventing a new exclusion.
                        || receipt.record.exit_code == 130
                        || receipt.record.cancellation.is_some())
            }) {
                return Ok(());
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "terminal source topology report differs from the original owner-validated refusal",
            ));
        };
        if state.worker_id != worker_id || state.local_wrapper_id.as_deref() != wrapper {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "source topology report ownership mismatch",
            ));
        }
        if state.location != BuildLocation::Remote || state.remote_command_started() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "source topology refusal must precede remote command execution",
            ));
        }
        if self.ownership_failed() {
            return Err(std::io::Error::other(
                "durable ownership uncertain; restart required",
            ));
        }
        if state
            .requested_source_topology
            .as_ref()
            .is_some_and(|topology| topology != &mismatch.topology)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "source topology report differs from the admitted namespace",
            ));
        }
        if let Some(original) = &state.source_topology_mismatch {
            return if original == mismatch {
                Ok(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "source topology refusal changed before release",
                ))
            };
        }
        if state.requested_source_topology.is_none() {
            // An older admitted row has no scope proof and may predate saved
            // endpoint coordinates too. Retain its refusal for truthful
            // completion and duplicate release, without granting new authority
            // to exclude any mapping or endpoint.
            state.source_topology_mismatch = Some(mismatch.clone());
            return self.commit_in_place(active);
        }
        let endpoint = state.worker_endpoint.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "source topology refusal requires the admitted worker endpoint",
            )
        })?;
        if endpoint.source_was_retargeted() {
            // A known retarget invalidates this runtime observation even if
            // the coordinates later return (ABA). Retain the refusal before
            // restart can lose that evidence, so completion and duplicate
            // release stay truthful without excluding a replacement endpoint.
            state.source_topology_mismatch = Some(mismatch.clone());
            return self.commit_in_place(active);
        }
        let fence = SourceTopologyFence {
            endpoint: WorkerEndpointIdentity::from_config(&endpoint.config),
            mismatch: mismatch.clone(),
            build_id,
        };
        {
            let mut fences = self
                .source_topology_fences
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(previous) = fences.iter_mut().find(|previous| {
                previous.endpoint == fence.endpoint
                    && previous.mismatch.topology == fence.mismatch.topology
            }) {
                *previous = fence;
            } else {
                if fences.len() >= SOURCE_FENCE_LIMIT {
                    self.journal
                        .writer
                        .fail("source topology refusal capacity exhausted".into());
                    return Err(std::io::Error::other(
                        "source topology refusal capacity exhausted",
                    ));
                }
                fences.push(fence);
            }
        }
        state.source_topology_mismatch = Some(mismatch.clone());
        // A failed commit closes admission through ownership_failed. Keeping
        // the conservative in-memory fence never claims disk publication.
        self.commit_in_place(active)
    }

    pub(crate) fn source_topology_fences(&self) -> Vec<SourceTopologyFence> {
        self.source_topology_fences
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn clear_source_topology_fence(
        &self,
        observed: &SourceTopologyFence,
    ) -> std::io::Result<()> {
        self.clear_source_topology_fences(std::slice::from_ref(observed))
    }

    /// Clear only exact records inspected by successful read-only probes.
    /// A newer refusal arriving during a probe must survive it. Publish once
    /// per refresh, so a large set cannot cause hundreds of full ledger fsyncs.
    pub(crate) fn clear_source_topology_fences(
        &self,
        observed: &[SourceTopologyFence],
    ) -> std::io::Result<()> {
        let _edit = self.journal.edit();
        let active = self
            .active
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if self.ownership_failed() {
            return Err(std::io::Error::other(
                "durable ownership uncertain; restart required",
            ));
        }
        {
            let mut fences = self
                .source_topology_fences
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            fences.retain(|fence| !observed.contains(fence));
        }
        self.commit_in_place(active)
    }

    // =========================================================================
    // Queue Management
    // =========================================================================

    pub fn wrapper_cancelled(&self, wrapper: &str) -> bool {
        !self.ownership_failed()
            && self
                .cancelled_wrappers
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(wrapper)
    }

    /// Persist cancellation before removing queue visibility or acknowledging it.
    /// A bounded full journal refuses new cancellation rather than forgetting an
    /// identity that might still be delivered by a disconnected wrapper.
    pub fn cancel_wrapper(&self, wrapper: &str) -> std::io::Result<WrapperCancellation> {
        let _edit = self.journal.edit();
        let active = self.active.write().unwrap_or_else(|e| e.into_inner());
        if self.ownership_failed() {
            return Err(std::io::Error::other(
                "durable ownership uncertain; restart required",
            ));
        }
        if let Some(state) = active
            .values()
            .find(|state| state.local_wrapper_id.as_deref() == Some(wrapper))
        {
            return Ok(WrapperCancellation::Active(state.id));
        }
        let queued = self.has_queued_wrapper(wrapper);
        let completed = self
            .terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|receipt| receipt.local_wrapper_id.as_deref() == Some(wrapper))
            // A wrapper can fail over through several completed attempts.
            // Its latest receipt must not depend on HashMap iteration order.
            .max_by_key(|receipt| receipt.record.id)
            .map(|receipt| receipt.record.clone());
        let already_cancelled = self.wrapper_cancelled(wrapper);
        if !queued && completed.is_none() && !already_cancelled {
            return Ok(WrapperCancellation::NotQueued);
        }
        if !already_cancelled {
            let cancelled = self
                .cancelled_wrappers
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if cancelled.len() >= MAX_CANCELLED_WRAPPERS {
                return Err(std::io::Error::other(
                    "queued cancellation journal is full; intent not accepted",
                ));
            }
        }
        if !already_cancelled || queued {
            // An older completion is not a fence against a delayed retry.
            // Persist the cancellation before acknowledging either a queued
            // no-start or an already-completed attempt. Existing terminal
            // receipts remain exact and do not release any resources again.
            let mut remaining = self
                .queued
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            remaining.retain(|row| row.local_wrapper_id.as_deref() != Some(wrapper));
            self.commit_queue(active, remaining, Some(wrapper), None)?;
        }
        if queued {
            Ok(WrapperCancellation::BeforeStart)
        } else {
            Ok(
                completed.map_or(WrapperCancellation::BeforeStart, |record| {
                    WrapperCancellation::Completed(Box::new(record))
                }),
            )
        }
    }

    /// Decide queue departure against cancellation while admission is locked.
    /// Once departure wins, cancellation cannot claim a no-start receipt for a
    /// wrapper that may already be handling timeout or local fallback.
    pub fn finish_queued_build(
        &self,
        queue_id: u64,
        wrapper: Option<&str>,
    ) -> std::io::Result<bool> {
        let _edit = self.journal.edit();
        let active = self.active.write().unwrap_or_else(|e| e.into_inner());
        if self.ownership_failed() {
            return Err(std::io::Error::other(
                "durable ownership uncertain; restart required",
            ));
        }
        let cancelled = wrapper.is_some_and(|id| self.wrapper_cancelled(id));
        let queue = self.queued.read().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = queue.iter().find(|state| state.id == queue_id) {
            if state.local_wrapper_id.as_deref() != wrapper {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "queued build ownership mismatch",
                ));
            }
            let mut remaining = queue.clone();
            remaining.retain(|state| state.id != queue_id);
            drop(queue);
            self.commit_queue(active, remaining, None, None)?;
        }
        Ok(cancelled)
    }

    /// Allocate without wrapping into a previously used identity.
    fn next_queue_id(&self) -> Option<u64> {
        self.next_queue_id
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |id| {
                if id < QUEUE_ID_NAMESPACE {
                    None
                } else {
                    id.checked_add(1)
                }
            })
            .ok()
    }

    /// Enqueue a build waiting for an available worker.
    ///
    /// Returns `None` if the queue is full, the wrapper already owns a row or
    /// execution, or persistence fails. Only the last closes admission through
    /// ownership_failed; a duplicate enqueue never grants another waiter.
    pub fn enqueue_build(
        &self,
        project_id: String,
        command: String,
        hook_pid: u32,
        slots_needed: u32,
        local_wrapper_id: Option<String>,
    ) -> Option<QueuedBuildState> {
        self.enqueue_build_inner(
            project_id,
            command,
            hook_pid,
            slots_needed,
            local_wrapper_id,
            None,
            Duration::ZERO,
        )
        .ok()
        .map(|(state, _)| state)
    }

    /// Queue a selection. `waited` is how long the build had been waiting
    /// before this request, for example until a restart sent it back
    /// (bd-qk7wt): the row is that much older. Its contract's timeout counts
    /// from there too, so the caller adds the same time to it.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_selection_build(
        &self,
        project_id: String,
        command: String,
        hook_pid: u32,
        slots_needed: u32,
        local_wrapper_id: Option<String>,
        contract: QueueSelectionContract,
        waited: Duration,
    ) -> Result<(QueuedBuildState, QueuedWaiterClaim), QueueRefusal> {
        self.enqueue_build_inner(
            project_id,
            command,
            hook_pid,
            slots_needed,
            local_wrapper_id,
            Some(contract),
            waited,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_build_inner(
        &self,
        project_id: String,
        command: String,
        hook_pid: u32,
        slots_needed: u32,
        local_wrapper_id: Option<String>,
        selection_contract: Option<QueueSelectionContract>,
        waited: Duration,
    ) -> Result<(QueuedBuildState, QueuedWaiterClaim), QueueRefusal> {
        let _edit = self.journal.edit();
        let active = self.active.write().unwrap_or_else(|e| e.into_inner());
        if self.ownership_failed() {
            return Err(QueueRefusal::OwnershipFailed);
        }
        if local_wrapper_id
            .as_deref()
            .is_some_and(|id| self.wrapper_cancelled(id))
        {
            return Err(QueueRefusal::Cancelled);
        }
        let queue = self.queued.read().unwrap_or_else(|e| e.into_inner());
        if let Some(wrapper) = local_wrapper_id.as_deref()
            && (wrapper.is_empty()
                || queue
                    .iter()
                    .any(|state| state.local_wrapper_id.as_deref() == Some(wrapper))
                || active
                    .values()
                    .any(|state| state.local_wrapper_id.as_deref() == Some(wrapper)))
        {
            return Err(QueueRefusal::InvalidOwner);
        }

        // Check queue depth limit
        if self.max_queue_depth > 0 && queue.len() >= self.max_queue_depth {
            let due = self
                .queue_full_warnings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .refuse(Instant::now());
            if let Some(refused) = due {
                warn!(
                    "Wait queue full ({} builds, `[queue] max_depth` is {}), refusing build for {}; {} refused since the last such line",
                    queue.len(),
                    self.max_queue_depth,
                    project_id,
                    refused
                );
            }
            return Err(QueueRefusal::Full(self.max_queue_depth));
        }

        let id = self.next_queue_id().ok_or(QueueRefusal::IdExhausted)?;
        let nonce = self.next_waiter_claim.fetch_add(1, Ordering::SeqCst);
        // Only the age is earlier. The row still goes to the end of the list,
        // because recovery refuses rows that are not in the order of their ids.
        let (queued_at, queued_at_mono) = {
            let (wall, mono) = (Utc::now(), Instant::now());
            chrono::Duration::from_std(waited)
                .ok()
                .and_then(|waited| wall.checked_sub_signed(waited))
                .zip(mono.checked_sub(waited))
                .unwrap_or((wall, mono))
        };
        let previous_attempt_id = local_wrapper_id.as_deref().and_then(|wrapper| {
            self.terminal
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .filter(|receipt| receipt.local_wrapper_id.as_deref() == Some(wrapper))
                .map(|receipt| receipt.record.id)
                .max()
        });
        let state = QueuedBuildState {
            id,
            project_id,
            command,
            queued_at: queued_at.to_rfc3339(),
            queued_at_mono,
            hook_pid,
            hook_process_identity: process_identity(hook_pid),
            local_wrapper_id,
            slots_needed,
            selection_contract,
            previous_attempt_id,
            waiter_claim: Some(nonce),
            estimated_start: None,
            recovered: false,
        };
        if !queue_predecessor_matches(
            &state,
            &self.terminal.read().unwrap_or_else(|e| e.into_inner()),
        ) {
            return Err(QueueRefusal::InvalidPredecessor);
        }

        // Do not expose queue membership before both it and its ID high-water
        // mark are durable. A post-rename failure may leave the row on disk;
        // admission stays closed until restart resolves that uncertainty.
        let mut pending = queue.clone();
        drop(queue);
        pending.push_back(state.clone());
        let position = pending.len();
        self.commit_queue(active, pending, None, None)
            .map_err(QueueRefusal::Persistence)?;
        debug!(
            "Build queued: id={}, position={}, project={}",
            id, position, state.project_id
        );

        Ok((
            state,
            QueuedWaiterClaim {
                queue_id: id,
                nonce,
            },
        ))
    }

    /// Reattach exactly one waiter to a durable queued row after restart. PID
    /// alone is not ownership: it must still name the process born at enqueue.
    pub fn resume_queued_build(
        &self,
        wrapper: &str,
        hook_pid: u32,
        digest: &[u8; 32],
    ) -> std::io::Result<(QueuedBuildState, QueuedWaiterClaim)> {
        let _edit = self.journal.edit();
        let _active = self.active.write().unwrap_or_else(|e| e.into_inner());
        let refused = || {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "queued selection cannot be safely resumed",
            )
        };
        if self.ownership_failed() || self.wrapper_cancelled(wrapper) {
            return Err(refused());
        }
        let identity = process_identity(hook_pid).ok_or_else(refused)?;
        let mut queue = self.queued.write().unwrap_or_else(|e| e.into_inner());
        let row = queue
            .iter_mut()
            .find(|row| row.local_wrapper_id.as_deref() == Some(wrapper))
            .ok_or_else(refused)?;
        if !row.recovered
            || row.waiter_claim.is_some()
            || row.hook_pid != hook_pid
            || row.hook_process_identity.as_deref() != Some(identity.as_str())
            || !row
                .selection_contract
                .as_ref()
                .is_some_and(|contract| &contract.digest == digest && contract.timeout_secs > 0)
        {
            return Err(refused());
        }
        let nonce = self.next_waiter_claim.fetch_add(1, Ordering::SeqCst);
        row.waiter_claim = Some(nonce);
        row.recovered = false;
        Ok((
            row.clone(),
            QueuedWaiterClaim {
                queue_id: row.id,
                nonce,
            },
        ))
    }

    pub fn has_queued_wrapper(&self, wrapper: &str) -> bool {
        self.queued
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|row| row.local_wrapper_id.as_deref() == Some(wrapper))
    }

    pub fn owns_queued_waiter(&self, claim: &QueuedWaiterClaim) -> bool {
        self.queued
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|row| {
                row.id == claim.queue_id && row.waiter_claim == Some(claim.nonce) && !row.recovered
            })
    }

    fn live_queue_hold(&self) -> std::sync::MutexGuard<'_, Option<QueueHold>> {
        let mut hold = self.queue_hold.lock().unwrap_or_else(|e| e.into_inner());
        if hold
            .as_ref()
            .is_some_and(|h| h.refreshed.elapsed() >= QUEUE_HOLD_STALE)
        {
            *hold = None;
        }
        hold
    }

    /// When this waiter's row entered the queue, restarts of the daemon
    /// included. `None` once the row has left it.
    fn queued_since(&self, claim: &QueuedWaiterClaim) -> Option<Instant> {
        self.queue_wait_of(claim).map(|(since, _)| since)
    }

    /// How long this waiter has been in the queue, and how long it may be.
    pub fn queue_wait(&self, claim: &QueuedWaiterClaim) -> Option<(Duration, Duration)> {
        self.queue_wait_of(claim)
            .map(|(since, limit)| (since.elapsed(), limit))
    }

    fn queue_wait_of(&self, claim: &QueuedWaiterClaim) -> Option<(Instant, Duration)> {
        let queued = self.queued.read().unwrap_or_else(|e| e.into_inner());
        let row = queued.iter().find(|row| row.id == claim.queue_id)?;
        let limit = (row.selection_contract.as_ref()).map_or(Duration::MAX, |contract| {
            Duration::from_secs(contract.timeout_secs)
        });
        Some((row.queued_at_mono, limit))
    }

    /// The worker a live hold reserves against this caller: a fresh request
    /// (no waiter) or a waiter younger than the holder. `None` for the holder
    /// itself, for older waiters, and when no hold is live.
    pub fn queue_hold_against(&self, waiter: Option<&QueuedWaiterClaim>) -> Option<String> {
        let caller = waiter.map(|claim| (claim.queue_id, self.queued_since(claim)));
        let hold = self.live_queue_hold();
        let hold = hold.as_ref()?;
        match caller {
            Some((queue_id, _)) if queue_id == hold.queue_id => None,
            Some((queue_id, Some(since))) if (since, queue_id) < (hold.since, hold.queue_id) => {
                None
            }
            _ => Some(hold.worker_id.clone()),
        }
    }

    /// The worker `queue_id` holds, while its hold is live.
    pub fn queue_hold_of(&self, queue_id: u64) -> Option<String> {
        self.live_queue_hold()
            .as_ref()
            .filter(|hold| hold.queue_id == queue_id)
            .map(|hold| hold.worker_id.clone())
    }

    /// Claim, move or refresh `queue_id`'s hold on `worker_id`. A live hold
    /// owned by an older waiter is never displaced; a younger one is. Returns
    /// whether the hold changed hands or workers (a refresh returns false).
    pub fn claim_queue_hold(&self, queue_id: u64, since: Instant, worker_id: String) -> bool {
        let _active = self.active.read().unwrap_or_else(|e| e.into_inner());
        let mut hold = self.live_queue_hold();
        if let Some(current) = hold.as_ref()
            && current.queue_id != queue_id
            && (current.since, current.queue_id) < (since, queue_id)
        {
            return false;
        }
        let changed = hold
            .as_ref()
            .is_none_or(|h| h.queue_id != queue_id || h.worker_id != worker_id);
        *hold = Some(QueueHold {
            queue_id,
            worker_id,
            since,
            refreshed: Instant::now(),
        });
        changed
    }

    /// Drop `queue_id`'s hold, if it has one.
    pub fn release_queue_hold(&self, queue_id: u64) {
        let mut hold = self.queue_hold.lock().unwrap_or_else(|e| e.into_inner());
        if hold.as_ref().is_some_and(|h| h.queue_id == queue_id) {
            *hold = None;
        }
    }

    /// As if nobody had refreshed the hold for as long as it lasts.
    #[cfg(test)]
    pub(crate) fn expire_queue_hold(&self) {
        let mut hold = self.queue_hold.lock().unwrap();
        hold.as_mut().unwrap().refreshed -= QUEUE_HOLD_STALE;
    }

    /// Keep what stopped `queue_id` in its latest selection round.
    pub fn note_queue_blockers(&self, queue_id: u64, blockers: Vec<SelectionBlocker>) {
        self.queue_blockers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(queue_id, blockers);
    }

    /// What stopped `queue_id` in its latest selection round, while it waits.
    pub fn queue_blockers_of(&self, queue_id: u64) -> Vec<SelectionBlocker> {
        self.queue_blockers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&queue_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn forget_queue_blockers(&self, queue_id: u64) {
        self.queue_blockers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&queue_id);
    }

    /// Count `build_id` among the builds on a daemon-owned SSH connection
    /// until the returned loan is dropped.
    pub(crate) fn lend_connection(&self, build_id: u64) -> ConnectionLoan<'_> {
        self.lock_lent_connections().insert(build_id);
        ConnectionLoan {
            history: self,
            build_id,
        }
    }

    pub(crate) fn builds_on_lent_connections(&self) -> Vec<u64> {
        let mut ids: Vec<_> = self.lock_lent_connections().iter().copied().collect();
        ids.sort_unstable();
        ids
    }

    fn lock_lent_connections(&self) -> MutexGuard<'_, HashSet<u64>> {
        self.lent_connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Dequeue the next build (FIFO).
    ///
    /// Called when a worker becomes available.
    pub fn dequeue_build(&self) -> Option<QueuedBuildState> {
        self.remove_queued_matching(|_| true)
    }

    /// Remove a specific queued build by ID (e.g., for cancellation).
    pub fn remove_queued_build(&self, queue_id: u64) -> Option<QueuedBuildState> {
        self.remove_queued_matching(|state| state.id == queue_id)
    }

    /// PID-only removal cannot identify an owner recovered after restart.
    /// Recovered rows require their queue ID or durable wrapper identity.
    pub fn remove_queued_build_by_pid(&self, hook_pid: u32) -> Option<QueuedBuildState> {
        self.remove_queued_matching(|state| !state.recovered && state.hook_pid == hook_pid)
    }

    /// All membership mutations share the ownership serialization lock. On
    /// failure retain visibility and close admission; never acknowledge a
    /// departure whose durable result is unknown.
    fn remove_queued_matching(
        &self,
        matches: impl Fn(&QueuedBuildState) -> bool,
    ) -> Option<QueuedBuildState> {
        let _edit = self.journal.edit();
        let active = self.active.write().unwrap_or_else(|e| e.into_inner());
        if self.ownership_failed() {
            return None;
        }
        let queue = self.queued.read().unwrap_or_else(|e| e.into_inner());
        let pos = queue.iter().position(matches)?;
        let mut remaining = queue.clone();
        drop(queue);
        let removed = remaining.remove(pos)?;
        self.commit_queue(active, remaining, None, None).ok()?;
        Some(removed)
    }

    /// Get all queued builds, in the stored order of their IDs.
    pub fn queued_builds(&self) -> Vec<QueuedBuildState> {
        self.queued
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Get all queued builds, the longest waiting first. A worker is held for
    /// them in this order. A build that asked again is older than its ID says
    /// (bd-pusmx).
    pub fn queued_builds_by_age(&self) -> Vec<QueuedBuildState> {
        let mut builds = self.queued_builds();
        builds.sort_by_key(QueuedBuildState::age_order);
        builds
    }

    /// Get a specific queued build by ID.
    pub fn queued_build(&self, queue_id: u64) -> Option<QueuedBuildState> {
        // Use the same poisoned-lock recovery pattern as the rest of this
        // file: a prior panic under this lock shouldn't propagate a panic
        // into a simple read-only query.
        self.queued
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|b| b.id == queue_id)
            .cloned()
    }

    /// Get the queue position of a build by age (1-indexed, None if not found).
    pub fn queue_position(&self, queue_id: u64) -> Option<usize> {
        self.queued_builds_by_age()
            .iter()
            .position(|b| b.id == queue_id)
            .map(|p| p + 1)
    }

    /// Get the current queue depth.
    pub fn queue_depth(&self) -> usize {
        self.queued.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Check if the queue is empty.
    pub fn queue_is_empty(&self) -> bool {
        self.queued
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Update estimated start times for all queued builds.
    ///
    /// Uses average build duration from history and active build state.
    pub fn update_queue_estimates(&self) {
        let avg_duration = self.stats().avg_duration_ms;
        let active_count = self.active.read().unwrap_or_else(|e| e.into_inner()).len();

        let mut queue = self.queued.write().unwrap_or_else(|e| e.into_inner());

        // Estimate when each queued build will start
        let now = Utc::now();
        let mut by_age: Vec<_> = queue.iter_mut().collect();
        by_age.sort_by_key(|build| build.age_order());
        for (i, build) in by_age.into_iter().enumerate() {
            // Simple estimate: position * avg_duration, adjusted for active builds
            let position = i + 1;
            let wait_ms = if active_count > 0 {
                // Assume active builds are half-done on average
                let remaining_active_ms = (avg_duration / 2) as i64;
                let queue_wait_ms = (position as u64 * avg_duration) as i64;
                remaining_active_ms + queue_wait_ms
            } else {
                0 // No active builds, next in queue starts immediately
            };

            let estimated = now + chrono::Duration::milliseconds(wait_ms.max(0));
            build.estimated_start = Some(estimated.to_rfc3339());
        }
    }

    /// Get recent builds (most recent first).
    pub fn recent(&self, limit: usize) -> Vec<BuildRecord> {
        let records = self.records.read().unwrap_or_else(|e| e.into_inner());
        records.iter().rev().take(limit).cloned().collect()
    }

    /// Get all builds (most recent first).
    pub fn all(&self) -> Vec<BuildRecord> {
        let records = self.records.read().unwrap_or_else(|e| e.into_inner());
        records.iter().rev().cloned().collect()
    }

    /// Get builds by worker (most recent first).
    pub fn by_worker(&self, worker_id: &str, limit: usize) -> Vec<BuildRecord> {
        let records = self.records.read().unwrap_or_else(|e| e.into_inner());
        records
            .iter()
            .rev()
            .filter(|r| r.worker_id.as_deref() == Some(worker_id))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Get builds by project (most recent first).
    pub fn by_project(&self, project_id: &str, limit: usize) -> Vec<BuildRecord> {
        let records = self.records.read().unwrap_or_else(|e| e.into_inner());
        records
            .iter()
            .rev()
            .filter(|r| r.project_id == project_id)
            .take(limit)
            .cloned()
            .collect()
    }

    /// Get aggregate statistics.
    pub fn stats(&self) -> BuildStats {
        let records = self.records.read().unwrap_or_else(|e| e.into_inner());
        let total = records.len();

        if total == 0 {
            return BuildStats::default();
        }

        let successes = records.iter().filter(|r| build_record_succeeded(r)).count();
        let remote = records
            .iter()
            .filter(|r| r.location == BuildLocation::Remote)
            .count();
        let total_duration: u64 = records.iter().map(|r| r.duration_ms).sum();
        let avg_duration = total_duration / total as u64;

        BuildStats {
            total_builds: total,
            success_count: successes,
            failure_count: total - successes,
            remote_count: remote,
            local_count: total - remote,
            avg_duration_ms: avg_duration,
        }
    }

    /// Calculate saved time statistics from remote builds.
    ///
    /// Estimates what remote builds would have taken locally ONLY from an
    /// observed baseline of successful local builds (`estimate_basis` =
    /// "observed_local_mean"). Without such a baseline no savings are claimed:
    /// the stats report measured remote durations with `estimate_basis` =
    /// "none" and zero estimated savings.
    pub fn saved_time_stats(&self) -> SavedTimeStats {
        let records = self.records.read().unwrap_or_else(|e| e.into_inner());
        let now = Utc::now();
        let today_start = now.date_naive().and_hms_opt(0, 0, 0).unwrap();
        let week_start = today_start - ChronoDuration::days(7);

        // Separate local and remote builds
        let local_builds: Vec<_> = records
            .iter()
            .filter(|r| r.location == BuildLocation::Local && r.exit_code == 0)
            .collect();
        let remote_builds: Vec<_> = records
            .iter()
            .filter(|r| r.location == BuildLocation::Remote && r.exit_code == 0)
            .collect();

        if remote_builds.is_empty() {
            return SavedTimeStats::default();
        }

        // Calculate average local build duration (if we have local builds)
        let avg_local_duration_ms = if !local_builds.is_empty() {
            let total_local: u64 = local_builds.iter().map(|r| r.duration_ms).sum();
            total_local / local_builds.len() as u64
        } else {
            0
        };

        // Calculate totals and time saved
        let mut total_remote_duration_ms: u64 = 0;
        let mut estimated_local_duration_ms: u64 = 0;
        let mut today_remote_ms: u64 = 0;
        let mut today_estimated_local_ms: u64 = 0;
        let mut week_remote_ms: u64 = 0;
        let mut week_estimated_local_ms: u64 = 0;

        for build in &remote_builds {
            let remote_ms = build.duration_ms;
            total_remote_duration_ms += remote_ms;

            // Estimate local duration only from the observed local mean. No
            // invented per-build scaling: without a baseline the estimate is
            // zero and the stats say so via estimate_basis = "none".
            let estimated_local_ms = if avg_local_duration_ms > 0 {
                avg_local_duration_ms
            } else {
                0
            };
            estimated_local_duration_ms += estimated_local_ms;

            // Parse timestamp for daily/weekly aggregation
            if let Ok(completed) = DateTime::parse_from_rfc3339(&build.completed_at) {
                let completed_naive = completed.naive_utc();
                if completed_naive >= today_start.and_utc().naive_utc() {
                    today_remote_ms += remote_ms;
                    today_estimated_local_ms += estimated_local_ms;
                }
                if completed_naive >= week_start.and_utc().naive_utc() {
                    week_remote_ms += remote_ms;
                    week_estimated_local_ms += estimated_local_ms;
                }
            }
        }

        let time_saved_ms = estimated_local_duration_ms.saturating_sub(total_remote_duration_ms);
        let today_saved_ms = today_estimated_local_ms.saturating_sub(today_remote_ms);
        let week_saved_ms = week_estimated_local_ms.saturating_sub(week_remote_ms);

        let avg_speedup = if total_remote_duration_ms > 0 {
            estimated_local_duration_ms as f64 / total_remote_duration_ms as f64
        } else {
            0.0
        };

        let (estimate_basis, local_baseline_builds) = if avg_local_duration_ms > 0 {
            ("observed_local_mean", local_builds.len())
        } else {
            ("none", 0)
        };

        SavedTimeStats {
            total_remote_duration_ms,
            estimated_local_duration_ms,
            time_saved_ms,
            builds_counted: remote_builds.len(),
            avg_speedup,
            today_saved_ms,
            week_saved_ms,
            estimate_basis: estimate_basis.to_string(),
            local_baseline_builds,
        }
    }

    /// Get the number of builds in history.
    pub fn len(&self) -> usize {
        self.records.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Check if history is empty.
    pub fn is_empty(&self) -> bool {
        self.records
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Clear all build records.
    #[allow(dead_code)] // May be used for testing or admin operations
    pub fn clear(&self) {
        let mut records = self.records.write().unwrap_or_else(|e| e.into_inner());
        records.clear();
    }

    /// Load history from a JSONL file.
    pub fn load_from_file(path: &Path, capacity: usize) -> std::io::Result<Self> {
        let file = match File::open(path) {
            Ok(file) => Some(file),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };

        let mut records = VecDeque::with_capacity(capacity);
        let mut max_id = 0u64;
        let mut lines_on_disk = 0usize;

        // Split on raw bytes: `lines()` turns one invalid UTF-8 sequence (a
        // short append cut through a multi-byte char on disk-full or crash)
        // into an error for the whole load, and the daemon then refused to
        // start. A damaged line is skipped like any other unparseable record;
        // only real read errors still fail the load.
        for line in file
            .into_iter()
            .flat_map(|file| BufReader::new(file).split(b'\n'))
        {
            let line = line?;
            if line.trim_ascii().is_empty() {
                continue;
            }
            lines_on_disk = lines_on_disk.saturating_add(1);

            match serde_json::from_slice::<BuildRecord>(&line) {
                Ok(record) => {
                    max_id = max_id.max(record.id);
                    if records.len() >= capacity {
                        records.pop_front();
                    }
                    records.push_back(record);
                }
                Err(e) => {
                    warn!("Skipping invalid history line: {}", e);
                }
            }
        }

        let ownership_path = path.with_extension("ownership.json");
        let mut active = HashMap::new();
        let mut terminal = HashMap::new();
        let mut queued = VecDeque::new();
        let mut cancelled_wrappers = HashSet::new();
        let mut next_queue_id = None;
        let mut source_topology_fences = Vec::new();
        let mut ownership_existed = false;
        match File::open(&ownership_path) {
            Ok(file) => {
                ownership_existed = true;
                let snapshot: DurableOwnership = serde_json::from_reader(file)?;
                max_id = max_id.max(validate_source_topology_fences(
                    &snapshot.source_topology_fences,
                )?);
                source_topology_fences = snapshot.source_topology_fences;
                queued = match (snapshot.version, snapshot.queued) {
                    (1, None) => VecDeque::new(),
                    (2 | 3, Some(queue)) if snapshot.next_queue_id.is_some() => queue,
                    _ => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "unsupported ownership version or missing durable queue/high-water mark",
                        ));
                    }
                };
                cancelled_wrappers = snapshot.cancelled_wrappers;
                next_queue_id = snapshot.next_queue_id;
                if next_queue_id.is_some_and(|id| id < QUEUE_ID_NAMESPACE) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid queued identifier high-water mark",
                    ));
                }
                if cancelled_wrappers.len() > MAX_CANCELLED_WRAPPERS {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "queued cancellation journal exceeds limit",
                    ));
                }
                if cancelled_wrappers.contains("") {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "empty cancelled wrapper identity",
                    ));
                }
                // Older daemons could admit one wrapper on several workers.
                // Never pick an arbitrary winner on restart, or rewrite that
                // contradictory evidence into an apparently valid snapshot.
                let mut active_wrappers = HashSet::new();
                for mut state in snapshot.active {
                    if state.disk_warm_policy.is_some_and(|policy| {
                        // Pre-warm daemons reject version 3. A conditional
                        // allowance in an older format would lose its proof
                        // on downgrade and become an unsafe cold allowance.
                        snapshot.version < 3
                            || state.location != BuildLocation::Remote
                            || state.worker_endpoint.is_none()
                            || !policy.valid_for_budget(
                                u64::from(state.disk_headroom_gib)
                                    * rch_common::BuildDiskBudget::GIB,
                            )
                    }) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid active warm disk policy",
                        ));
                    }
                    if let Some(topology) = &state.requested_source_topology {
                        topology.validate().map_err(|error| {
                            std::io::Error::new(std::io::ErrorKind::InvalidData, error)
                        })?;
                        if state.location != BuildLocation::Remote
                            || state.worker_endpoint.is_none()
                        {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid source topology admission scope",
                            ));
                        }
                    }
                    if let Some(mismatch) = &state.source_topology_mismatch {
                        mismatch.validate().map_err(|error| {
                            std::io::Error::new(std::io::ErrorKind::InvalidData, error)
                        })?;
                        if state.location != BuildLocation::Remote
                            || state.remote_command_started()
                            || state
                                .requested_source_topology
                                .as_ref()
                                .is_some_and(|topology| topology != &mismatch.topology)
                        {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid active source topology refusal",
                            ));
                        }
                    }
                    if state.id == 0
                        || state.id >= QUEUE_ID_NAMESPACE
                        || state.worker_id.is_empty()
                        || state.worker_endpoint.as_ref().is_some_and(|endpoint| {
                            endpoint.config.id.as_str() != state.worker_id
                                || state.location != BuildLocation::Remote
                        })
                        || active.contains_key(&state.id)
                        || state.local_wrapper_id.as_ref().is_some_and(|wrapper| {
                            wrapper.is_empty()
                                || cancelled_wrappers.contains(wrapper)
                                || !active_wrappers.insert(wrapper.clone())
                        })
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid or duplicate active ownership",
                        ));
                    }
                    state.recovered_from_prior_incarnation = true;
                    let now_mono = Instant::now();
                    let now_utc = Utc::now();
                    for (wall, mono, floor) in [
                        (
                            &state.started_at,
                            &mut state.started_at_mono,
                            &mut state.recovered_started_age_floor,
                        ),
                        (
                            &state.last_heartbeat_at,
                            &mut state.last_heartbeat_mono,
                            &mut state.recovered_heartbeat_age_floor,
                        ),
                        (
                            &state.last_progress_at,
                            &mut state.last_progress_mono,
                            &mut state.recovered_progress_age_floor,
                        ),
                    ] {
                        let timestamp = DateTime::parse_from_rfc3339(wall).map_err(|error| {
                            std::io::Error::new(std::io::ErrorKind::InvalidData, error)
                        })?;
                        let age = now_utc
                            .signed_duration_since(timestamp)
                            .to_std()
                            .unwrap_or_default();
                        match now_mono.checked_sub(age) {
                            Some(past) => {
                                *mono = past;
                                *floor = Duration::ZERO;
                            }
                            None => {
                                // Persisted timestamp predates this host boot:
                                // anchor monotonic progression at recovery time
                                // while preserving the observed pre-boot age
                                // instead of resetting a multi-week ghost to 0s.
                                *mono = now_mono;
                                *floor = age;
                            }
                        }
                    }
                    state.recovered = true;
                    max_id = max_id.max(state.id);
                    active.insert(state.id, state);
                }
                for receipt in snapshot.completed {
                    let id = receipt.record.id;
                    if receipt.preparation_only && receipt.record.location != BuildLocation::Remote
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "source preparation receipt is not a remote operation",
                        ));
                    }
                    if let Some(mismatch) = &receipt.source_topology_mismatch {
                        mismatch.validate().map_err(|error| {
                            std::io::Error::new(std::io::ErrorKind::InvalidData, error)
                        })?;
                        if receipt.record.exit_code == 0
                            || receipt.record.location != BuildLocation::Remote
                        {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid terminal source topology refusal",
                            ));
                        }
                    }
                    if receipt.pending_disk_fault.is_some()
                        && receipt.unapplied_disk_fault.is_some()
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "disk fault cannot be pending and archived",
                        ));
                    }
                    for fault in receipt
                        .pending_disk_fault
                        .iter()
                        .chain(receipt.unapplied_disk_fault.iter())
                    {
                        let normalized =
                            crate::bypass_recovery_service::validate_disk_fault_roots(&fault.roots)
                                .map_err(|error| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        error.to_string(),
                                    )
                                })?;
                        if fault.build_id != id
                            || receipt.record.worker_id.as_deref() != Some(fault.worker_id.as_str())
                            || fault.worker_id.is_empty()
                            || fault.worker_endpoint.as_ref().is_some_and(|endpoint| {
                                endpoint.id.as_str() != fault.worker_id
                                    || receipt.record.location != BuildLocation::Remote
                            })
                            || receipt.record.exit_code == 0
                            || fault.incident_id
                                != format!("build:{id}:{}", receipt.record.completed_at)
                            || fault.roots != normalized
                        {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid terminal worker disk fault",
                            ));
                        }
                    }
                    // Terminal attempts keep their own build IDs. Sequential
                    // worker failover may legitimately reuse a wrapper ID, so
                    // do not compare these wrappers with active_wrappers.
                    // A cancellation may fence future attempts after completion;
                    // its terminal receipts own no resources and remain valid.
                    if id == 0
                        || id >= QUEUE_ID_NAMESPACE
                        || active.contains_key(&id)
                        || terminal.contains_key(&id)
                        || receipt
                            .local_wrapper_id
                            .as_ref()
                            .is_some_and(|wrapper| wrapper.is_empty())
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid or conflicting terminal ownership",
                        ));
                    }
                    max_id = max_id.max(id);
                    if receipt.preparation_only && receipt.record.exit_code == 0 {
                        records.retain(|record| record.id != id);
                    } else if !records.iter().any(|record| record.id == id) {
                        records.push_back(receipt.record.clone());
                    }
                    terminal.insert(id, receipt);
                }
                let mut occupied = occupied_wrapper_ids(&active, &cancelled_wrappers);
                let wall_now = Utc::now();
                let mono_now = Instant::now();
                let mut previous_id = None;
                for state in &mut queued {
                    if state.id < QUEUE_ID_NAMESPACE
                        || next_queue_id.is_none_or(|next| state.id >= next)
                        || previous_id.is_some_and(|previous| state.id <= previous)
                        || state.local_wrapper_id.as_ref().is_some_and(|wrapper| {
                            wrapper.is_empty() || !occupied.insert(wrapper.clone())
                        })
                        || !queue_predecessor_matches(state, &terminal)
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid, out-of-order or conflicting queued ownership",
                        ));
                    }
                    previous_id = Some(state.id);
                    let timestamp =
                        DateTime::parse_from_rfc3339(&state.queued_at).map_err(|error| {
                            std::io::Error::new(std::io::ErrorKind::InvalidData, error)
                        })?;
                    let age = wall_now
                        .signed_duration_since(timestamp)
                        .to_std()
                        .unwrap_or_default();
                    state.queued_at_mono = mono_now.checked_sub(age).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "queued timestamp cannot be represented by the monotonic clock",
                        )
                    })?;
                    state.estimated_start = None;
                    state.recovered = true;
                }
                // Receipts that the file no longer holds went to the back, after
                // builds that ended later. Put every record back in the order the
                // builds ended, so the oldest are dropped first and `recent` lists
                // the builds that ended last; a handoff looks there for a build
                // that ended while the daemons changed.
                records
                    .make_contiguous()
                    .sort_by_key(|record| DateTime::parse_from_rfc3339(&record.completed_at).ok());
                while records.len() > capacity {
                    records.pop_front();
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        debug!("Loaded {} build records from {:?}", records.len(), path);

        let epoch_id = first_id(epoch_secs());
        let initial_id = std::cmp::max(max_id.saturating_add(1), epoch_id);
        let queue_epoch = QUEUE_ID_NAMESPACE | epoch_id;
        let next_queue_id = next_queue_id.map_or(queue_epoch, |id| id.max(queue_epoch));
        // The worker's source claim can outlive both its build and this daemon.
        // Restore candidates before pruning receipts; selection still checks
        // the wrapper's current lease before excluding a worker.
        let source_fences = restore_source_fences(&active, &terminal);
        // After max_id counted them: a pruned receipt's id is never reissued.
        let queue_predecessors = queued
            .iter()
            .filter_map(|row| row.previous_attempt_id)
            .collect();
        prune_terminal_receipts(&mut terminal, Utc::now(), &queue_predecessors);

        let excess_on_disk = lines_on_disk.saturating_sub(records.len());
        let live_checkout_fences = load_live_checkout_fences(&live_checkout_fence_path(path));
        let history = Self {
            records: RwLock::new(records),
            active: RwLock::new(active),
            disk_budget_completed_at: Mutex::new(HashMap::new()),
            source_fences: Mutex::new(source_fences),
            live_checkout_fences: Mutex::new(live_checkout_fences),
            source_busy_fences: Mutex::new(HashMap::new()),
            source_topology_fences: Mutex::new(source_topology_fences),
            queued: RwLock::new(queued),
            queue_hold: Mutex::new(None),
            queue_blockers: Mutex::new(HashMap::new()),
            lent_connections: Mutex::new(HashSet::new()),
            capacity,
            max_queue_depth: DEFAULT_MAX_QUEUE_DEPTH,
            queue_full_warnings: Mutex::new(QueueFullWarnings::default()),
            next_id: AtomicU64::new(initial_id),
            next_queue_id: AtomicU64::new(next_queue_id),
            next_waiter_claim: AtomicU64::new(1),
            persistence_path: Some(path.to_path_buf()),
            history_io_lock: Arc::new(Mutex::new(())),
            next_record_seq: AtomicU64::new(0),
            latest_record_seq: AtomicU64::new(0),
            compacted_through_seq: Arc::new(AtomicU64::new(0)),
            appends_since_compaction: AtomicUsize::new(excess_on_disk),
            terminal: RwLock::new(terminal),
            cancelled_wrappers: RwLock::new(cancelled_wrappers),
            heartbeat_persisted: Mutex::new(HashMap::new()),
            footprints: RwLock::new(FootprintBook::load(&footprint_path(path))),
            release_lock: tokio::sync::Mutex::new(()),
            journal: OwnershipJournal::default(),
            #[cfg(test)]
            fail_after_ownership_rename: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            ownership_folder_vanishes: std::sync::atomic::AtomicU32::new(0),
        };
        // A fresh start has nothing to make durable: the snapshot would hold
        // only the clock-derived queue epoch, which the next start recomputes,
        // and no queue ID has been issued yet. Skipping it keeps an fsync off
        // the path between binding the socket and serving it — on a worker
        // with heavy writeback that fsync stalled startup for 10+ seconds while
        // the bound socket accepted connections nobody answered.
        if ownership_existed {
            let edit = history.journal.edit();
            let active = history.active.write().unwrap_or_else(|e| e.into_inner());
            history.persist_ownership(active, edit, None)?;
        }
        Ok(history)
    }

    /// Persist a single record to the JSONL file (append mode), serialized
    /// against atomic [`Self::compact`] renames so no write lands on an
    /// unlinked inode or duplicates a record already included in a snapshot.
    fn persist_record_sync(
        path: &Path,
        record: &BuildRecord,
        seq: u64,
        io_lock: &Mutex<()>,
        compacted_through_seq: &AtomicU64,
    ) -> std::io::Result<()> {
        let _io_guard = io_lock.lock().unwrap_or_else(|e| e.into_inner());
        if seq <= compacted_through_seq.load(Ordering::Acquire) {
            return Ok(());
        }

        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;

        let mut line = serde_json::to_vec(record)?;
        line.push(b'\n');
        file.write_all(&line)?;
        file.flush()?;
        Ok(())
    }

    fn compaction_append_threshold(&self) -> usize {
        self.capacity.saturating_mul(2).max(200)
    }

    /// Return `true` when the on-disk `history.jsonl` has accumulated enough
    /// appended lines or bytes to warrant atomic compaction.
    pub fn needs_compaction(&self) -> bool {
        let Some(ref path) = self.persistence_path else {
            return false;
        };
        if self.appends_since_compaction.load(Ordering::Relaxed)
            >= self.compaction_append_threshold()
        {
            return true;
        }
        std::fs::metadata(path).is_ok_and(|meta| meta.len() > HISTORY_COMPACT_MAX_BYTES)
    }

    /// Compact `history.jsonl` if [`Self::needs_compaction`] reports excess growth.
    pub fn compact_if_needed(&self) -> std::io::Result<bool> {
        if !self.needs_compaction() {
            return Ok(false);
        }
        self.compact()?;
        Ok(true)
    }

    /// Compact the persistence file atomically to contain only the current
    /// bounded ring-buffer records (unique temp file + `fsync` + atomic rename).
    pub fn compact(&self) -> std::io::Result<()> {
        struct TempFileCleanup(Option<PathBuf>);
        impl Drop for TempFileCleanup {
            fn drop(&mut self) {
                if let Some(path) = self.0.take() {
                    let _ = std::fs::remove_file(path);
                }
            }
        }

        let Some(ref path) = self.persistence_path else {
            return Ok(());
        };

        let _io_guard = self
            .history_io_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (snapshot, snapshot_seq) = {
            let records = self.records.read().unwrap_or_else(|e| e.into_inner());
            (
                records.iter().cloned().collect::<Vec<_>>(),
                self.latest_record_seq.load(Ordering::Acquire),
            )
        };

        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;

        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("history.jsonl");
        let seq = COMPACT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!("{file_name}.tmp.{}.{seq}", std::process::id()));
        let mut cleanup = TempFileCleanup(Some(temp_path.clone()));

        {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)?;
            let mut writer = BufWriter::new(file);
            for record in &snapshot {
                serde_json::to_writer(&mut writer, record)?;
                writer.write_all(b"\n")?;
            }
            let file = writer.into_inner().map_err(|e| e.into_error())?;
            file.sync_all()?;
        }

        std::fs::rename(&temp_path, path)?;
        cleanup.0 = None;

        #[cfg(unix)]
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }

        self.compacted_through_seq
            .store(snapshot_seq, Ordering::Release);
        self.appends_since_compaction.store(0, Ordering::Relaxed);
        debug!(
            records = snapshot.len(),
            path = ?path,
            "Atomically compacted history file"
        );

        Ok(())
    }

    /// Write every state file again from memory, because their folder was
    /// removed while this daemon ran (bd-c4chd). All of them, not only the
    /// missing ones: a build that ended in between has started a new history
    /// file that holds nothing but itself.
    pub(crate) fn rewrite_files(&self) {
        let written = self.compact().and_then(|()| {
            let edit = self.journal.edit();
            let active = self.active_write_for_update(None);
            self.persist_ownership(active, edit, None)
        });
        if let Err(error) = written {
            warn!(%error, "Could not write the daemon state again");
        }
        let mut book = self.footprints.write().unwrap_or_else(|e| e.into_inner());
        self.persist_footprints(&mut book, Utc::now().timestamp());
        drop(book);
        self.persist_live_checkout_fences();
    }

    pub fn terminal_build(&self, build_id: u64, wrapper: &str) -> Option<BuildRecord> {
        self.terminal_operation(build_id, wrapper)
            .map(|(record, _)| record)
    }

    pub(crate) fn terminal_operation(
        &self,
        build_id: u64,
        wrapper: &str,
    ) -> Option<(BuildRecord, bool)> {
        self.terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&build_id)
            .filter(|receipt| receipt.local_wrapper_id.as_deref() == Some(wrapper))
            .map(|receipt| (receipt.record.clone(), receipt.preparation_only))
    }
    pub fn has_terminal_build(&self, build_id: u64) -> bool {
        self.terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&build_id)
    }

    pub(crate) async fn lock_releases(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.release_lock.lock().await
    }

    pub(crate) fn pending_disk_faults(&self) -> Vec<PendingDiskFault> {
        let mut faults: Vec<_> = self
            .terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter_map(|receipt| receipt.pending_disk_fault.clone())
            .collect();
        faults.sort_by_key(|fault| fault.build_id);
        faults
    }

    pub(crate) fn pending_disk_fault(&self, build_id: u64) -> Option<PendingDiskFault> {
        self.terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&build_id)
            .and_then(|receipt| receipt.pending_disk_fault.clone())
    }

    pub fn has_pending_disk_fault(&self, worker_id: &str) -> bool {
        self.terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|receipt| {
                receipt
                    .pending_disk_fault
                    .as_ref()
                    .is_some_and(|fault| fault.worker_id == worker_id)
            })
    }

    pub(crate) fn has_pending_disk_fault_for_endpoint(
        &self,
        endpoint: &WorkerEndpointIdentity,
    ) -> bool {
        self.terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|receipt| {
                receipt
                    .pending_disk_fault
                    .as_ref()
                    .is_some_and(|fault| fault.worker_endpoint.as_ref() == Some(endpoint))
            })
    }

    #[cfg(test)]
    pub(crate) fn unapplied_disk_fault(&self, build_id: u64) -> Option<PendingDiskFault> {
        self.terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&build_id)
            .and_then(|receipt| receipt.unapplied_disk_fault.clone())
    }

    /// The caller holds the bypass store lock until this commit finishes, so
    /// recovery cannot erase its incident receipt before acknowledgment.
    pub(crate) fn acknowledge_disk_fault(
        &self,
        build_id: u64,
        incident_id: &str,
    ) -> std::io::Result<()> {
        self.resolve_disk_fault(build_id, incident_id, false)
    }

    /// A mismatched or legacy fault remains inspectable in its terminal
    /// receipt, but cannot block admission or later quarantine any endpoint.
    pub(crate) fn archive_disk_fault(
        &self,
        build_id: u64,
        incident_id: &str,
    ) -> std::io::Result<()> {
        self.resolve_disk_fault(build_id, incident_id, true)
    }

    fn resolve_disk_fault(
        &self,
        build_id: u64,
        incident_id: &str,
        archive: bool,
    ) -> std::io::Result<()> {
        let _edit = self.journal.edit();
        let active = self.active.write().unwrap_or_else(|e| e.into_inner());
        let mut receipt = self
            .terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&build_id)
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "terminal build not found")
            })?;
        let Some(fault) = &receipt.pending_disk_fault else {
            return Ok(());
        };
        if fault.incident_id != incident_id {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "worker disk fault identity mismatch",
            ));
        }
        let fault = receipt.pending_disk_fault.take();
        if archive {
            receipt.unapplied_disk_fault = fault;
        }
        let _active = self.commit_receipt(active, &receipt, None)?;
        self.terminal
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(build_id, receipt);
        Ok(())
    }

    /// The wrapper a pre-2.1 client leaves out of its own release (GH #119).
    ///
    /// Clients v1.0.56 through v2.0.x send `local_wrapper_id` with
    /// `select-worker`, so their builds record one, but not with
    /// `release-worker`, which gained it in 2.1.0. Their release therefore
    /// fails the exact owner check in [`Self::complete_durable`], and the
    /// finished build keeps its slots until the stuck detector can confirm a
    /// remote cancel, which the old watchdog's orphaned timer blocks for the
    /// build timeout.
    ///
    /// Every 2.1+ client presents the wrapper it selected with. A release that
    /// omits it while the build recorded one is that legacy shape, and it is
    /// accepted only from the build's own client: the kernel-reported peer of
    /// the release connection must be the hook process recorded at selection,
    /// with the same PID and the same birth identity. A build without a
    /// recorded birth identity, another worker, or any other process gets
    /// `None` and stays under the exact check.
    pub(crate) fn legacy_release_wrapper(
        &self,
        build_id: u64,
        worker_id: &str,
        peer_pid: u32,
        peer_identity: &rch_common::process_identity::ProcessIdentity,
    ) -> Option<String> {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        let state = active.get(&build_id)?;
        let wrapper = state.local_wrapper_id.as_ref()?;
        let recorded = state.hook_process_identity.as_deref()?;
        let peer_identity = peer_identity.to_record()?;
        (state.worker_id == worker_id
            && state.hook_pid > 1
            && state.hook_pid == peer_pid
            && recorded == peer_identity)
            .then(|| wrapper.clone())
    }

    /// One locked transition owns both the durable terminal receipt and release.
    pub fn complete_durable(
        &self,
        build_id: u64,
        worker_id: &str,
        wrapper: Option<&str>,
        completion: BuildCompletion,
    ) -> std::io::Result<Option<(ActiveBuildState, BuildRecord)>> {
        self.complete_durable_with_disk_fault(build_id, worker_id, wrapper, completion, None, false)
    }

    /// Commit a fault with its exact owner's terminal receipt. Repeated
    /// requests can only resume that stored fault, never add or replace it.
    pub(crate) fn complete_durable_with_disk_fault(
        &self,
        build_id: u64,
        worker_id: &str,
        wrapper: Option<&str>,
        completion: BuildCompletion,
        disk_roots: Option<Vec<String>>,
        prelaunch_refused: bool,
    ) -> std::io::Result<Option<(ActiveBuildState, BuildRecord)>> {
        let BuildCompletion {
            exit_code,
            duration_ms,
            bytes_transferred,
            disk_peak_output_bytes,
            disk_peak_growth_bytes: disk_growth,
            disk_observation,
            timing,
            cancellation,
        } = completion;
        let mut stages = OwnershipTiming::new("completion", build_id);
        let edit = stages.lock(|| self.journal.edit());
        let active = self.active_write_for_update(Some(&mut stages));
        let Some(state) = active.get(&build_id) else {
            let terminal = self.terminal.read().unwrap_or_else(|e| e.into_inner());
            if terminal.get(&build_id).is_some_and(|receipt| {
                receipt.record.worker_id.as_deref() == Some(worker_id)
                    && receipt.local_wrapper_id.as_deref() == wrapper
            }) {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "unknown build or ownership mismatch",
            ));
        };
        if state.worker_id != worker_id || state.local_wrapper_id.as_deref() != wrapper {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "build ownership mismatch",
            ));
        }
        if prelaunch_refused
            && (state.location != BuildLocation::Remote
                || wrapper.is_none()
                || exit_code == 0
                || disk_peak_output_bytes.is_some()
                || disk_growth.is_some()
                || disk_observation.is_some()
                || cancellation.is_some())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "prelaunch refusal conflicts with release evidence",
            ));
        }
        if let Some(growth) = disk_growth.map(DiskGrowth::bytes) {
            let valid = state.location == BuildLocation::Remote
                // A supervisor that stops a build ends it with 137.
                && (exit_code == 137 || matches!(disk_growth, Some(DiskGrowth::Reached(_))))
                && cancellation.is_none()
                && disk_observation.is_none()
                && growth <= i64::MAX as u64
                && disk_peak_output_bytes.is_some_and(|peak| {
                    peak <= i64::MAX as u64
                        && growth
                            <= if state.has_warm_disk_budget() {
                                peak.saturating_mul(2)
                            } else {
                                peak
                            }
                });
            if !valid {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid worker-supervisor growth observation",
                ));
            }
        }
        if state.source_topology_mismatch.is_some() && exit_code == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "source topology refusal cannot complete successfully",
            ));
        }
        let record = BuildRecord {
            id: state.id,
            started_at: state.started_at.clone(),
            completed_at: Utc::now().to_rfc3339(),
            project_id: state.project_id.clone(),
            worker_id: Some(state.worker_id.clone()),
            command: state.command.clone(),
            exit_code,
            duration_ms: duration_ms.unwrap_or_else(|| state.started_age().as_millis() as u64),
            location: state.location,
            bytes_transferred,
            timing,
            cancellation,
        };
        let disk_fault = if exit_code != 0 {
            disk_roots
                .map(|roots| {
                    crate::bypass_recovery_service::validate_disk_fault_roots(&roots).map(|roots| {
                        PendingDiskFault {
                            build_id,
                            worker_id: worker_id.to_owned(),
                            incident_id: format!("build:{build_id}:{}", record.completed_at),
                            roots,
                            reported_unix_ms: u64::try_from(Utc::now().timestamp_millis())
                                .unwrap_or(0),
                            worker_endpoint: state.worker_endpoint.as_ref().map(|endpoint| {
                                WorkerEndpointIdentity::from_config(&endpoint.config)
                            }),
                            runtime_endpoint: state
                                .worker_endpoint
                                .as_ref()
                                .filter(|endpoint| endpoint.has_runtime_identity())
                                .cloned(),
                        }
                    })
                })
                .transpose()
                .map_err(|error| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string())
                })?
        } else {
            None
        };
        // The first terminal commit must retain a retarget already known by
        // the originating incarnation. Deferring this decision until bypass
        // publication loses ABA evidence if the daemon crashes in between.
        // Unknown restart epochs and same-generation retirement remain valid
        // durable obligations for their saved coordinates.
        let (pending_disk_fault, unapplied_disk_fault) = if state
            .worker_endpoint
            .as_ref()
            .is_some_and(WorkerEndpointSnapshot::source_was_retargeted)
        {
            (None, disk_fault)
        } else {
            (disk_fault, None)
        };
        let receipt = TerminalOwnership {
            record: record.clone(),
            local_wrapper_id: state.local_wrapper_id.clone(),
            preparation_only: state.location == BuildLocation::Remote
                && (prelaunch_refused || !state.remote_command_started()),
            source_topology_mismatch: state.source_topology_mismatch.clone(),
            pending_disk_fault,
            unapplied_disk_fault,
        };
        let queue_predecessors = self
            .queued
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|row| row.previous_attempt_id)
            .collect();
        prune_terminal_receipts(
            &mut self.terminal.write().unwrap_or_else(|e| e.into_inner()),
            Utc::now(),
            &queue_predecessors,
        );
        let mut active = self.commit_receipt(active, &receipt, Some(&mut stages))?;
        let state = active
            .remove(&build_id)
            .expect("edit gate retains the owner until durable");
        self.terminal
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(build_id, receipt);
        if state.has_disk_budget_reservation() {
            // Keep the old sample fenced before releasing `active`: completed
            // output still occupies disk even though its reservation is gone.
            self.disk_budget_completed_at
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(state.worker_id.clone(), Instant::now());
        }
        if let Some(fence) = SourceFence::from_record(&record, wrapper, Instant::now()) {
            let mut fences = self.source_fences.lock().unwrap_or_else(|e| e.into_inner());
            fences.retain(|fence| fence.created.elapsed() < SOURCE_FENCE_MAX_AGE);
            if fences.len() >= SOURCE_FENCE_LIMIT {
                fences.remove(0);
            }
            fences.push(fence);
        }
        drop(active);
        drop(edit);
        drop(stages);
        if !prelaunch_refused {
            self.learn_footprint(
                &state,
                exit_code,
                disk_peak_output_bytes.filter(|_| record.cancellation.is_none()),
                disk_growth,
                disk_observation,
                record.cancellation.is_some(),
            );
        }
        // Failed preparation remains useful diagnostic history. A successful
        // upload is an operation result retained by its ownership receipt,
        // not a completed build for duration, saved-time or success statistics.
        if state.location != BuildLocation::Remote
            || state.remote_command_started()
            || exit_code != 0
        {
            self.record(record.clone());
        }
        Ok(Some((state, record)))
    }

    fn active_write_for_update(&self, timing: Option<&mut OwnershipTiming>) -> ActiveWrite<'_> {
        let acquire = || self.active.write().unwrap_or_else(|e| e.into_inner());
        match timing {
            Some(timing) => timing.lock(acquire),
            None => acquire(),
        }
    }

    /// Keep the caller's edit gate across rollback-sensitive updates.
    fn commit_in_place(&self, active: ActiveWrite<'_>) -> std::io::Result<()> {
        let version = self.snapshot_ownership(
            &active,
            None,
            &self.queued.read().unwrap_or_else(|e| e.into_inner()),
            None,
        )?;
        drop(active);
        self.journal.wait(version, None)
    }

    /// An in-place change (e.g. reserving a new lane) is already present in
    /// the next snapshot. Release the edit gate as well as the active lock
    /// before waiting, so independent writes can supersede each other.
    fn persist_ownership(
        &self,
        active: ActiveWrite<'_>,
        edit: MutexGuard<'_, ()>,
        timing: Option<&mut OwnershipTiming>,
    ) -> std::io::Result<()> {
        let queued = self.queued.read().unwrap_or_else(|e| e.into_inner());
        if !queued.is_empty() {
            let occupied = occupied_wrapper_ids(
                &active,
                &self
                    .cancelled_wrappers
                    .read()
                    .unwrap_or_else(|e| e.into_inner()),
            );
            let mut remaining = queued.clone();
            remaining.retain(|state| {
                state
                    .local_wrapper_id
                    .as_deref()
                    .is_none_or(|wrapper| !occupied.contains(wrapper))
            });
            if remaining.len() != queued.len() {
                drop(queued);
                return self.commit_queue(active, remaining, None, timing);
            }
        }
        let version = self.snapshot_ownership(&active, None, &queued, None)?;
        drop(queued);
        drop(active);
        drop(edit);
        self.journal.wait(version, timing)
    }

    /// The caller holds the edit gate through publication. A failed write
    /// must leave the original queue visible, even after an uncertain rename.
    fn commit_queue(
        &self,
        active: ActiveWrite<'_>,
        queued: VecDeque<QueuedBuildState>,
        cancel: Option<&str>,
        mut timing: Option<&mut OwnershipTiming>,
    ) -> std::io::Result<()> {
        let version = self.snapshot_ownership(&active, None, &queued, cancel)?;
        drop(active);
        self.journal.wait(version, timing.as_deref_mut())?;
        let _active = self.active_write_for_update(timing);
        if let Some(wrapper) = cancel {
            self.cancelled_wrappers
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(wrapper.to_owned());
        }
        *self.queued.write().unwrap_or_else(|e| e.into_inner()) = queued;
        Ok(())
    }

    /// The original owner and its disk reservation stay visible while the
    /// terminal write is outstanding. The edit gate excludes a second commit
    /// of that owner until the caller finishes applying the durable receipt.
    fn commit_receipt(
        &self,
        active: ActiveWrite<'_>,
        receipt: &TerminalOwnership,
        mut timing: Option<&mut OwnershipTiming>,
    ) -> std::io::Result<ActiveWrite<'_>> {
        let version = self.snapshot_ownership(
            &active,
            Some(receipt),
            &self.queued.read().unwrap_or_else(|e| e.into_inner()),
            None,
        )?;
        drop(active);
        self.journal.wait(version, timing.as_deref_mut())?;
        Ok(self.active_write_for_update(timing))
    }

    fn snapshot_ownership(
        &self,
        active: &HashMap<u64, ActiveBuildState>,
        completed: Option<&TerminalOwnership>,
        queued: &VecDeque<QueuedBuildState>,
        cancel: Option<&str>,
    ) -> std::io::Result<u64> {
        if self.ownership_failed() {
            return Err(std::io::Error::other(
                "durable ownership uncertain; restart required",
            ));
        }
        let Some(path) = &self.persistence_path else {
            return Ok(0);
        };
        let path = path.with_extension("ownership.json");
        let terminal = self.terminal.read().unwrap_or_else(|e| e.into_inner());
        let mut snapshot = DurableOwnership {
            // Old loaders ignore unknown ActiveBuildState fields, so the
            // version must fence them before a warm proof can be discarded.
            version: 3,
            active: active
                .values()
                .filter(|state| completed.is_none_or(|receipt| receipt.record.id != state.id))
                .cloned()
                .collect(),
            completed: terminal
                .values()
                .filter(|receipt| completed.is_none_or(|new| new.record.id != receipt.record.id))
                .chain(completed)
                .cloned()
                .collect(),
            cancelled_wrappers: self
                .cancelled_wrappers
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            next_queue_id: Some(self.next_queue_id.load(Ordering::SeqCst)),
            queued: Some(queued.clone()),
            source_topology_fences: self
                .source_topology_fences
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone(),
        };
        if let Some(wrapper) = cancel {
            snapshot.cancelled_wrappers.insert(wrapper.to_owned());
        }
        self.journal.submit(OwnershipWrite {
            sequence: 0,
            path,
            snapshot,
            #[cfg(test)]
            fail_after_rename: self.fail_after_ownership_rename.load(Ordering::SeqCst),
            #[cfg(test)]
            folder_vanishes: self.ownership_folder_vanishes.swap(0, Ordering::SeqCst),
        })
    }
}

impl OwnershipWrite {
    /// A cache cleaner can remove the whole folder between two steps
    /// (bd-c4chd). The write holds everything and makes the folder itself, so
    /// it is repeated once instead of closing admission until a restart.
    fn commit(mut self) -> std::io::Result<()> {
        match self.write() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => self.write(),
            result => result,
        }
    }

    fn write(&mut self) -> std::io::Result<()> {
        let path = &self.path;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let temporary = path.with_extension("tmp");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary)?;
        let mut writer = std::io::BufWriter::new(file);
        serde_json::to_writer(&mut writer, &self.snapshot)?;
        let file = writer.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        #[cfg(test)]
        if self.folder_vanishes > 0 {
            self.folder_vanishes -= 1;
            std::fs::remove_dir_all(parent)?;
        }
        std::fs::rename(&temporary, path)?;
        #[cfg(test)]
        if self.fail_after_rename {
            return Err(std::io::Error::other(
                "injected post-rename ownership failure",
            ));
        }
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

/// Queue visibility is disjoint from live execution and cancellation. Terminal
/// attempts own no resources: a later queued attempt may explicitly bind its
/// predecessor without being removed by unrelated ownership publication.
fn occupied_wrapper_ids(
    active: &HashMap<u64, ActiveBuildState>,
    cancelled: &HashSet<String>,
) -> HashSet<String> {
    active
        .values()
        .filter_map(|state| state.local_wrapper_id.clone())
        .chain(cancelled.iter().cloned())
        .collect()
}

/// Only an explicitly bound, identity-consistent later selection may coexist
/// with an old terminal receipt. Legacy ambiguous overlaps remain invalid.
fn queue_predecessor_matches(
    queued: &QueuedBuildState,
    terminal: &HashMap<u64, TerminalOwnership>,
) -> bool {
    let latest = queued.local_wrapper_id.as_deref().and_then(|wrapper| {
        terminal
            .values()
            .filter(|receipt| receipt.local_wrapper_id.as_deref() == Some(wrapper))
            .max_by_key(|receipt| receipt.record.id)
    });
    match (queued.previous_attempt_id, latest) {
        (None, None) => true,
        (Some(previous), Some(receipt)) => {
            queued.selection_contract.is_some()
                && previous == receipt.record.id
                && receipt.record.location == BuildLocation::Remote
                && receipt.record.project_id == queued.project_id
                && receipt.record.command == queued.command
                && receipt.record.cancellation.is_none()
                && receipt.record.exit_code != 130
        }
        _ => false,
    }
}

/// The wrapper journal describes one attempt. A retry that was admitted on
/// a different worker must never revive its predecessor's fence on restart.
fn restore_source_fences(
    active: &HashMap<u64, ActiveBuildState>,
    terminal: &HashMap<u64, TerminalOwnership>,
) -> Vec<SourceFence> {
    let mut seen: HashSet<&str> = active
        .values()
        .filter_map(|build| build.local_wrapper_id.as_deref())
        .collect();
    let mut receipts: Vec<_> = terminal.values().collect();
    receipts.sort_unstable_by_key(|receipt| std::cmp::Reverse(receipt.record.id));

    let now = Utc::now();
    let mono = Instant::now();
    let mut fences: Vec<_> = receipts
        .into_iter()
        .filter_map(|receipt| {
            let wrapper = receipt.local_wrapper_id.as_deref()?;
            if !seen.insert(wrapper) {
                return None;
            }
            let completed = DateTime::parse_from_rfc3339(&receipt.record.completed_at).ok()?;
            // Clock rollback cannot prove that an owned claim has expired.
            let age = now
                .signed_duration_since(completed)
                .to_std()
                .unwrap_or_default();
            if age >= SOURCE_FENCE_MAX_AGE {
                return None;
            }
            SourceFence::from_record(&receipt.record, Some(wrapper), mono.checked_sub(age)?)
        })
        .collect();
    fences.sort_unstable_by_key(|fence| (fence.created, fence.build_id));
    fences.drain(..fences.len().saturating_sub(SOURCE_FENCE_LIMIT));
    fences
}

/// Drop receipts past retention, then the oldest beyond the cap. An
/// unparseable completion time sorts oldest. Queue predecessors are bounded by
/// the live queue and must survive until its successor leaves or is admitted.
fn prune_terminal_receipts(
    terminal: &mut HashMap<u64, TerminalOwnership>,
    now: DateTime<Utc>,
    queue_predecessors: &HashSet<u64>,
) {
    let cutoff = now - ChronoDuration::days(TERMINAL_RECEIPT_RETENTION_DAYS);
    terminal.retain(|id, receipt| {
        queue_predecessors.contains(id)
            || receipt.pending_disk_fault.is_some()
            || DateTime::parse_from_rfc3339(&receipt.record.completed_at)
                .map_or(true, |completed| completed >= cutoff)
    });
    let Some(excess) = terminal.len().checked_sub(MAX_TERMINAL_RECEIPTS) else {
        return;
    };
    let mut by_age: Vec<_> = terminal
        .iter()
        .filter(|(id, receipt)| {
            !queue_predecessors.contains(*id) && receipt.pending_disk_fault.is_none()
        })
        .map(|(id, receipt)| {
            (
                DateTime::parse_from_rfc3339(&receipt.record.completed_at).ok(),
                *id,
            )
        })
        .collect();
    by_age.sort_unstable();
    for (_, id) in by_age.into_iter().take(excess) {
        terminal.remove(&id);
    }
}

/// Learned footprints live beside the history log (`history.footprints.json`).
fn footprint_path(history_path: &Path) -> PathBuf {
    history_path.with_extension("footprints.json")
}

/// Advisory live-checkout fences live beside the history log
/// (`history.live_checkouts.json`) so restarting `rchd` does not wipe learned
/// dual-role live-checkout exclusions (`bd-1tash`), while leaving
/// `ownership.json` wire-compatible across rolling upgrades and rollbacks.
const LIVE_CHECKOUT_FENCES_VERSION: u32 = 1;
const LIVE_CHECKOUT_FUTURE_SKEW_TOLERANCE_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedLiveCheckoutFence {
    project_id: String,
    worker_id: String,
    fenced_at_unix_secs: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedLiveCheckoutFences {
    version: u32,
    #[serde(default)]
    fences: Vec<PersistedLiveCheckoutFence>,
}

fn live_checkout_fence_path(history_path: &Path) -> PathBuf {
    history_path.with_extension("live_checkouts.json")
}

fn write_live_checkout_fences_atomic(
    path: &Path,
    snapshot: &PersistedLiveCheckoutFences,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let staged = path.with_extension(format!("tmp.{}", std::process::id()));
    let encoded = serde_json::to_vec(snapshot)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    std::fs::write(&staged, encoded)?;
    std::fs::rename(&staged, path)
}

fn load_live_checkout_fences(path: &Path) -> HashMap<(String, String), Instant> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return HashMap::new(),
        Err(error) => {
            warn!(
                path = %path.display(),
                %error,
                "Ignoring unreadable advisory live-checkout fences"
            );
            return HashMap::new();
        }
    };
    let parsed: PersistedLiveCheckoutFences = match serde_json::from_slice(&bytes) {
        Ok(parsed) => parsed,
        Err(error) => {
            warn!(
                path = %path.display(),
                %error,
                "Ignoring malformed advisory live-checkout fences"
            );
            return HashMap::new();
        }
    };
    if parsed.version != LIVE_CHECKOUT_FENCES_VERSION {
        warn!(
            path = %path.display(),
            version = parsed.version,
            "Ignoring unsupported advisory live-checkout fence version"
        );
        return HashMap::new();
    }
    let now_unix = Utc::now().timestamp();
    let max_age_secs = i64::try_from(LIVE_CHECKOUT_FENCE_MAX_AGE.as_secs()).unwrap_or(i64::MAX);
    // Deduplicate by (project_id, worker_id), keeping the newest valid timestamp.
    let mut latest: HashMap<(String, String), i64> = HashMap::new();
    for entry in parsed.fences {
        if entry.project_id.trim().is_empty() || entry.worker_id.trim().is_empty() {
            continue;
        }
        if entry.fenced_at_unix_secs
            > now_unix.saturating_add(LIVE_CHECKOUT_FUTURE_SKEW_TOLERANCE_SECS)
        {
            continue;
        }
        let age_secs = now_unix.saturating_sub(entry.fenced_at_unix_secs).max(0);
        if age_secs >= max_age_secs {
            continue;
        }
        let key = (entry.project_id, entry.worker_id);
        latest
            .entry(key)
            .and_modify(|existing| {
                if entry.fenced_at_unix_secs > *existing {
                    *existing = entry.fenced_at_unix_secs;
                }
            })
            .or_insert(entry.fenced_at_unix_secs);
    }
    let mut ordered: Vec<((String, String), i64)> = latest.into_iter().collect();
    if ordered.len() > SOURCE_FENCE_LIMIT {
        ordered.sort_by_key(|a| std::cmp::Reverse(a.1));
        ordered.truncate(SOURCE_FENCE_LIMIT);
    }
    let mono_now = Instant::now();
    ordered
        .into_iter()
        .map(|(key, ts)| {
            let age_secs = u64::try_from(now_unix.saturating_sub(ts).max(0)).unwrap_or(0);
            let created = mono_now
                .checked_sub(Duration::from_secs(age_secs))
                .unwrap_or(mono_now);
            (key, created)
        })
        .collect()
}

fn build_disk(
    topology: Option<&rch_common::SourceTopology>,
    endpoint: Option<&WorkerEndpointSnapshot>,
) -> Option<BuildDisk> {
    Some(BuildDisk::of(topology?, &endpoint?.config))
}

/// The builds on `worker_id` that take room from `disk`, or every one there
/// if that is not known.
fn builds_on_disk<'a>(
    active: &'a HashMap<u64, ActiveBuildState>,
    worker_id: &'a str,
    disk: Option<BuildDisk>,
) -> impl Iterator<Item = &'a ActiveBuildState> {
    active.values().filter(move |state| {
        state.location == BuildLocation::Remote
            && state.worker_id == worker_id
            && BuildDisk::may_share(disk, state.build_disk())
    })
}

fn reserved_disk_headroom(
    active: &HashMap<u64, ActiveBuildState>,
    worker_id: &str,
    disk: Option<BuildDisk>,
) -> u64 {
    builds_on_disk(active, worker_id, disk).fold(0u64, |sum, state| {
        sum.saturating_add(active_disk_reservation_gib(state))
    })
}

/// What this daemon's builds on one worker charge the disk that a request is
/// judged on.
struct OwnDiskCharges {
    /// The largest floor of the request and these builds.
    floor_gib: u64,
    reserved_gib: u64,
    /// The part of `reserved_gib` that the sampled ledger does not have yet.
    pending_gib: u64,
}

fn own_disk_charges(
    active: &HashMap<u64, ActiveBuildState>,
    worker_id: &str,
    disk: &DiskHeadroomAdmission,
) -> OwnDiskCharges {
    let mut own = OwnDiskCharges {
        floor_gib: disk.floor_gib,
        reserved_gib: 0,
        pending_gib: 0,
    };
    for state in builds_on_disk(active, worker_id, disk.disk()) {
        own.floor_gib = own.floor_gib.max(state.disk_floor_gib);
        let growth = active_disk_reservation_gib(state);
        own.reserved_gib = own.reserved_gib.saturating_add(growth);
        if !state.disk_budget_in_ledger()
            || disk.capacity.as_ref().is_some_and(|sample| {
                state
                    .disk_launch_reported_at
                    .unwrap_or(state.started_at_mono)
                    >= sample.observed_at()
            })
        {
            own.pending_gib = own.pending_gib.saturating_add(growth);
        }
    }
    own
}

fn active_disk_reservation_gib(state: &ActiveBuildState) -> u64 {
    if state.disk_headroom_gib > 0 || !state.recovered {
        return u64::from(state.disk_headroom_gib);
    }
    // A job restored from an older daemon still consumes capacity. Missing
    // historical budgets must not make live output free to the new scheduler.
    u64::from(rch_common::BuildDiskBudget::growth_budget_gib(
        cold_job_footprint_gib(&state.command),
    ))
}

impl ActiveBuildState {
    /// Whether this build held a remote disk-budget reservation whose
    /// completion fences earlier disk-capacity observations on its worker.
    pub(crate) fn has_disk_budget_reservation(&self) -> bool {
        self.location == BuildLocation::Remote && active_disk_reservation_gib(self) > 0
    }
}

impl Default for BuildHistory {
    fn default() -> Self {
        Self::with_default_capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headroom::{
        cold_build_footprint_gib, cold_footprint_observation as cold_test_observation,
    };
    use rch_common::{WorkerId, test_guard};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tempfile::TempDir;

    /// GH #119: a pre-2.1 client's wrapper-less release resolves to the
    /// recorded wrapper only for the build's own hook process.
    #[test]
    fn legacy_release_wrapper_requires_the_builds_own_hook_process() {
        use rch_common::process_identity::{ProcessIdentity, ProcessStart};
        let history = BuildHistory::new(10);
        let pid = observable_test_process_id();
        let wrapper = format!("rchw-{}", uuid::Uuid::new_v4());
        let build = history.start_active_build_with_wrapper(
            "legacy-project".into(),
            "w".into(),
            "cargo build".into(),
            pid,
            Some(wrapper.clone()),
            2,
            BuildLocation::Remote,
        );
        let identity =
            ProcessIdentity::from_record(build.hook_process_identity.as_deref().unwrap()).unwrap();
        let mut reborn = identity.clone();
        reborn.start = match reborn.start {
            ProcessStart::Linux { ticks } => ProcessStart::Linux { ticks: ticks + 1 },
            ProcessStart::Darwin {
                seconds,
                microseconds,
            } => ProcessStart::Darwin {
                seconds: seconds + 1,
                microseconds,
            },
        };

        assert_eq!(
            history.legacy_release_wrapper(build.id, "w", pid, &identity),
            Some(wrapper.clone())
        );
        // Another worker, another PID, or the same PID with another birth
        // (a recycled PID) is not the build's client.
        assert_eq!(
            history.legacy_release_wrapper(build.id, "other", pid, &identity),
            None
        );
        assert_eq!(
            history.legacy_release_wrapper(build.id, "w", pid + 1, &identity),
            None
        );
        assert_eq!(
            history.legacy_release_wrapper(build.id, "w", pid, &reborn),
            None
        );
        assert_eq!(
            history.legacy_release_wrapper(build.id + 1000, "w", pid, &identity),
            None
        );

        // No recorded wrapper: nothing to resolve; the exact check already
        // matches a wrapper-less release. No recorded birth: never resolved.
        let unwrapped = history.start_active_build(
            "plain".into(),
            "w".into(),
            "cargo build".into(),
            pid,
            1,
            BuildLocation::Remote,
        );
        assert_eq!(
            history.legacy_release_wrapper(unwrapped.id, "w", pid, &identity),
            None
        );
        let unidentified = history.start_active_build_with_wrapper(
            "no-birth".into(),
            "w".into(),
            "cargo build".into(),
            0,
            Some(format!("rchw-{}", uuid::Uuid::new_v4())),
            1,
            BuildLocation::Remote,
        );
        assert!(unidentified.hook_process_identity.is_none());
        assert_eq!(
            history.legacy_release_wrapper(unidentified.id, "w", 0, &identity),
            None
        );

        // The exact owner check itself is unchanged: a wrapper-less release
        // is still refused, and the resolved wrapper completes the build.
        let refused = history
            .complete_durable(build.id, "w", None, disk_budget_completion(0))
            .unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            history
                .complete_durable(build.id, "w", Some(&wrapper), disk_budget_completion(0))
                .unwrap()
                .is_some()
        );
        assert_eq!(
            history.legacy_release_wrapper(build.id, "w", pid, &identity),
            None
        );
    }

    #[test]
    fn live_checkout_fences_are_per_project_and_expire() {
        let history = BuildHistory::new(10);
        assert!(history.live_checkout_fenced_workers("music").is_empty());
        history.fence_live_checkout("music", "hz2");
        history.fence_live_checkout("music", "hz2");
        history.fence_live_checkout("music", "ts1");
        assert_eq!(
            history.live_checkout_fenced_workers("music"),
            HashSet::from(["hz2".to_owned(), "ts1".to_owned()])
        );
        assert!(history.live_checkout_fenced_workers("other").is_empty());
        *history
            .live_checkout_fences
            .lock()
            .unwrap()
            .get_mut(&("music".to_owned(), "hz2".to_owned()))
            .unwrap() = Instant::now() - LIVE_CHECKOUT_FENCE_MAX_AGE;
        assert_eq!(
            history.live_checkout_fenced_workers("music"),
            HashSet::from(["ts1".to_owned()])
        );
    }

    #[test]
    fn live_checkout_fences_persist_across_restart_and_drop_expired_or_skewed() {
        let dir = tempfile::tempdir().unwrap();
        let history_path = dir.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(history_path.clone());
        history.fence_live_checkout("storage_ballast_helper", "ts1");
        history.fence_live_checkout("storage_ballast_helper", "ovh-a");
        history.fence_live_checkout("other_proj", "hz2");

        // Reload in a fresh BuildHistory (simulating rchd restart/upgrade).
        let reloaded = BuildHistory::load_from_file(&history_path, 10).unwrap();
        assert_eq!(
            reloaded.live_checkout_fenced_workers("storage_ballast_helper"),
            HashSet::from(["ts1".to_owned(), "ovh-a".to_owned()])
        );
        assert_eq!(
            reloaded.live_checkout_fenced_workers("other_proj"),
            HashSet::from(["hz2".to_owned()])
        );

        // Manually inject expired, far-future, empty, and valid entries into
        // the sidecar and confirm only the valid non-expired entry survives.
        let now = Utc::now().timestamp();
        let sidecar = PersistedLiveCheckoutFences {
            version: LIVE_CHECKOUT_FENCES_VERSION,
            fences: vec![
                PersistedLiveCheckoutFence {
                    project_id: "sbh".into(),
                    worker_id: "ts1".into(),
                    fenced_at_unix_secs: now - 60,
                },
                PersistedLiveCheckoutFence {
                    project_id: "sbh".into(),
                    worker_id: "expired".into(),
                    fenced_at_unix_secs: now - (LIVE_CHECKOUT_FENCE_MAX_AGE.as_secs() as i64) - 5,
                },
                PersistedLiveCheckoutFence {
                    project_id: "sbh".into(),
                    worker_id: "future-skewed".into(),
                    fenced_at_unix_secs: now + 3600,
                },
                PersistedLiveCheckoutFence {
                    project_id: "".into(),
                    worker_id: "bad".into(),
                    fenced_at_unix_secs: now - 10,
                },
            ],
        };
        write_live_checkout_fences_atomic(&live_checkout_fence_path(&history_path), &sidecar)
            .unwrap();
        let reloaded2 = BuildHistory::load_from_file(&history_path, 10).unwrap();
        assert_eq!(
            reloaded2.live_checkout_fenced_workers("sbh"),
            HashSet::from(["ts1".to_owned()])
        );

        // Corrupt sidecar must degrade cleanly without breaking history load.
        std::fs::write(live_checkout_fence_path(&history_path), b"{not json").unwrap();
        let reloaded3 = BuildHistory::load_from_file(&history_path, 10).unwrap();
        assert!(reloaded3.live_checkout_fenced_workers("sbh").is_empty());
    }

    #[test]
    fn source_busy_fences_are_per_project_refresh_and_expire() {
        let history = BuildHistory::new(10);
        assert!(history.source_busy_fenced_workers("mtdt").is_empty());
        history.fence_source_busy("mtdt", "vmi1293453");
        history.fence_source_busy("mtdt", "vmi1264463");
        assert_eq!(
            history.source_busy_fenced_workers("mtdt"),
            HashSet::from(["vmi1293453".to_owned(), "vmi1264463".to_owned()])
        );
        assert!(history.source_busy_fenced_workers("other").is_empty());
        // Live-checkout fences are a separate verdict with a longer life.
        assert!(history.live_checkout_fenced_workers("mtdt").is_empty());
        let expired = Instant::now() - SOURCE_BUSY_FENCE_MAX_AGE;
        for worker in ["vmi1293453", "vmi1264463"] {
            *history
                .source_busy_fences
                .lock()
                .unwrap()
                .get_mut(&("mtdt".to_owned(), worker.to_owned()))
                .unwrap() = expired;
        }
        // A worker still held when its fence lapses is fenced again by the
        // next refusal.
        history.fence_source_busy("mtdt", "vmi1293453");
        assert_eq!(
            history.source_busy_fenced_workers("mtdt"),
            HashSet::from(["vmi1293453".to_owned()])
        );
    }

    #[test]
    fn source_busy_overlay_hint_expires_and_never_joins_mirrors_or_invalid_ids() {
        let history = BuildHistory::new(10);
        let first = "demo::clean-overlay::0123456789abcdef";
        let next = "demo::clean-overlay::fedcba9876543210";
        history.fence_source_busy(first, "occupied");
        history.fence_source_busy("demo", "mirror");
        history.fence_source_busy("demo::clean-overlay::short", "invalid");
        assert!(history.source_busy_fenced_workers(next).is_empty());
        assert_eq!(
            history.source_busy_overlay_workers(next),
            HashSet::from(["occupied".to_owned()])
        );
        // Started from another folder: only the first eight digits, the pool, agree.
        assert_eq!(
            history.source_busy_overlay_workers("app::clean-overlay::01234567aaaaaaaa"),
            HashSet::from(["occupied".to_owned()])
        );
        for project in [
            "demo",
            "demo::clean-overlay::short",
            "other::clean-overlay::fedcba9876543210",
        ] {
            assert!(history.source_busy_overlay_workers(project).is_empty());
        }
        *history
            .source_busy_fences
            .lock()
            .unwrap()
            .get_mut(&(first.to_owned(), "occupied".to_owned()))
            .unwrap() = Instant::now() - SOURCE_BUSY_FENCE_MAX_AGE;
        assert!(history.source_busy_overlay_workers(next).is_empty());
    }

    async fn source_topology_test_admission(
        history: &BuildHistory,
        owner: &str,
    ) -> ActiveBuildState {
        source_topology_test_admission_for(
            history,
            owner,
            Some(source_topology_test_mismatch().topology),
        )
        .await
    }

    async fn source_topology_test_admission_for(
        history: &BuildHistory,
        owner: &str,
        topology: Option<rch_common::SourceTopology>,
    ) -> ActiveBuildState {
        let worker = crate::workers::WorkerState::new(rch_common::WorkerConfig {
            id: WorkerId::new("layout-worker"),
            host: "layout-host".into(),
            user: "builder".into(),
            identity_file: "~/.ssh/id_ed25519".into(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            tools: vec![],
            remote_base: None,
        });
        let admission = history
            .try_start_active_build_in_lanes(
                format!("project-{owner}"),
                "layout-worker".into(),
                "cargo check".into(),
                std::process::id(),
                Some(owner.into()),
                1,
                BuildLocation::Remote,
                None,
                DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
                topology,
                1,
            )
            .unwrap();
        let ActiveBuildAdmission::Admitted(state) = admission else {
            panic!("source topology fixture must be admitted: {admission:?}");
        };
        *state
    }

    fn source_topology_test_mismatch() -> rch_common::SourceTopologyMismatch {
        rch_common::SourceTopologyMismatch {
            topology: rch_common::SourceTopology {
                canonical_root: "/Users/dispatcher/projects".into(),
                alias_root: "/dp".into(),
            },
            detail: "conflicting alias base: /dp -> /data/projects".into(),
        }
    }

    #[tokio::test]
    async fn source_topology_revalidation_cannot_clear_a_newer_owned_refusal() {
        let temporary = TempDir::new().unwrap();
        let path = temporary.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let mismatch = source_topology_test_mismatch();
        let first = source_topology_test_admission(&history, "first").await;
        // Both attempts were admitted before either reported its refusal.
        let second = source_topology_test_admission(&history, "second").await;
        history
            .record_source_topology_mismatch(first.id, "layout-worker", Some("first"), &mismatch)
            .unwrap();
        let observed = history.source_topology_fences().pop().unwrap();
        history
            .record_source_topology_mismatch(second.id, "layout-worker", Some("second"), &mismatch)
            .unwrap();
        let mut observations = vec![observed];
        for owner in ["third", "fourth"] {
            let mut other_mapping = mismatch.clone();
            other_mapping.topology.alias_root = format!("/alias-{owner}");
            let admitted = source_topology_test_admission_for(
                &history,
                owner,
                Some(other_mapping.topology.clone()),
            )
            .await;
            history
                .record_source_topology_mismatch(
                    admitted.id,
                    "layout-worker",
                    Some(owner),
                    &other_mapping,
                )
                .unwrap();
            observations.push(
                history
                    .source_topology_fences()
                    .into_iter()
                    .find(|fence| fence.build_id == admitted.id)
                    .unwrap(),
            );
        }
        assert_eq!(history.source_topology_fences().len(), 3);
        // Two current mappings clear together; the newer refusal replacing
        // the first inspected mapping must survive the same atomic commit.
        history.clear_source_topology_fences(&observations).unwrap();
        assert_eq!(history.source_topology_fences().len(), 1);
        assert_eq!(history.source_topology_fences()[0].build_id, second.id);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(
            restored.source_topology_fences(),
            history.source_topology_fences()
        );
        let current = restored.source_topology_fences().pop().unwrap();
        restored.clear_source_topology_fence(&current).unwrap();
        // A repeated release report from a live owner is also idempotent.
        restored
            .record_source_topology_mismatch(second.id, "layout-worker", Some("second"), &mismatch)
            .unwrap();
        assert!(restored.source_topology_fences().is_empty());
    }

    #[tokio::test]
    async fn source_topology_uncertain_publication_closes_admission_until_restart() {
        let temporary = TempDir::new().unwrap();
        let path = temporary.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let owner = source_topology_test_admission(&history, "owner").await;
        let mismatch = source_topology_test_mismatch();
        history
            .fail_after_ownership_rename
            .store(true, Ordering::SeqCst);
        assert!(
            history
                .record_source_topology_mismatch(
                    owner.id,
                    "layout-worker",
                    Some("owner"),
                    &mismatch
                )
                .is_err()
        );
        assert!(history.ownership_failed());
        assert!(history.active_build(owner.id).is_some());
        assert_eq!(history.source_topology_fences().len(), 1);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(!restored.ownership_failed());
        assert_eq!(
            restored.source_topology_fences(),
            history.source_topology_fences()
        );
        assert_eq!(
            restored
                .active_build(owner.id)
                .unwrap()
                .source_topology_mismatch,
            Some(mismatch)
        );
    }

    #[tokio::test]
    async fn source_topology_corrupt_or_duplicate_durable_fences_refuse_reload() {
        let temporary = TempDir::new().unwrap();
        let path = temporary.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let owner = source_topology_test_admission(&history, "owner").await;
        history
            .record_source_topology_mismatch(
                owner.id,
                "layout-worker",
                Some("owner"),
                &source_topology_test_mismatch(),
            )
            .unwrap();
        let snapshot: serde_json::Value =
            serde_json::from_reader(File::open(path.with_extension("ownership.json")).unwrap())
                .unwrap();
        let mut corrupted = snapshot.clone();
        corrupted["active"][0]["requested_source_topology"]["alias_root"] =
            serde_json::json!("/different-admitted-alias");
        std::fs::write(
            path.with_extension("ownership.json"),
            serde_json::to_vec(&corrupted).unwrap(),
        )
        .unwrap();
        assert!(
            BuildHistory::load_from_file(&path, 10).is_err(),
            "refusal must match its durable admission scope"
        );
        let mut corrupted = snapshot.clone();
        corrupted["source_topology_fences"][0]["mismatch"]["topology"]["alias_root"] =
            serde_json::json!("/dp/../other");
        std::fs::write(
            path.with_extension("ownership.json"),
            serde_json::to_vec(&corrupted).unwrap(),
        )
        .unwrap();
        assert!(BuildHistory::load_from_file(&path, 10).is_err());
        let mut duplicate = snapshot;
        let first = duplicate["source_topology_fences"][0].clone();
        duplicate["source_topology_fences"]
            .as_array_mut()
            .unwrap()
            .push(first);
        std::fs::write(
            path.with_extension("ownership.json"),
            serde_json::to_vec(&duplicate).unwrap(),
        )
        .unwrap();
        assert!(BuildHistory::load_from_file(&path, 10).is_err());
    }

    #[tokio::test]
    async fn source_topology_late_refusal_preserves_terminal_cancellation() {
        let history = BuildHistory::new(10);
        let owner = source_topology_test_admission(&history, "owner").await;
        history
            .complete_durable(
                owner.id,
                "layout-worker",
                Some("owner"),
                BuildCompletion {
                    exit_code: 130,
                    duration_ms: None,
                    bytes_transferred: None,
                    disk_peak_output_bytes: None,
                    disk_peak_growth_bytes: None,
                    disk_observation: None,
                    timing: None,
                    cancellation: None,
                },
            )
            .unwrap();
        history
            .record_source_topology_mismatch(
                owner.id,
                "layout-worker",
                Some("owner"),
                &source_topology_test_mismatch(),
            )
            .unwrap();
        assert!(history.source_topology_fences().is_empty());
        assert_eq!(
            history.terminal_build(owner.id, "owner").unwrap().exit_code,
            130
        );
        assert!(
            history
                .record_source_topology_mismatch(
                    owner.id,
                    "layout-worker",
                    Some("wrong-owner"),
                    &source_topology_test_mismatch()
                )
                .is_err()
        );
    }

    #[test]
    fn a_failed_remote_build_fences_its_worker_until_its_lease_releases_source() {
        let history = BuildHistory::new(10);
        let held = "rchw-10000000-0000-4000-8000-0000000000f1";
        let start = |worker: &str, wrapper: &str, location| {
            history.start_active_build_with_wrapper(
                "music".into(),
                worker.into(),
                "cargo test".into(),
                0,
                Some(wrapper.into()),
                1,
                location,
            )
        };
        let failed = start("w1", held, BuildLocation::Remote);
        let succeeded = start(
            "w2",
            "rchw-10000000-0000-4000-8000-0000000000f2",
            BuildLocation::Remote,
        );
        let unkeyed = start("w3", "not-a-wrapper", BuildLocation::Remote);
        let local = start(
            "w4",
            "rchw-10000000-0000-4000-8000-0000000000f4",
            BuildLocation::Local,
        );
        for (build, exit_code) in [
            (&failed, 102),
            (&succeeded, 0),
            (&unkeyed, 130),
            (&local, 1),
        ] {
            history
                .complete_durable(
                    build.id,
                    &build.worker_id,
                    build.local_wrapper_id.as_deref(),
                    BuildCompletion {
                        exit_code,
                        duration_ms: Some(1),
                        bytes_transferred: None,
                        disk_peak_output_bytes: None,
                        disk_peak_growth_bytes: None,
                        disk_observation: None,
                        timing: None,
                        cancellation: None,
                    },
                )
                .unwrap();
        }
        // The slot is gone, but the worker still refuses this project's root.
        assert!(history.active_workers_for_project("music").is_empty());
        let fenced = history.source_fenced_workers("music", |_| true);
        assert_eq!(fenced, HashSet::from(["w1".to_owned()]));
        assert!(history.source_fenced_workers("other", |_| true).is_empty());
        // Once the lease no longer owns source the fence is gone for good.
        assert!(
            history
                .source_fenced_workers("music", |wrapper| wrapper != held)
                .is_empty()
        );
        assert!(history.source_fenced_workers("music", |_| true).is_empty());

        // An unanswered lease cannot hold a worker past the recovery window.
        let again = start("w1", held, BuildLocation::Remote);
        history
            .complete_durable(
                again.id,
                "w1",
                Some(held),
                BuildCompletion {
                    exit_code: 130,
                    duration_ms: Some(1),
                    bytes_transferred: None,
                    disk_peak_output_bytes: None,
                    disk_peak_growth_bytes: None,
                    disk_observation: None,
                    timing: None,
                    cancellation: None,
                },
            )
            .unwrap();
        assert_eq!(history.source_fenced_workers("music", |_| true).len(), 1);
        history.source_fences.lock().unwrap()[0].created =
            Instant::now().checked_sub(SOURCE_FENCE_MAX_AGE).unwrap();
        assert!(history.source_fenced_workers("music", |_| true).is_empty());
    }

    #[tokio::test]
    async fn restart_fences_only_current_failed_attempts_within_the_original_window() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let wrapper = rch_common::job_identity::new_local_wrapper_id;
        let held = wrapper();
        let failed = complete_retry_attempt(&history, "held-worker", &held);
        let expired = complete_retry_attempt(&history, "expired-worker", &wrapper());
        let retried = wrapper();
        complete_retry_attempt(&history, "original-worker", &retried);
        let start = |history: &BuildHistory, worker: &str, wrapper: String| {
            history
                .try_start_active_build_with_wrapper(
                    "retry-project".into(),
                    worker.into(),
                    "cargo build".into(),
                    0,
                    Some(wrapper),
                    1,
                    BuildLocation::Remote,
                )
                .unwrap()
        };
        let success = start(&history, "replacement-worker", retried).unwrap();
        {
            let mut receipts = history.terminal.write().unwrap();
            receipts.get_mut(&expired.id).unwrap().record.completed_at =
                (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
            receipts.get_mut(&failed.id).unwrap().record.completed_at =
                (Utc::now() - ChronoDuration::minutes(20)).to_rfc3339();
        }
        finish_owned(&history, &success, 0);
        let active = wrapper();
        complete_retry_attempt(&history, "retried-worker", &active);
        assert!(start(&history, "current-worker", active).is_some());
        drop(history);

        let loaded = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(
            loaded.source_fenced_workers("retry-project", |_| true),
            HashSet::from(["held-worker".to_owned()])
        );
        assert!(start(&loaded, "held-worker", wrapper()).is_none());
        let age = loaded.source_fences.lock().unwrap()[0].created.elapsed();
        assert!(age >= Duration::from_secs(20 * 60));
        assert!(
            loaded
                .source_fenced_workers("retry-project", |owner| owner != held)
                .is_empty()
        );
        assert!(start(&loaded, "held-worker", wrapper()).is_some());
    }

    fn source_fence_admission(history: &BuildHistory, wrapper: &str) -> ActiveBuildAdmission {
        history
            .try_start_active_build_in_lanes(
                "fenced-project".into(),
                "fenced-worker".into(),
                "cargo check".into(),
                0,
                Some(wrapper.into()),
                1,
                BuildLocation::Remote,
                None,
                DiskHeadroomAdmission::default(),
                None,
                None,
                1,
            )
            .unwrap()
    }

    #[test]
    fn atomic_admission_rechecks_source_fence_after_terminal_completion() {
        let history = BuildHistory::new(10);
        let wrapper = "rchw-10000000-0000-4000-8000-0000000000f1";
        let ActiveBuildAdmission::Admitted(owner) = source_fence_admission(&history, wrapper)
        else {
            panic!("initial owner must be admitted");
        };
        let earlier_source_exclusions = history.source_fenced_workers("fenced-project", |_| true);
        assert!(earlier_source_exclusions.is_empty());

        history
            .complete_durable(
                owner.id,
                "fenced-worker",
                Some(wrapper),
                disk_budget_completion(130),
            )
            .unwrap();
        assert!(history.active_builds().is_empty());
        let successor = "rchw-10000000-0000-4000-8000-0000000000f2";
        assert!(matches!(
            source_fence_admission(&history, successor),
            ActiveBuildAdmission::SourceFenceChanged
        ));
        assert!(history.active_builds().is_empty());

        // Reconciliation retains unresolved ownership, and only the exact
        // lease's settled-source observation permits a fresh admission.
        assert_eq!(
            history.source_fenced_workers("fenced-project", |_| true),
            HashSet::from(["fenced-worker".into()])
        );
        assert!(matches!(
            source_fence_admission(&history, successor),
            ActiveBuildAdmission::SourceFenceChanged
        ));
        assert!(
            history
                .source_fenced_workers("fenced-project", |observed| {
                    assert_eq!(observed, wrapper);
                    false
                })
                .is_empty()
        );
        let ActiveBuildAdmission::Admitted(next) = source_fence_admission(&history, successor)
        else {
            panic!("settled source must restore admission");
        };
        assert_ne!(next.id, owner.id);
        assert!(matches!(
            source_fence_admission(&history, "competing-wrapper"),
            ActiveBuildAdmission::Rejected
        ));

        // This is still a bounded scheduling cache: preserve its existing
        // expiry policy at the atomic check as well as the advisory read.
        history
            .complete_durable(
                next.id,
                "fenced-worker",
                Some(successor),
                disk_budget_completion(130),
            )
            .unwrap();
        history.source_fences.lock().unwrap()[0].created =
            Instant::now().checked_sub(SOURCE_FENCE_MAX_AGE).unwrap();
        assert!(matches!(
            source_fence_admission(&history, "after-cache-expiry"),
            ActiveBuildAdmission::Admitted(_)
        ));
    }

    #[test]
    fn stale_source_reconciliation_cannot_remove_a_new_attempts_fence() {
        let history = BuildHistory::new(10);
        let wrapper = "rchw-10000000-0000-4000-8000-0000000000f1";
        let ActiveBuildAdmission::Admitted(first) = source_fence_admission(&history, wrapper)
        else {
            panic!("initial owner must be admitted");
        };
        history
            .complete_durable(
                first.id,
                "fenced-worker",
                Some(wrapper),
                disk_budget_completion(130),
            )
            .unwrap();

        history.source_fenced_workers("fenced-project", |observed| {
            assert_eq!(observed, wrapper);
            // This read observed settlement of the first attempt. Before it
            // prunes that snapshot, another selector reconciles the old fence
            // and the same wrapper retries and completes on the same worker.
            assert!(
                history
                    .source_fenced_workers("fenced-project", |_| false)
                    .is_empty()
            );
            let ActiveBuildAdmission::Admitted(next) = source_fence_admission(&history, wrapper)
            else {
                panic!("the wrapper may retry after its prior source is settled");
            };
            assert_ne!(next.id, first.id);
            history
                .complete_durable(
                    next.id,
                    "fenced-worker",
                    Some(wrapper),
                    disk_budget_completion(130),
                )
                .unwrap();
            false
        });

        assert_eq!(
            history.source_fenced_workers("fenced-project", |_| true),
            HashSet::from(["fenced-worker".into()])
        );
        assert!(matches!(
            source_fence_admission(&history, "competing-wrapper"),
            ActiveBuildAdmission::SourceFenceChanged
        ));
        assert!(history.active_builds().is_empty());
    }

    fn disk_budget_admit(
        history: &BuildHistory,
        project: &str,
        worker: &str,
        budget: u32,
        free: f64,
    ) -> Option<ActiveBuildState> {
        disk_budget_admit_snapshot(
            history,
            project,
            worker,
            DiskHeadroomAdmission {
                requested_gib: budget,
                floor_gib: 0,
                warm_policy: None,
                capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                    worker,
                    free,
                    Duration::ZERO,
                )),
            },
        )
    }

    fn disk_budget_admit_snapshot(
        history: &BuildHistory,
        project: &str,
        worker: &str,
        disk: DiskHeadroomAdmission,
    ) -> Option<ActiveBuildState> {
        history
            .try_start_active_build_with_waiter(
                project.into(),
                worker.into(),
                "cargo test".into(),
                0,
                Some(format!("owner-{project}-{worker}")),
                1,
                BuildLocation::Remote,
                None,
                disk,
                None,
            )
            .unwrap()
    }

    #[test]
    fn project_lanes_admit_one_build_per_lane_and_reuse_freed_lanes() {
        // bd-sgvod: three lanes on one worker, one project.
        let history = BuildHistory::new(10);
        let start = |worker: &str, wrapper: &str, lanes: u32| {
            let admission = history
                .try_start_active_build_in_lanes(
                    "mtdt".into(),
                    worker.into(),
                    "bash scripts/gate_of_record_job.sh".into(),
                    0,
                    Some(wrapper.into()),
                    1,
                    BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission::default(),
                    None,
                    None,
                    lanes,
                )
                .unwrap();
            match admission {
                ActiveBuildAdmission::Admitted(state) => Some(*state),
                ActiveBuildAdmission::Rejected => None,
                ActiveBuildAdmission::DiskHeadroomRejected(reason) => {
                    panic!("lane fixture has no disk budget: {reason}");
                }
                ActiveBuildAdmission::HeldForOlderWaiter => panic!("lane fixture has no waiter"),
                ActiveBuildAdmission::SourceFenceChanged => {
                    panic!("lane fixture has no unresolved source fence");
                }
            }
        };
        let a = start("hz3", "w-a", 3).expect("lane 0");
        let wrapper = rch_common::job_identity::new_local_wrapper_id();
        let b = start("hz3", &wrapper, 3).expect("lane 1");
        let c = start("hz3", "w-c", 3).expect("lane 2");
        assert_eq!((a.project_lane, b.project_lane, c.project_lane), (0, 1, 2));
        assert!(start("hz3", "w-d", 3).is_none(), "every lane is busy");
        // Another worker has its own lanes.
        assert_eq!(start("hz4", "w-e", 3).unwrap().project_lane, 0);
        // A worker with one lane keeps the historical one-build rule.
        assert!(start("hz4", "w-f", 1).is_none());
        let owners = history.project_lane_occupancy("mtdt");
        assert_eq!(owners["hz3"].count, 3);
        assert_eq!(owners["hz3"].build_id, b.id);
        assert_eq!(
            owners["hz3"].local_wrapper_id.as_deref(),
            Some(wrapper.as_str())
        );
        assert_eq!(owners["hz4"].count, 1);
        assert_eq!(owners["hz4"].local_wrapper_id, None);
        assert!(history.project_lane_occupancy("other").is_empty());

        // The lowest freed lane is reused.
        history.finish_active_build(b.id, 0, None, None, None);
        let owners = history.project_lane_occupancy("mtdt");
        assert_eq!(owners["hz3"].count, 2);
        assert_eq!(owners["hz3"].build_id, a.id.min(c.id));
        assert_eq!(owners["hz3"].local_wrapper_id, None);
        assert_eq!(start("hz3", "w-g", 3).unwrap().project_lane, 1);

        // The lane survives the durable ownership snapshot.
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(json["project_lane"], 2);
        let zero = serde_json::to_value(&a).unwrap();
        assert!(zero.get("project_lane").is_none(), "lane 0 stays implicit");
        let restored: ActiveBuildState = serde_json::from_value(zero).unwrap();
        assert_eq!(restored.project_lane, 0);

        // bd-ufkoa: overlay builds of one pool take turns on a worker, even
        // one with several lanes. Another pool, and builds without one, do not.
        let start = |project: &str, wrapper: &str| {
            history
                .try_start_active_build_in_lanes(
                    project.into(),
                    "hz5".into(),
                    "cargo test".into(),
                    0,
                    Some(wrapper.into()),
                    1,
                    BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission::default(),
                    None,
                    None,
                    3,
                )
                .unwrap()
        };
        let overlay = |pool: Option<&str>, invocation: &str| {
            rch_common::pooled_target_key::overlay_build_identity(
                "mtdt",
                pool,
                &blake3::hash(invocation.as_bytes()),
            )
        };
        let ActiveBuildAdmission::Admitted(first) = start(&overlay(Some("dev"), "1"), "o-1") else {
            panic!("the first build of a pool must start");
        };
        assert!(matches!(
            start(&overlay(Some("dev"), "2"), "o-2"),
            ActiveBuildAdmission::Rejected
        ));
        for (project, wrapper) in [
            (overlay(Some("release"), "3"), "o-3"),
            (overlay(None, "4"), "o-4"),
            (overlay(None, "5"), "o-5"),
        ] {
            assert!(
                matches!(start(&project, wrapper), ActiveBuildAdmission::Admitted(_)),
                "{project}"
            );
        }
        let owners = history.project_lane_occupancy(&overlay(Some("dev"), "2"));
        assert_eq!((owners.len(), owners["hz5"].build_id), (1, first.id));
        history.finish_active_build(first.id, 0, None, None, None);
        assert!(matches!(
            start(&overlay(Some("dev"), "2"), "o-2"),
            ActiveBuildAdmission::Admitted(_)
        ));
    }

    fn disk_budget_completion(exit_code: i32) -> BuildCompletion {
        BuildCompletion {
            exit_code,
            duration_ms: None,
            bytes_transferred: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            timing: None,
            cancellation: None,
        }
    }

    fn finish_owned(history: &BuildHistory, active: &ActiveBuildState, exit_code: i32) {
        // A restarted daemon refuses heartbeats from a recovered build without
        // its original process identity. Its phase is whatever was persisted
        // before the restart, so fixtures record execution before dropping it.
        if !history
            .active_build(active.id)
            .is_some_and(|state| state.recovered)
        {
            record_test_execution(history, active);
        }
        history
            .complete_durable(
                active.id,
                &active.worker_id,
                active.local_wrapper_id.as_deref(),
                disk_budget_completion(exit_code),
            )
            .unwrap()
            .unwrap();
    }

    fn record_test_execution(history: &BuildHistory, active: &ActiveBuildState) {
        history.record_test_remote_execution(active);
    }

    async fn warm_test_endpoint() -> WorkerEndpointSnapshot {
        crate::workers::WorkerState::new(rch_common::WorkerConfig {
            id: WorkerId::new("issue132-worker"),
            host: "issue132-host".into(),
            user: "builder".into(),
            identity_file: "test-key".into(),
            total_slots: 16,
            priority: 100,
            tags: vec![],
            tools: vec![],
            remote_base: None,
        })
        .endpoint_snapshot()
        .await
    }

    fn warm_test_request(project: &str, command: &str) -> rch_common::SelectionRequest {
        serde_json::from_value(serde_json::json!({
            "project": project,
            "command": command,
            "estimated_cores": 1,
            "disk_observation_version": rch_common::BuildDiskObservation::VERSION,
        }))
        .unwrap()
    }

    /// The shared policy's cold prior for a request, and the budget it funds,
    /// both in GiB. Literals went stale when the policy changed (bd-ul5g5).
    fn warm_test_cold_gib(request: &rch_common::SelectionRequest) -> (f64, u64) {
        let prior = rch_common::BuildDiskBudget::cold_growth_gib(
            request.command.as_deref().expect("test command"),
        )
        .expect("test command has a cold prior");
        let prior = f64::from(prior);
        let budget = rch_common::BuildDiskBudget::growth_budget_gib(prior);
        (prior, u64::from(budget))
    }

    fn warm_test_disk(
        endpoint: &WorkerEndpointSnapshot,
        budget: rch_common::BuildDiskBudget,
        free_gib: f64,
    ) -> DiskHeadroomAdmission {
        DiskHeadroomAdmission {
            requested_gib: u32::try_from(
                budget
                    .max_growth_bytes
                    .div_ceil(rch_common::BuildDiskBudget::GIB),
            )
            .unwrap(),
            floor_gib: budget
                .min_free_bytes
                .div_ceil(rch_common::BuildDiskBudget::GIB),
            capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                endpoint.config.id.as_str(),
                free_gib,
                Duration::ZERO,
            )),
            warm_policy: budget.warm_policy,
        }
    }

    fn warm_test_admit(
        history: &BuildHistory,
        endpoint: &WorkerEndpointSnapshot,
        request: &rch_common::SelectionRequest,
        budget: rch_common::BuildDiskBudget,
        owner: &str,
        free_gib: f64,
    ) -> Option<ActiveBuildState> {
        history
            .try_start_active_build_with_waiter(
                request.project.clone(),
                endpoint.config.id.to_string(),
                request.command.clone().unwrap(),
                0,
                Some(owner.to_owned()),
                1,
                BuildLocation::Remote,
                None,
                warm_test_disk(endpoint, budget, free_gib),
                Some(endpoint.clone()),
            )
            .unwrap()
    }

    fn warm_test_observation(
        identity: u8,
        total_peak_gib: u64,
    ) -> rch_common::BuildDiskObservation {
        let added = 300 * 1024 * 1024;
        // The incremental command briefly allocates 300 MiB and removes its
        // temporary output, leaving the same retained pool at completion.
        let pool = rch_common::BuildDiskPool {
            identity: [identity; 32],
            state: [42; 32],
            retained_bytes: total_peak_gib * rch_common::BuildDiskBudget::GIB - added,
        };
        rch_common::BuildDiskObservation {
            version: rch_common::BuildDiskObservation::VERSION,
            baseline_output_bytes: pool.retained_bytes,
            peak_added_output_bytes: added,
            peak_free_drop_bytes: added,
            baseline_pool: pool,
            final_pool: pool,
        }
    }

    fn warm_test_complete(
        history: &BuildHistory,
        state: &ActiveBuildState,
        peak_gib: u64,
        observation: Option<rch_common::BuildDiskObservation>,
        exit_code: i32,
    ) {
        record_test_execution(history, state);
        history
            .complete_durable(
                state.id,
                &state.worker_id,
                state.local_wrapper_id.as_deref(),
                BuildCompletion {
                    disk_peak_output_bytes: Some(peak_gib * rch_common::BuildDiskBudget::GIB),
                    disk_observation: observation,
                    ..disk_budget_completion(exit_code)
                },
            )
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn scoped_family_history_keeps_old_pool_totals_out_of_new_narrow_commands() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let endpoint = warm_test_endpoint().await;
        let project = "franken_engine-5d919732";
        let narrow = warm_test_request(project, "cargo test -p engine --test narrow");
        let wide = warm_test_request(project, "cargo test --workspace --all-targets");
        let now = Utc::now().timestamp();
        {
            let mut book = FootprintBook::default();
            // Version 2 did not record scope. A five-day-old retained-pool
            // total survives even seven newer, smaller observations.
            let old_key = r#"[2,"franken_engine-5d919732","family","CargoTest"]"#;
            book.record(old_key, 81.0, now - 5 * 24 * 60 * 60, false);
            for growth in [2.1, 2.1, 2.1, 17.4, 17.4, 2.1, 17.6] {
                book.record(old_key, growth, now - 3600, false);
            }
            assert_eq!(book.estimate_gib(old_key, now), Some(81.0));
            // The same exact command already has a misleading "complete"
            // pooled total, and the first scoped family format accepted these
            // totals too. Neither may block admission after a daemon restart.
            let old_exact =
                serde_json::to_string(&(2_u8, project, narrow.command.as_deref().unwrap()))
                    .unwrap();
            let old_scoped = r#"[3,"franken_engine-5d919732","family","CargoTest",false]"#;
            book.record(&old_exact, 81.0, now - 3600, true);
            book.record(old_scoped, 82.0, now - 3600, false);
            book.persist(&footprint_path(&path)).unwrap();
        }
        let history = Arc::new(BuildHistory::load_from_file(&path, 20).unwrap());
        assert_eq!(
            history.learned_footprint_gib(project, narrow.command.as_deref().unwrap()),
            None,
            "ambiguous legacy totals must not require new successful runs to retire"
        );
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let budget = |request: &rch_common::SelectionRequest| {
            selector
                .build_disk_budget_for_endpoint(request, &endpoint)
                .unwrap()
        };
        let (_, cold_budget) = warm_test_cold_gib(&narrow);
        assert_eq!(budget(&narrow).max_growth_bytes, cold_budget * GIB);
        assert!(budget(&narrow).warm_policy.is_none());
        assert_eq!(budget(&wide).max_growth_bytes, 102 * GIB);
        let admitted = warm_test_admit(
            &history,
            &endpoint,
            &narrow,
            budget(&narrow),
            "legacy-same-command",
            60.0,
        )
        .expect("the same narrow command is admitted before any new successful run");
        assert_eq!(
            history.reserved_disk_headroom_gib(&admitted.worker_id),
            cold_budget
        );
        finish_owned(&history, &admitted, 130);

        // A small warmed exact observation does not prove that a wide job
        // fits cold, so the applicable historical wide bound must survive.
        history.footprints.write().unwrap().record(
            &footprint_key(project, wide.command.as_deref().unwrap()),
            2.0,
            now,
            false,
        );
        assert_eq!(budget(&wide).max_growth_bytes, 102 * GIB);

        // Exact successful cold evidence still overrides broad family data;
        // migration must not introduce starvation for an already known job.
        history.footprints.write().unwrap().record(
            &footprint_key(project, wide.command.as_deref().unwrap()),
            2.0,
            now,
            true,
        );
        assert_eq!(budget(&wide).max_growth_bytes, 4 * GIB);
    }

    #[tokio::test]
    async fn footprint_snapshot_prices_an_unseen_script_only_as_an_explicit_job() {
        let history = Arc::new(BuildHistory::new(10));
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let script = "bash scripts/budget-example.sh";
        let mut request = warm_test_request("engine", script);
        assert!(selector.build_disk_budget(&request).is_none());
        request.job_mode = true;
        let budget = selector.build_disk_budget(&request).unwrap();
        assert_eq!(
            budget.max_growth_bytes,
            20 * rch_common::BuildDiskBudget::GIB
        );
        let snapshot = history.footprint_snapshot("engine", Some(script));
        assert_eq!(snapshot.cold_prior_gib, Some(16.0));
        assert_eq!(snapshot.learned_gib, None);
        assert_eq!(snapshot.growth_budget_gib, Some(20));
        assert!(snapshot.records.is_empty());
        let listing = history.footprint_snapshot("engine", None);
        assert_eq!(listing.cold_prior_gib, None);
        assert_eq!(listing.growth_budget_gib, None);
    }

    #[tokio::test]
    async fn unclassified_job_rows_are_funded_from_their_own_incomplete_history() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        // Seeded from `rch footprints show mtdt-gate-of-record-2d110dc5`
        // (bead mt-wqli70). Each gate row is a `rch exec --job` script, so all
        // narrow rows share one "other" family, whose 57 GiB high-water came
        // from one large test row. No row had a complete exact sample, so
        // every narrow row asked for the family's 72 GiB, a 15 GiB build too.
        let project = "mtdt-gate-of-record-2d110dc5";
        let row = |name: &str, args: &str| {
            format!(
                "CARGO_INCREMENTAL=0 bash scripts/gate_of_record_job.sh \
                 scratch/gate-of-record/20261213T054445 {name} {args}"
            )
        };
        let binary = row("mtdt_binary_build", "binary -j 3");
        let fmt = row("cargo_fmt_check", "fmt -j 1");
        let small_test = row("cargo_test_01", "cargo -j 3 test -p mtdt-cache");
        let large_test = row("cargo_test_13", "cargo -j 3 test -p mtdt-omr-ontology");
        let unseen = row("cargo_test_05", "cargo -j 3 test -p mtdt-lens");
        let expired = row("cargo_test_09", "cargo -j 3 test -p mtdt-vcs");
        let cargo = "cargo test --test section18_cli_doors".to_owned();
        let family = family_footprint_key(project, &binary);
        for command in [&binary, &fmt, &small_test, &large_test, &unseen, &expired] {
            assert!(unclassified_footprint_command(command), "{command}");
            assert_eq!(family_footprint_key(project, command), family, "{command}");
        }
        assert!(!unclassified_footprint_command(&cargo));

        let script_family = script_family_footprint_key(project, &binary).unwrap();
        let history = Arc::new(BuildHistory::new(20));
        let now = Utc::now().timestamp();
        {
            let mut book = history.footprints.write().unwrap();
            for growth in [5.2, 14.0, 57.0, 20.3] {
                book.record(&family, growth, now - 3600, false);
                book.record(&script_family, growth, now - 3600, false);
            }
            book.record(
                &family_footprint_key(project, &cargo),
                57.0,
                now - 3600,
                false,
            );
            for (command, samples) in [
                (&binary, &[3.2, 15.0, 4.0][..]),
                (&fmt, &[5.2][..]),
                (&small_test, &[12.0, 20.0][..]),
                (&large_test, &[57.0, 1.0][..]),
                (&cargo, &[2.0][..]),
            ] {
                for &growth in samples {
                    book.record(&footprint_key(project, command), growth, now - 60, false);
                }
            }
            // Past the retention window, this is no longer the row's history.
            let stale = now - 31 * 24 * 60 * 60;
            book.record(&footprint_key(project, &expired), 5.0, stale, false);
        }
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let ask = |command: &str| {
            let mut request = warm_test_request(project, command);
            request.job_mode = true;
            selector
                .build_disk_budget(&request)
                .unwrap()
                .max_growth_bytes
                / GIB
        };
        // Its own 15 GiB high-water, floored at the 16 GiB job prior, + 25%.
        assert_eq!(history.learned_footprint_gib(project, &binary), Some(16.0));
        assert_eq!(ask(&binary), 20, "not the family's 72 GiB");
        assert_eq!(ask(&fmt), 20);
        // Above the prior, the row's own high-water sets its ask.
        assert_eq!(ask(&small_test), 25);
        // The row that set the family's mark keeps its own large budget.
        assert_eq!(ask(&large_test), 72);
        // Without a valid sample of its own, a row still takes the largest of
        // the same script, since its arguments decide how much it builds.
        assert_eq!(ask(&unseen), 72);
        assert_eq!(ask(&expired), 72);
        // A classified Cargo command keeps the warm-pool rule: an incomplete
        // exact sample is only a lower bound under its family's high-water.
        assert_eq!(ask(&cargo), 72);
        // `rch footprints show --command` reports what admission asks.
        let snapshot = history.footprint_snapshot(project, Some(&binary));
        assert_eq!(snapshot.cold_prior_gib, Some(16.0));
        assert_eq!(snapshot.learned_gib, Some(16.0));
        assert_eq!(snapshot.growth_budget_gib, Some(20));
    }

    /// On 2026-12-25 `run-bd057.sh` waited 19 hours for its only worker. It had
    /// never run, so it was charged the 38 GiB of `bd00104-host.sh` (bd-n8scr).
    #[tokio::test]
    async fn a_script_that_never_ran_is_not_charged_the_projects_largest_one() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let project = "franken_aggregates-1525a6bc";
        let large =
            |commit: &str| format!("bash /srv/fquarry-e2e/bd00104-host.sh /srv/{commit} rest");
        let new = "bash /srv/fquarry-e2e/run-bd057.sh /srv/fquarry-e2e/bd-057-7171fdb 1";
        let unnamed = "timeout 3300 bash -c 'cd app && bun install'";
        let history = Arc::new(BuildHistory::new(20));
        let endpoint = warm_test_endpoint().await;
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let budget = |command: &str| {
            let mut request = warm_test_request(project, command);
            request.job_mode = true;
            let budget = selector
                .build_disk_budget_for_endpoint(&request, &endpoint)
                .unwrap();
            (request, budget)
        };
        let ask = |command: &str| budget(command).1.max_growth_bytes / GIB;
        let finish = |command: &str, owner: &str, growth_gib: u64| {
            let (request, budget) = budget(command);
            let active =
                warm_test_admit(&history, &endpoint, &request, budget, owner, 400.0).unwrap();
            warm_test_complete(
                &history,
                &active,
                growth_gib,
                Some(cold_test_observation(growth_gib)),
                0,
            );
        };

        finish(&large("b6b88db"), "large", 38);
        // The default of 16 GiB and its margin, not the 48 GiB of the other.
        assert_eq!(ask(new), 20);
        // The large script's next commit still gets what the last one needed,
        // and so does a command whose script nobody can name.
        assert_eq!(ask(&large("e44ef91")), 48);
        assert_eq!(ask(unnamed), 48);

        // Its own runs count from then on, whatever commit they name.
        finish(new, "new", 22);
        assert_eq!(ask(new), 28);
        assert_eq!(ask(&new.replace("7171fdb", "e44ef91")), 28);
        assert_eq!(ask(&large("e44ef91")), 48);
    }

    #[test]
    fn a_book_without_script_families_gains_them_from_its_exact_samples_on_load() {
        let project = "music_theory_data_tool-9a344917";
        let row = |name: &str| format!("bash scripts/gate_of_record_job.sh scratch/run {name}");
        let other = "bash scripts/other.sh a-commit";
        let measured = "bash scripts/measured.sh a-commit";
        let now = Utc::now().timestamp();
        let mut old = FootprintBook::default();
        for (command, growth) in [(row("cargo_test_13"), 57.0), (row("cargo_fmt"), 1.0)] {
            old.record(&footprint_key(project, &command), growth, now - 600, true);
            old.record(
                &family_footprint_key(project, &command),
                growth,
                now - 600,
                false,
            );
        }
        old.record_budget_stop(&footprint_key(project, other), 21.0, now - 500);
        // This script was measured by a newer daemon already.
        let kept = script_family_footprint_key(project, measured).unwrap();
        old.record(&footprint_key(project, measured), 40.0, now - 400, false);
        old.record(&kept, 18.0, now - 400, false);
        // Daemons before version 5 pooled all wide jobs of a kind in one row.
        let wide_script = "bash scripts/never_run.sh --workspace";
        let wide_unnamed = "timeout 60 bash -c 'bun run all' --workspace";
        let pooled = unscoped_family_footprint_key(project, wide_script);
        assert_eq!(pooled, unscoped_family_footprint_key(project, wide_unnamed));
        old.record(&pooled, 44.0, now - 400, false);

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("history.footprints.json");
        old.persist(&path).unwrap();
        let loaded = FootprintBook::load(&path);
        let learned = |command: &str| {
            BuildHistory::learned_footprint_from_book(&loaded, project, command, now)
        };
        assert_eq!(learned(&row("cargo_test_05")), Some(57.0));
        assert_eq!(learned("bash scripts/never_run.sh"), Some(16.0));
        assert_eq!(learned("bash scripts/measured.sh b-commit"), Some(18.0));
        // No evidence of its own means the default, not the pooled row.
        assert_eq!(learned(wide_script), None);
        assert_eq!(learned(wide_unnamed), Some(44.0));
        // The stopped command asks for more next time. Another run of the same
        // script takes the growth it reached, and no raise on top.
        assert_eq!(learned(other), Some(21.0 * STOPPED_GROWTH_FACTOR));
        assert_eq!(learned("bash scripts/other.sh b-commit"), Some(21.0));
        let family = script_family_footprint_key(project, &row("cargo_test_05")).unwrap();
        assert!(!loaded.has_complete_observation(&family, now));
    }

    #[tokio::test]
    async fn job_rows_keep_their_own_history_across_gate_runs() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        // The gate stages every run under scratch/gate-of-record/<run id>, a
        // UTC stamp and the certified head, and passes that path to each row
        // (mt-wqli70). Keyed verbatim, every run's first attempt found no
        // history of its own and asked for the family's 72 GiB.
        let project = "mtdt-gate-of-record-2d110dc5";
        let row = |run: &str, name: &str, args: &str| {
            format!(
                "CARGO_INCREMENTAL=0 bash scripts/gate_of_record_job.sh \
                 scratch/gate-of-record/{run} {name} {args}"
            )
        };
        let earlier = "20261211T054021829884Z-2028c2417cb7";
        let next = "20261215T121314000001Z-94033436aa4c";
        let measured = row(earlier, "mtdt_binary_build", "binary -j 3");
        let binary = row(next, "mtdt_binary_build", "binary -j 3");
        let fmt = row(next, "cargo_fmt_check", "fmt -j 1");
        let family = family_footprint_key(project, &binary);

        let history = Arc::new(BuildHistory::new(20));
        let now = Utc::now().timestamp();
        {
            let mut book = history.footprints.write().unwrap();
            let script_family = script_family_footprint_key(project, &binary).unwrap();
            for key in [&family, &script_family] {
                book.record(key, 57.0, now - 3600, false);
            }
            for growth in [3.2, 15.0] {
                book.record(&footprint_key(project, &measured), growth, now - 600, false);
            }
        }
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let ask = |command: &str| {
            let mut request = warm_test_request(project, command);
            request.job_mode = true;
            selector
                .build_disk_budget(&request)
                .unwrap()
                .max_growth_bytes
                / GIB
        };
        // The next run's first attempt: the row's 15 GiB from the earlier
        // run, floored at the 16 GiB job prior, + 25%.
        assert_eq!(ask(&binary), 20, "not the family's 72 GiB");
        assert_eq!(history.learned_footprint_gib(project, &binary), Some(16.0));
        // A row with no history in any run still takes its script's largest.
        assert_eq!(ask(&fmt), 72);

        // `rch footprints show` and `forget` select the row by any run's command.
        let snapshot = history.footprint_snapshot(project, Some(&binary));
        assert_eq!(snapshot.growth_budget_gib, Some(20));
        let exact: Vec<_> = snapshot
            .records
            .iter()
            .filter(|record| record.source == rch_common::footprints::FootprintSource::Exact)
            .collect();
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].high_water_gib, Some(15.0));
        let reset = history.forget_footprints(project, Some(&binary)).unwrap();
        assert_eq!((reset.removed_entries, reset.removed_samples), (1, 2));
        assert_eq!(ask(&binary), 72);
    }

    #[tokio::test]
    async fn a_gate_row_stopped_at_its_budget_asks_its_family_next_not_a_quarter_more() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        // cargo_test_13 changed its test list on 12-13 and that run ended
        // early at 1 GiB, so its next run is granted the 16 GiB job prior +
        // 25%. It needs about 57 GiB and the worker stops it at 20. Funding
        // each stop a quarter more would take five more stopped runs (25,
        // 32, 40, 50, 63 GiB) before one could finish (mt-wqli70).
        let project = "mtdt-gate-of-record-2d110dc5";
        let row = |run: &str, name: &str| {
            format!(
                "CARGO_INCREMENTAL=0 bash scripts/gate_of_record_job.sh \
                 scratch/gate-of-record/{run} {name} cargo -j 3 test -p mtdt-cli"
            )
        };
        let early = "20261213T093316000001Z-94033436aa4c";
        let history = Arc::new(BuildHistory::new(20));
        let now = Utc::now().timestamp();
        {
            let mut book = history.footprints.write().unwrap();
            let earlier_row = row(early, "cargo_test_13");
            for key in [
                family_footprint_key(project, &earlier_row),
                script_family_footprint_key(project, &earlier_row).unwrap(),
            ] {
                book.record(&key, 57.0, now - 7200, false);
            }
            for name in ["cargo_test_13", "cargo_test_15"] {
                book.record(
                    &footprint_key(project, &row(early, name)),
                    1.0,
                    now - 7200,
                    false,
                );
            }
            book.record(
                &footprint_key(project, &row(early, "cargo_test_16")),
                2.0,
                now - 7200,
                true,
            );
        }
        let endpoint = warm_test_endpoint().await;
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let request = |run: &str, name: &str| {
            let mut request = warm_test_request(project, &row(run, name));
            request.job_mode = true;
            request
        };
        let budget = |request: &rch_common::SelectionRequest| {
            selector
                .build_disk_budget_for_endpoint(request, &endpoint)
                .unwrap()
        };
        let stopped = |request: &rch_common::SelectionRequest, owner: &str, growth_gib: u64| {
            let active =
                warm_test_admit(&history, &endpoint, request, budget(request), owner, 400.0)
                    .unwrap();
            record_test_execution(&history, &active);
            history
                .complete_durable(
                    active.id,
                    &active.worker_id,
                    active.local_wrapper_id.as_deref(),
                    BuildCompletion {
                        disk_peak_output_bytes: Some(growth_gib * GIB),
                        disk_peak_growth_bytes: Some(DiskGrowth::Stopped(growth_gib * GIB)),
                        ..disk_budget_completion(137)
                    },
                )
                .unwrap()
                .unwrap();
        };
        let tonight = "20261216T005159707931Z-0f143b30ce48";
        let next = "20261216T120000000000Z-0123456789ab";
        let last = "20261217T120000000000Z-0123456789ab";

        // Tonight's run: granted 20 GiB, stopped when its growth passed it.
        let first = request(tonight, "cargo_test_13");
        assert_eq!(budget(&first).max_growth_bytes, 20 * GIB);
        stopped(&first, "stopped-at-budget", 21);
        // The next run asks the family's 57 GiB + 25%, not 21 GiB + 25%.
        let second = request(next, "cargo_test_13");
        assert_eq!(budget(&second).max_growth_bytes, 72 * GIB);
        assert_eq!(
            history.learned_footprint_gib(project, &row(next, "cargo_test_13")),
            Some(57.0)
        );
        // That run finishes within its budget at 50 GiB, a larger sample than
        // the stop, and funds the row from its own history again.
        let active = warm_test_admit(
            &history,
            &endpoint,
            &second,
            budget(&second),
            "finished",
            400.0,
        )
        .unwrap();
        warm_test_complete(&history, &active, 50, Some(cold_test_observation(50)), 0);
        assert_eq!(
            budget(&request(last, "cargo_test_13")).max_growth_bytes,
            63 * GIB
        );

        // A floor stop forced by other writers ends below the row's budget:
        // an ordinary partial sample, not evidence the budget was too small.
        let floor = request(tonight, "cargo_test_15");
        assert_eq!(budget(&floor).max_growth_bytes, 20 * GIB);
        stopped(&floor, "floor-stop", 12);
        assert_eq!(
            budget(&request(next, "cargo_test_15")).max_growth_bytes,
            20 * GIB
        );

        // Even a prior cold success cannot fund a retry on its own once
        // a larger run exhausts its allowance. Worker caps still apply last.
        let grew = request(tonight, "cargo_test_16");
        assert_eq!(budget(&grew).max_growth_bytes, 4 * GIB);
        stopped(&grew, "grew-after-success", 5);
        let retry = request(next, "cargo_test_16");
        assert_eq!(budget(&retry).max_growth_bytes, 72 * GIB);
        let snapshot = history.footprint_snapshot(project, retry.command.as_deref());
        assert_eq!(snapshot.growth_budget_gib, Some(72));
        let mut capped = endpoint.clone();
        rch_common::types::set_worker_growth_cap(
            &mut capped.config.tags,
            std::num::NonZeroU32::new(12),
        );
        let limited = selector
            .build_disk_budget_for_endpoint(&retry, &capped)
            .unwrap();
        assert_eq!(limited.max_growth_bytes, 12 * GIB);
        assert_eq!(limited.uncapped_growth_bytes, Some(72 * GIB));
    }

    #[tokio::test]
    async fn restart_funds_gate_rows_from_runs_recorded_under_verbatim_keys() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        // The daemon before mt-wqli70's follow-up keyed every run's row by
        // its verbatim command. After a restart, the next run's first attempt
        // must already see those runs, not wait for a row to be admitted at
        // the family's 72 GiB again.
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let project = "mtdt-gate-of-record-2d110dc5";
        let row = |run: &str| {
            format!(
                "CARGO_INCREMENTAL=0 bash scripts/gate_of_record_job.sh \
                 scratch/gate-of-record/{run} mtdt_binary_build binary -j 3"
            )
        };
        let verbatim = |command: &str| serde_json::to_string(&(3_u8, project, command)).unwrap();
        let binary = row("20261215T121314000001Z-94033436aa4c");
        let now = Utc::now().timestamp();
        {
            let mut book = FootprintBook::default();
            book.record(
                &family_footprint_key(project, &binary),
                57.0,
                now - 3600,
                false,
            );
            book.record(
                &verbatim(&row("20261211T054021829884Z-2028c2417cb7")),
                15.0,
                now - 4 * 24 * 3600,
                false,
            );
            book.record(
                &verbatim(&row("20261213T054445000001Z-e0771ddfd300")),
                3.2,
                now - 2 * 24 * 3600,
                false,
            );
            book.persist(&footprint_path(&path)).unwrap();
        }
        let history = Arc::new(BuildHistory::load_from_file(&path, 20).unwrap());
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let mut request = warm_test_request(project, &binary);
        request.job_mode = true;
        assert_eq!(
            selector
                .build_disk_budget(&request)
                .unwrap()
                .max_growth_bytes
                / GIB,
            20,
            "the earlier runs' 15 GiB, floored at the 16 GiB job prior, + 25%"
        );
    }

    #[tokio::test]
    async fn family_learning_charges_pool_additions_and_preserves_cold_safety() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let history = Arc::new(BuildHistory::new(20));
        let endpoint = warm_test_endpoint().await;
        let request = warm_test_request("pooled", "cargo test -p core --test first");
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let budget = selector
            .build_disk_budget_for_endpoint(&request, &endpoint)
            .unwrap();
        let active = warm_test_admit(
            &history,
            &endpoint,
            &request,
            budget,
            "pool-observer",
            220.0,
        )
        .unwrap();
        let before = rch_common::BuildDiskPool {
            identity: [1; 32],
            state: [2; 32],
            retained_bytes: 78 * GIB,
        };
        let after = rch_common::BuildDiskPool {
            identity: before.identity,
            state: [3; 32],
            retained_bytes: 80 * GIB,
        };
        let observation = rch_common::BuildDiskObservation {
            version: rch_common::BuildDiskObservation::VERSION,
            baseline_output_bytes: 78 * GIB,
            peak_added_output_bytes: 2 * GIB,
            peak_free_drop_bytes: 2 * GIB,
            baseline_pool: before,
            final_pool: after,
        };
        warm_test_complete(&history, &active, 80, Some(observation), 0);
        let now = Utc::now().timestamp();
        let family = family_footprint_key("pooled", request.command.as_deref().unwrap());
        assert_eq!(
            history
                .footprints
                .read()
                .unwrap()
                .estimate_gib(&family, now),
            Some(2.0)
        );
        let (cold_prior, cold_budget) = warm_test_cold_gib(&request);
        assert!(cold_prior > 2.0, "the observed growth must stay below it");
        assert_eq!(
            history.learned_footprint_gib("pooled", request.command.as_deref().unwrap()),
            Some(cold_prior),
            "a nonempty baseline proves growth, not the full cost on an empty worker"
        );
        let repeated_budget = selector
            .build_disk_budget_for_endpoint(&request, &endpoint)
            .unwrap();
        assert_eq!(repeated_budget.max_growth_bytes, cold_budget * GIB);
        assert!(repeated_budget.warm_policy.is_none());
        let repeated = warm_test_admit(
            &history,
            &endpoint,
            &request,
            repeated_budget,
            "pool-observer-repeated",
            60.0,
        )
        .unwrap();
        let repeated_observation = rch_common::BuildDiskObservation {
            baseline_output_bytes: 80 * GIB,
            baseline_pool: after,
            final_pool: after,
            ..observation
        };
        warm_test_complete(&history, &repeated, 82, Some(repeated_observation), 0);
        let qualified = selector
            .build_disk_budget_for_endpoint(&request, &endpoint)
            .unwrap();
        assert_eq!(qualified.max_growth_bytes, 4 * GIB);
        let condition = qualified.warm_policy.unwrap();
        assert_eq!(condition.cold_growth_bytes, cold_budget * GIB);
        assert_eq!(condition.pools[0], Some(after));
        let mut empty_worker = endpoint.clone();
        empty_worker.config.host = "empty-worker".into();
        let empty_budget = selector
            .build_disk_budget_for_endpoint(&request, &empty_worker)
            .unwrap();
        assert_eq!(empty_budget.max_growth_bytes, cold_budget * GIB);
        assert!(empty_budget.warm_policy.is_none());

        let next = warm_test_request("pooled", "cargo test -p core --test second");
        let next_budget = selector
            .build_disk_budget_for_endpoint(&next, &endpoint)
            .unwrap();
        assert_eq!(next_budget.max_growth_bytes, cold_budget * GIB);
        assert!(next_budget.warm_policy.is_none());

        // Larger attributed allocations from a completed failed build still
        // raise the family's lower bound; its existing pool is not new growth.
        let mut larger = warm_test_request("pooled", "cargo test -p core --test larger");
        larger.disk_headroom_gib = 128;
        let funded = selector
            .build_disk_budget_for_endpoint(&larger, &endpoint)
            .unwrap();
        let active = warm_test_admit(
            &history,
            &endpoint,
            &larger,
            funded,
            "larger-failed-build",
            220.0,
        )
        .unwrap();
        let larger_observation = rch_common::BuildDiskObservation {
            peak_added_output_bytes: 42 * GIB,
            peak_free_drop_bytes: 42 * GIB,
            final_pool: rch_common::BuildDiskPool {
                state: [4; 32],
                retained_bytes: 120 * GIB,
                ..after
            },
            ..observation
        };
        warm_test_complete(&history, &active, 120, Some(larger_observation), 101);
        assert_eq!(
            history
                .footprints
                .read()
                .unwrap()
                .estimate_gib(&family, Utc::now().timestamp()),
            Some(42.0)
        );
        assert_eq!(
            selector
                .build_disk_budget_for_endpoint(&next, &endpoint)
                .unwrap()
                .max_growth_bytes,
            53 * GIB
        );
        assert_eq!(
            history.learned_footprint_gib("pooled", request.command.as_deref().unwrap()),
            Some(42.0),
            "small warmed exact evidence cannot hide larger attributed family growth"
        );
        let empty_budget = selector
            .build_disk_budget_for_endpoint(&request, &empty_worker)
            .unwrap();
        assert_eq!(empty_budget.max_growth_bytes, 53 * GIB);
        assert!(empty_budget.warm_policy.is_none());
    }

    #[test]
    fn footprint_stop_overrides_earlier_complete_evidence_until_growth_passes_it() {
        let now = 1_800_000_000;
        // A package set goes back to its 10 GiB prior, which is more than 1.6
        // times the stop (bd-r7stp), and a script to its 16 (bd-n8scr). A
        // command that names neither also takes the family.
        for (command, stopped) in [
            ("cargo test -p core --lib", 10.0),
            ("bash scripts/gate.sh", 16.0),
            ("cargo test", 32.0),
        ] {
            let mut book = FootprintBook::default();
            let exact = footprint_key("p", command);
            let family = family_footprint_key("p", command);
            let learned = |book: &FootprintBook| {
                BuildHistory::learned_footprint_from_book(book, "p", command, now)
            };
            book.record(&family, 32.0, now - 100, false);
            book.record(&exact, 2.0, now - 90, true);
            assert_eq!(learned(&book), Some(2.0), "{command}");

            // The 4 GiB allowance from that success proved insufficient.
            // Even a later tie cannot tell us how far the stopped run would go.
            book.record_budget_stop(&exact, 5.0, now - 80);
            assert_eq!(learned(&book), Some(stopped), "{command}");
            book.record(&exact, 5.0, now - 60, true);
            assert_eq!(learned(&book), Some(stopped), "{command}");
            book.record(&exact, 7.0, now, true);
            assert_eq!(learned(&book), Some(7.0), "{command}");
        }
    }

    /// Replayed on three dispatchers, builds were stopped up to five times in
    /// a row while each budget was only a quarter above the last (bd-xpan4.3).
    #[test]
    fn a_new_project_stopped_at_its_estimate_gets_twice_the_budget_each_time() {
        let project = "new-project";
        let now = 1_800_000_000;
        for (command, first_budget) in [
            ("cargo test", 15),
            ("cargo test -p core", 13),
            ("cargo build", 10),
            ("cargo check", 8),
            ("bash scripts/gate.sh", 20),
        ] {
            let mut book = FootprintBook::default();
            let mut budget = first_budget;
            assert_eq!(
                rch_common::BuildDiskBudget::growth_budget_gib(cold_job_footprint_gib(command)),
                first_budget,
                "{command}"
            );
            for stop in 1..=3 {
                // What one completion records for a build stopped at `budget`.
                let growth = f64::from(budget);
                book.record_budget_stop(&footprint_key(project, command), growth, now + stop);
                book.record(
                    &family_footprint_key(project, command),
                    growth,
                    now + stop,
                    false,
                );
                if let Some(package) = package_family_footprint_key(project, command) {
                    book.record_budget_stop(&package, growth, now + stop);
                }
                let next = rch_common::BuildDiskBudget::growth_budget_gib(
                    BuildHistory::learned_footprint_from_book(&book, project, command, now + stop)
                        .unwrap(),
                );
                assert!(
                    (budget * 2..=budget * 2 + 3).contains(&next),
                    "{command}: {budget} then {next}"
                );
                budget = next;
            }
            // A run that fits ends it: the budget follows that measurement.
            let grew = f64::from(budget) - 0.5;
            book.record(&footprint_key(project, command), grew, now + 9, true);
            assert_eq!(
                BuildHistory::learned_footprint_from_book(&book, project, command, now + 9),
                Some(grew),
                "{command}"
            );
        }
    }

    /// On 2026-12-24 one stopped test run of two packages kept a test with two
    /// name filters on a 31 GiB budget, although the next seven runs of these
    /// packages had written at most 6.9 GiB (bd-xpan4.11).
    #[tokio::test]
    async fn one_stopped_command_does_not_hold_up_its_package_set_for_long() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let project = "p";
        let heavy = "cargo test -p core";
        let filtered = "cargo test -p core --lib -- a_filter";
        let endpoint = warm_test_endpoint().await;
        let history = Arc::new(BuildHistory::new(20));
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let run = |command: &str, owner: &str, growth: DiskGrowth, exit_code: i32| {
            let request = warm_test_request(project, command);
            let budget = selector
                .build_disk_budget_for_endpoint(&request, &endpoint)
                .unwrap();
            let active =
                warm_test_admit(&history, &endpoint, &request, budget, owner, 400.0).unwrap();
            record_test_execution(&history, &active);
            history
                .complete_durable(
                    active.id,
                    &active.worker_id,
                    active.local_wrapper_id.as_deref(),
                    BuildCompletion {
                        disk_peak_output_bytes: Some(growth.bytes()),
                        disk_peak_growth_bytes: Some(growth),
                        ..disk_budget_completion(exit_code)
                    },
                )
                .unwrap()
                .unwrap();
        };
        let learned = |command: &str| history.learned_footprint_gib(project, command);
        let raised = Some(14.0 * STOPPED_GROWTH_FACTOR);

        // The budget is the 10 GiB prior and its margin, 13 GiB.
        run(heavy, "stopped", DiskGrowth::Stopped(14 * GIB), 137);
        assert_eq!(learned(heavy), raised);
        assert_eq!(learned(filtered), raised);
        for later in 1..=5 {
            let sibling = format!("cargo test -p core --lib -- filter_{later}");
            // Even runs that write next to nothing count.
            let growth = DiskGrowth::Reached((later - 1) * GIB / 5);
            run(&sibling, &format!("finished-{later}"), growth, 0);
            assert_eq!(learned(filtered), raised, "after {later}");
        }
        run(filtered, "finished-6", DiskGrowth::Reached(5 * GIB), 0);
        // The prior again: the set's largest run wrote 5 GiB. The stopped
        // command itself keeps its budget.
        assert_eq!(learned(filtered), Some(10.0));
        assert_eq!(learned("cargo test -p core --test other"), Some(10.0));
        assert_eq!(learned(heavy), raised);

        // A new stop raises the whole set again.
        run(
            filtered,
            "stopped-again",
            DiskGrowth::Stopped(14 * GIB),
            137,
        );
        assert_eq!(learned("cargo test -p core --test other"), raised);
    }

    /// On 2026-12-27 a Clippy run asked for 52 GiB because another command
    /// with the same package had grown 41.1 GiB on 12 December. The seven runs
    /// since then had grown at most 7.4 GiB (bd-xpan4.13).
    #[test]
    fn an_old_heavy_run_no_longer_sets_the_price_of_other_commands() {
        let project = "p";
        let heavy = "cargo clippy -p engine --bin ctl --test resolver";
        let lint = "cargo clippy -p engine --lib --bins";
        let unmeasured = "cargo clippy -p other --lib";
        let wide = "cargo clippy --workspace";
        let script = |commit: &str| format!("bash scripts/gate.sh {commit}");
        let now = Utc::now().timestamp();
        let four_days = now - 4 * 24 * 60 * 60;
        let learned = |book: &FootprintBook, command: &str| {
            BuildHistory::learned_footprint_from_book(book, project, command, now)
        };
        let fill = |book: &mut FootprintBook, key: &str, heavy_at: i64, largest_newer: f64| {
            book.record(key, 41.1, heavy_at, false);
            for run in 1..=7 {
                let growth = if run == 4 { largest_newer } else { 1.0 };
                book.record(key, growth, heavy_at + run, false);
            }
        };
        let package = package_family_footprint_key(project, lint).unwrap();

        let mut book = FootprintBook::default();
        fill(&mut book, &package, four_days, 7.4);
        fill(&mut book, &footprint_key(project, heavy), four_days, 1.0);
        assert_eq!(learned(&book, lint), Some(7.4));
        // The heavy command itself still gets what it once needed.
        assert_eq!(learned(&book, heavy), Some(41.1));
        // A stopped run is now the set's largest one, and the next budget is
        // at least twice that run's.
        book.record_budget_stop(&package, 13.0, now - 60);
        assert_eq!(learned(&book, lint), Some(13.0 * STOPPED_GROWTH_FACTOR));

        let mut recent = FootprintBook::default();
        fill(&mut recent, &package, now - 60, 7.4);
        assert_eq!(learned(&recent, lint), Some(41.1));

        // The same goes for the project's wide commands, and for the project
        // figure that can lower the default of an unmeasured package set.
        let mut book = FootprintBook::default();
        fill(
            &mut book,
            &family_footprint_key(project, wide),
            four_days,
            12.0,
        );
        fill(
            &mut book,
            &family_footprint_key(project, lint),
            four_days,
            3.0,
        );
        assert_eq!(learned(&book, wide), Some(12.0));
        assert_eq!(learned(&book, unmeasured), Some(3.0));

        // The arguments of a script can decide its work.
        let mut book = FootprintBook::default();
        let gate = script_family_footprint_key(project, &script("a-commit")).unwrap();
        fill(&mut book, &gate, four_days, 2.0);
        assert_eq!(learned(&book, &script("another-commit")), Some(41.1));
    }

    #[test]
    fn a_package_family_funds_its_own_narrow_tests_and_a_budget_stop_widens_again() {
        // bd-e4yxe: a one-crate unit-test filter was charged the heaviest
        // `-p X` test the project ever ran (30.45 GiB high-water).
        let project = "remote_compilation_helper-f59f0839";
        let small = "cargo test -p rch-common --lib -- cargo_run_invocation";
        let sibling = "cargo test -p rch-common --test footprints";
        let heavy = "cargo test -p rchd --test e2e_pipeline";
        let wide = "cargo test --workspace";
        let now = Utc::now().timestamp();
        let cold = cold_build_footprint_gib(small).unwrap();
        assert_eq!(cold, 10.0);
        let learned = |book: &FootprintBook, command: &str| {
            BuildHistory::learned_footprint_from_book(book, project, command, now)
        };
        let mut book = FootprintBook::default();
        book.record(
            &family_footprint_key(project, heavy),
            30.45,
            now - 600,
            false,
        );
        book.record(
            &package_family_footprint_key(project, heavy).unwrap(),
            30.45,
            now - 600,
            false,
        );
        // No rch-common evidence yet: the project's heaviest test does not lift
        // it above the prior (bd-xpan4.9), however many tests were measured. A
        // light project lowers it, and its own runs count.
        assert_eq!(learned(&book, small), Some(cold));
        let family = family_footprint_key(project, heavy);
        let mut measured = book.clone();
        let mut light = FootprintBook::default();
        for age in (1..=8).rev() {
            measured.record(&family, 39.08, now - age, false);
            light.record(&family, 2.0, now - age, false);
        }
        assert_eq!(learned(&measured, small), Some(cold));
        assert_eq!(learned(&measured, "cargo test --test cli"), Some(39.08));
        assert_eq!(learned(&light, small), Some(2.0));
        measured.record(&footprint_key(project, small), 14.0, now - 1, false);
        assert_eq!(learned(&measured, small), Some(14.0));

        // A sibling test of the same package set funds it from then on,
        // never below the cold prior.
        book.record(
            &package_family_footprint_key(project, sibling).unwrap(),
            2.3,
            now - 300,
            false,
        );
        assert_eq!(learned(&book, small), Some(cold));
        book.record(
            &package_family_footprint_key(project, sibling).unwrap(),
            12.5,
            now - 200,
            false,
        );
        assert_eq!(learned(&book, small), Some(12.5));
        assert_eq!(learned(&book, heavy), Some(30.45));
        assert_eq!(
            learned(&book, wide),
            None,
            "wide work never reads a package family"
        );

        // The worker stops this command at its budget: 1.6 times the stop, not
        // the package's 12.5 and not the project's 30.45.
        let mut stopped = book.clone();
        stopped.record_budget_stop(&footprint_key(project, small), 13.0, now - 100);
        assert_eq!(learned(&stopped, small), Some(13.0 * STOPPED_GROWTH_FACTOR));
        assert_eq!(learned(&stopped, sibling), Some(12.5));

        // A stop at the package's high-water widens every command of the set
        // until a larger unstopped sample replaces it.
        let raised = Some(15.6 * STOPPED_GROWTH_FACTOR);
        let mut stopped = book.clone();
        stopped.record_budget_stop(
            &package_family_footprint_key(project, sibling).unwrap(),
            15.6,
            now - 100,
        );
        assert_eq!(learned(&stopped, small), raised);
        assert_eq!(learned(&stopped, sibling), raised);
        stopped.record(
            &package_family_footprint_key(project, sibling).unwrap(),
            15.6,
            now - 75,
            false,
        );
        assert_eq!(learned(&stopped, small), raised);
        stopped.record(
            &package_family_footprint_key(project, sibling).unwrap(),
            22.0,
            now - 50,
            false,
        );
        assert_eq!(learned(&stopped, small), Some(22.0));
    }

    /// On 2026-12-25 seven frankensim tests of `-p fs-cli` waited for 49 GiB,
    /// more than any Linux worker could promise, and only a finished run could
    /// have lowered that figure (bd-r7stp).
    #[test]
    fn a_stopped_package_set_is_not_raised_to_the_projects_heaviest_run() {
        let project = "frankensim-e1cd886f";
        let stopped_command = "cargo test -j 2 -p fs-cli --locked --lib --test acnet_cli";
        let sibling = "cargo test --locked -j 2 -p fs-cli --test version_json";
        let unscoped = "cargo test --test cli";
        let now = Utc::now().timestamp();
        let project_family = family_footprint_key(project, sibling);
        let package = package_family_footprint_key(project, sibling).unwrap();
        let learned = |book: &FootprintBook, command: &str| {
            BuildHistory::learned_footprint_from_book(book, project, command, now)
        };
        let stopped_at = |stop: f64, heaviest: f64| {
            let mut book = FootprintBook::default();
            book.record(&project_family, heaviest, now - 900, false);
            for (age, growth) in [6.0, 5.1, 1.0, 5.3, 3.0, 11.0, 3.0].into_iter().enumerate() {
                book.record(&package, growth, now - 800 + age as i64, false);
            }
            book.record_budget_stop(&package, stop, now - 100);
            book.record_budget_stop(&footprint_key(project, stopped_command), stop, now - 100);
            book.record(&project_family, stop, now - 100, false);
            book
        };

        let book = stopped_at(14.0, 39.08);
        let raised = Some(14.0 * STOPPED_GROWTH_FACTOR);
        assert_eq!(learned(&book, stopped_command), raised);
        assert_eq!(learned(&book, sibling), raised);
        // Without a package set the project's largest run is all there is.
        assert_eq!(learned(&book, unscoped), Some(39.08));

        // The raise is no cap: a large stop asks for more than any run so far.
        let book = stopped_at(30.0, 20.0);
        let raised = Some(30.0 * STOPPED_GROWTH_FACTOR);
        assert_eq!(learned(&book, stopped_command), raised);
        assert_eq!(learned(&book, sibling), raised);

        // A larger finished run of the set counts for the stopped command too.
        let mut book = stopped_at(14.0, 39.08);
        book.record(&package, 26.0, now - 50, false);
        assert_eq!(learned(&book, sibling), Some(26.0));
        assert_eq!(learned(&book, stopped_command), Some(26.0));
    }

    /// bd-e4yxe: on 2026-12-22 every narrow frankenos test reserved 30 GiB (the
    /// 24 GiB prior of that time and its margin). The project's largest had
    /// grown 2.01 GiB.
    #[test]
    fn eight_measured_builds_replace_a_larger_cold_prior() {
        let project = "frankenos-6cbad566";
        let test = "cargo test -j 1 --locked --manifest-path crates/services/depotd/Cargo.toml";
        let packaged = "cargo test -p fos-boot";
        let family = family_footprint_key(project, test);
        let now = Utc::now().timestamp();
        let cold = cold_build_footprint_gib(test).unwrap();
        let packaged_cold = cold_build_footprint_gib(packaged).unwrap();
        assert_eq!((cold, packaged_cold), (12.0, 10.0));
        let learned_at = |book: &FootprintBook, command: &str, at: i64| {
            BuildHistory::learned_footprint_from_book(book, project, command, at)
        };
        let learned = |book: &FootprintBook, command: &str| learned_at(book, command, now);

        // Seven are too few.
        let mut book = FootprintBook::default();
        for age in (1..=6).rev() {
            book.record(&family, 1.0, now - age * 60, false);
        }
        book.record(&family, 2.01, now - 30, false);
        assert_eq!(learned(&book, test), Some(cold));

        // The eighth lets the project's largest build stand in for the prior,
        // also for a package set that itself measured less.
        book.record(&family, 1.0, now - 20, false);
        book.record(
            &package_family_footprint_key(project, packaged).unwrap(),
            1.0,
            now - 20,
            false,
        );
        assert_eq!(learned(&book, test), Some(2.01));
        assert_eq!(learned(&book, packaged), Some(2.01));
        // It ends with the oldest of the eight, 30 days after that build.
        let expiry = now - 6 * 60 + 30 * 24 * 60 * 60;
        assert_eq!(learned_at(&book, test, expiry), Some(2.01));
        assert_eq!(learned_at(&book, test, expiry + 1), Some(cold));
        // Other kinds and scopes have not been measured.
        assert_eq!(learned(&book, "cargo test --workspace"), None);
        assert_eq!(learned(&book, "cargo build"), None);

        // Its own larger growth still counts, and so does a larger build of the
        // project. A family above the prior never lifts a package set to it.
        let mut larger = book.clone();
        larger.record(&footprint_key(project, test), 6.0, now - 10, false);
        assert_eq!(learned(&larger, test), Some(6.0));
        larger.record(&family, 40.0, now - 5, false);
        assert_eq!(learned(&larger, test), Some(40.0));
        assert_eq!(learned(&larger, packaged), Some(packaged_cold));

        // A stop at the smaller budget brings the prior back at once, for the
        // stopped command or for every command of the stopped package set.
        let mut stopped = book.clone();
        stopped.record_budget_stop(&footprint_key(project, test), 5.0, now - 10);
        assert_eq!(learned(&stopped, test), Some(cold));
        assert_eq!(learned(&stopped, packaged), Some(2.01));
        stopped.record_budget_stop(
            &package_family_footprint_key(project, packaged).unwrap(),
            5.0,
            now - 10,
        );
        assert_eq!(learned(&stopped, packaged), Some(packaged_cold));
    }

    #[test]
    fn a_book_without_package_families_gains_them_from_its_exact_samples_on_load() {
        // bd-e4yxe: the book a 2.1.46 daemon leaves behind. Every narrow test
        // was recorded under its exact command and the project-wide family.
        let project = "remote_compilation_helper-f59f0839";
        let clean_overlay = format!("{project}::clean-overlay::0123456789abcdef");
        let outlier = "env RABS_COVERAGE_COMPILE_ALL=1 cargo test -p rabs-protocol -p rabs-cas";
        let new_filter = "cargo test -p rch-common --lib -- a_filter_never_run_before";
        let stopped_set = "cargo test -p rch-wkr --test setsid";
        let wide = "cargo test --workspace";
        let now = Utc::now().timestamp();
        let mut old = FootprintBook::default();
        for (command, growth, age, complete) in [
            (outlier, 39.39, 900, false),
            (
                "cargo test -p rch-common --test footprints",
                12.5,
                800,
                true,
            ),
            ("cargo test -p rch-common --lib -- hooks::", 1.0, 700, false),
            ("cargo test -p rchd --bin rchd", 14.0, 600, false),
            (wide, 30.0, 500, false),
        ] {
            old.record(
                &footprint_key(&clean_overlay, command),
                growth,
                now - age,
                complete,
            );
            old.record(
                &family_footprint_key(project, command),
                growth,
                now - age,
                false,
            );
        }
        old.record_budget_stop(&footprint_key(project, stopped_set), 13.0, now - 400);
        // This set was measured by a newer daemon already.
        old.record(
            &package_family_footprint_key(project, "cargo test -p rchd").unwrap(),
            11.0,
            now - 300,
            false,
        );
        let learned = |book: &FootprintBook, command: &str| {
            BuildHistory::learned_footprint_from_book(book, project, command, now)
        };
        assert_eq!(learned(&old, new_filter), Some(10.0), "before the load");

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("history.footprints.json");
        old.persist(&path).unwrap();
        let loaded = FootprintBook::load(&path);
        assert_eq!(
            learned(&loaded, new_filter),
            Some(12.5),
            "funded by the largest measurement of its own package set, not the smallest or latest"
        );
        let family = package_family_footprint_key(project, new_filter).unwrap();
        assert!(
            !loaded.has_complete_observation(&family, now),
            "another command's complete build proves nothing about this one"
        );
        assert_eq!(learned(&loaded, outlier), Some(39.39));
        assert_eq!(
            learned(&loaded, "cargo test -p rchd --test stability"),
            Some(11.0),
            "an existing package family is left alone"
        );
        assert_eq!(
            learned(&loaded, "cargo test -p rch-wkr --test source_lock"),
            Some(13.0 * STOPPED_GROWTH_FACTOR),
            "a seeded budget stop still raises every command of its package set"
        );
        assert_eq!(
            learned(&loaded, "cargo test -p rch-hook"),
            Some(10.0),
            "a package set with no measurement starts from the prior (bd-xpan4.9)"
        );
        assert_eq!(
            learned(&loaded, "cargo test --test cli"),
            Some(39.39),
            "a narrow command without a package set keeps the project-wide family"
        );
        assert_eq!(learned(&loaded, wide), learned(&old, wide));
    }

    #[test]
    fn total_output_without_growth_never_establishes_a_family_footprint() {
        for exit_code in [0, 101] {
            let history = BuildHistory::new(10);
            let active = disk_budget_admit(&history, "total-only", "worker", 0, 220.0).unwrap();
            warm_test_complete(&history, &active, 80, None, exit_code);
            assert_eq!(
                history.learned_footprint_gib("total-only", "cargo test"),
                None,
                "a total-only receipt cannot establish attributed exact evidence"
            );
            assert_eq!(
                history.learned_footprint_gib("total-only", "cargo test --test unseen"),
                None,
                "a retained pool's total does not describe another command"
            );
        }
    }

    #[tokio::test]
    async fn family_df_fallback_is_independent_of_retained_output_totals() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let history = Arc::new(BuildHistory::new(20));
        let endpoint = warm_test_endpoint().await;
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let first = warm_test_request("df-family", "cargo test --test first");
        let budget = selector
            .build_disk_budget_for_endpoint(&first, &endpoint)
            .unwrap();
        let active =
            warm_test_admit(&history, &endpoint, &first, budget, "df-first", 220.0).unwrap();
        history.observe_build_disk(&active.worker_id, 218, Instant::now());
        warm_test_complete(&history, &active, 80, None, 0);
        let family = family_footprint_key("df-family", "cargo test");
        assert_eq!(
            history
                .footprints
                .read()
                .unwrap()
                .estimate_gib(&family, Utc::now().timestamp()),
            Some(2.0),
            "the two-GiB unshared decline remains distinct from the 80-GiB pool"
        );
        assert_eq!(
            history.learned_footprint_gib("df-family", "cargo test --test first"),
            cold_build_footprint_gib("cargo test"),
            "a filesystem decline cannot prove a complete cold footprint"
        );

        for exit_code in [0, 101] {
            let request = warm_test_request(
                "df-family",
                &format!("cargo test --test no-probe-{exit_code}"),
            );
            let budget = selector
                .build_disk_budget_for_endpoint(&request, &endpoint)
                .unwrap();
            let active = warm_test_admit(
                &history,
                &endpoint,
                &request,
                budget,
                &format!("df-no-probe-{exit_code}"),
                220.0,
            )
            .unwrap();
            warm_test_complete(&history, &active, 120, None, exit_code);
            assert_eq!(
                history
                    .footprints
                    .read()
                    .unwrap()
                    .estimate_gib(&family, Utc::now().timestamp()),
                Some(2.0),
                "later total-only receipts cannot reinflate the scoped family"
            );
        }
        let mut request = warm_test_request("df-family", "cargo test --test growing");
        request.disk_headroom_gib = 128;
        let budget = selector
            .build_disk_budget_for_endpoint(&request, &endpoint)
            .unwrap();
        let active =
            warm_test_admit(&history, &endpoint, &request, budget, "df-growth", 220.0).unwrap();
        history.observe_build_disk(&active.worker_id, 178, Instant::now());
        warm_test_complete(&history, &active, 80, None, 101);
        let next = warm_test_request("df-family", "cargo test --test unseen");
        assert_eq!(
            selector
                .build_disk_budget_for_endpoint(&next, &endpoint)
                .unwrap()
                .max_growth_bytes,
            53 * GIB,
            "an eligible 42-GiB decline still raises the next reservation"
        );
    }

    #[tokio::test]
    async fn shared_or_retargeted_df_cannot_turn_pool_totals_into_family_evidence() {
        for shared in [true, false] {
            let history = BuildHistory::new(20);
            let original = warm_test_endpoint().await.config;
            let pool = crate::workers::WorkerPool::new();
            pool.add_worker(original.clone()).await;
            let endpoint = pool
                .get(&original.id)
                .await
                .unwrap()
                .endpoint_snapshot()
                .await;
            let request = warm_test_request("unqualified-family", "cargo test --test first");
            let budget = rch_common::BuildDiskBudget::cold_for_command("cargo test").unwrap();
            let active = warm_test_admit(
                &history,
                &endpoint,
                &request,
                budget,
                "unqualified-owner",
                220.0,
            )
            .unwrap();
            let neighbour = if shared {
                let other = warm_test_request("other-project", "cargo test");
                let neighbour =
                    warm_test_admit(&history, &endpoint, &other, budget, "neighbour", 220.0)
                        .unwrap();
                assert!(history.active_build(active.id).unwrap().disk_shared);
                Some(neighbour)
            } else {
                pool.add_worker(rch_common::WorkerConfig {
                    host: "replacement-host".into(),
                    ..original
                })
                .await;
                assert!(endpoint.source_was_retargeted());
                None
            };
            history.observe_build_disk(&active.worker_id, 100, Instant::now());
            warm_test_complete(&history, &active, 80, None, 0);
            assert_eq!(
                history.learned_footprint_gib("unqualified-family", "cargo test --test unseen"),
                None
            );
            assert_eq!(
                history.learned_footprint_gib("unqualified-family", "cargo test --test first"),
                None,
                "unqualified deltas and pool totals cannot establish exact attribution"
            );
            if let Some(neighbour) = neighbour {
                finish_owned(&history, &neighbour, 130);
            }
        }
    }

    /// bd-xpan4.10: free space also falls by what the builds of other machines
    /// write, and beside another build of this daemon the drop is not used.
    #[tokio::test]
    async fn a_finished_build_teaches_its_measured_growth_and_not_the_free_space_drop() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let command = "cargo test --workspace";
        let budget = rch_common::BuildDiskBudget::cold_for_command(command).unwrap();
        // More than the default estimate, so that it shows, and within budget.
        let growth = budget.max_growth_bytes / GIB - 1;
        for (shared, exit_code) in [(false, 0), (false, 101), (true, 0), (true, 101)] {
            let history = BuildHistory::new(20);
            let endpoint = warm_test_endpoint().await;
            let admit = |project, owner| {
                let request = warm_test_request(project, command);
                warm_test_admit(&history, &endpoint, &request, budget, owner, 220.0).unwrap()
            };
            let active = admit("finished", "finished-owner");
            let neighbour = shared.then(|| admit("other-project", "neighbour"));
            assert_eq!(history.active_build(active.id).unwrap().disk_shared, shared);
            history.observe_build_disk(&active.worker_id, 100, Instant::now());
            record_test_execution(&history, &active);
            let complete = |disk_growth| {
                history.complete_durable(
                    active.id,
                    &active.worker_id,
                    active.local_wrapper_id.as_deref(),
                    BuildCompletion {
                        disk_peak_output_bytes: Some(80 * GIB),
                        disk_peak_growth_bytes: Some(disk_growth),
                        ..disk_budget_completion(exit_code)
                    },
                )
            };
            // A supervisor that stops a build ends it with 137.
            assert!(complete(DiskGrowth::Stopped(growth * GIB)).is_err());
            assert!(
                complete(DiskGrowth::Reached(growth * GIB))
                    .unwrap()
                    .is_some()
            );
            let learned = history.footprint_snapshot("finished", Some(command));
            assert_eq!(
                learned.learned_gib,
                Some(growth as f64),
                "shared {shared}, exit {exit_code}"
            );
            for record in &learned.records {
                assert_eq!((record.sample_count, record.complete_sample_count), (1, 0));
            }
            if let Some(neighbour) = neighbour {
                finish_owned(&history, &neighbour, 130);
            }
        }
    }

    #[tokio::test]
    async fn shared_supervisor_growth_sizes_later_cold_jobs_from_their_own_outputs() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let history = Arc::new(BuildHistory::new(20));
        let endpoint = warm_test_endpoint().await;
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let budget = |request: &rch_common::SelectionRequest| {
            selector
                .build_disk_budget_for_endpoint(request, &endpoint)
                .unwrap()
        };
        let small = warm_test_request("small", "cargo test --test one");
        let masked = warm_test_request("masked", "cargo test --test masked");
        let mut large = warm_test_request("large", "cargo test --test one");
        large.disk_headroom_gib = 100;
        let first =
            warm_test_admit(&history, &endpoint, &small, budget(&small), "first", 220.0).unwrap();
        let second =
            warm_test_admit(&history, &endpoint, &large, budget(&large), "second", 220.0).unwrap();
        let third = warm_test_admit(
            &history,
            &endpoint,
            &masked,
            budget(&masked),
            "third",
            220.0,
        )
        .unwrap();
        for (active, output_gib, free_drop_gib) in
            [(&first, 2, 80), (&second, 78, 80), (&third, 2, 0)]
        {
            assert!(history.active_build(active.id).unwrap().disk_shared);
            let receipt = rch_common::BuildDiskObservation {
                peak_free_drop_bytes: free_drop_gib * GIB,
                ..cold_test_observation(output_gib)
            };
            warm_test_complete(&history, active, output_gib, Some(receipt), 0);
        }
        // Both jobs saw the same 80 GiB decline. The small job retains its
        // cold prior and the large job raises its family's budget to 98 GiB.
        let (_, cold_budget) = warm_test_cold_gib(&small);
        assert_eq!(budget(&small).max_growth_bytes, cold_budget * GIB);
        assert_eq!(budget(&masked).max_growth_bytes, cold_budget * GIB);
        let unseen = warm_test_request("small", "cargo test --test two");
        assert_eq!(budget(&unseen).max_growth_bytes, cold_budget * GIB);
        let unseen_large = warm_test_request("large", "cargo test --test two");
        assert_eq!(budget(&unseen_large).max_growth_bytes, 98 * GIB);

        // Run the unseen small job alone on 50 GiB. With no known overlap,
        // the supported filesystem evidence can still raise future budgets.
        let lone =
            warm_test_admit(&history, &endpoint, &unseen, budget(&unseen), "lone", 50.0).unwrap();
        assert!(!lone.disk_shared);
        let receipt = rch_common::BuildDiskObservation {
            peak_free_drop_bytes: 32 * GIB,
            ..cold_test_observation(2)
        };
        warm_test_complete(&history, &lone, 2, Some(receipt), 0);
        assert_eq!(budget(&unseen).max_growth_bytes, 40 * GIB);
    }

    #[tokio::test]
    async fn supervisor_growth_failure_preserves_ownership_and_teaches_only_actual_growth() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let history = Arc::new(BuildHistory::new(20));
        let endpoint = warm_test_endpoint().await;
        let request = warm_test_request("failed-growth", "cargo test -p core --test first");
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let budget = selector
            .build_disk_budget_for_endpoint(&request, &endpoint)
            .unwrap();
        let active = warm_test_admit(
            &history,
            &endpoint,
            &request,
            budget,
            "supervised-growth",
            220.0,
        )
        .unwrap();
        let (_, cold_budget) = warm_test_cold_gib(&request);
        assert_eq!(budget.max_growth_bytes, cold_budget * GIB);
        record_test_execution(&history, &active);
        let completion = |peak, growth, exit_code| BuildCompletion {
            disk_peak_output_bytes: peak,
            disk_peak_growth_bytes: Some(DiskGrowth::Stopped(growth)),
            ..disk_budget_completion(exit_code)
        };
        let mut contradictory = completion(Some(80 * GIB), 2 * GIB, 137);
        contradictory.disk_observation = Some(warm_test_observation(1, 80));
        for invalid in [
            completion(None, 2 * GIB, 137),
            completion(Some(80 * GIB), 81 * GIB, 137),
            completion(Some(i64::MAX as u64 + 1), 2 * GIB, 137),
            completion(Some(80 * GIB), i64::MAX as u64 + 1, 137),
            completion(Some(80 * GIB), 2 * GIB, 0),
            completion(Some(80 * GIB), 2 * GIB, 101),
            contradictory,
        ] {
            let error = history
                .complete_durable(
                    active.id,
                    &active.worker_id,
                    active.local_wrapper_id.as_deref(),
                    invalid,
                )
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(history.active_build(active.id).is_some());
            assert_eq!(
                history.reserved_disk_headroom_gib(&active.worker_id),
                cold_budget
            );
            assert_eq!(
                history.learned_footprint_gib("failed-growth", request.command.as_deref().unwrap()),
                None
            );
        }
        history
            .complete_durable(
                active.id,
                &active.worker_id,
                active.local_wrapper_id.as_deref(),
                completion(Some(80 * GIB), 31 * GIB, 137),
            )
            .unwrap()
            .unwrap();
        let next = warm_test_request("failed-growth", "cargo test -p core --test second");
        let next_budget = selector
            .build_disk_budget_for_endpoint(&next, &endpoint)
            .unwrap();
        // Stopped at 31 GiB: twice that, and nothing from the 80 GiB pool.
        assert_eq!(next_budget.max_growth_bytes, 62 * GIB);
        assert!(next_budget.warm_policy.is_none());
        let stopped_command = request.command.as_deref().unwrap();
        assert_eq!(
            history.footprints.read().unwrap().estimate_gib(
                &footprint_key("failed-growth", stopped_command),
                Utc::now().timestamp(),
            ),
            Some(31.0),
            "a failed invocation teaches its observed allocation, not retained pool totals"
        );
        assert!(
            !history.footprints.read().unwrap().has_complete_observation(
                &footprint_key("failed-growth", request.command.as_deref().unwrap()),
                Utc::now().timestamp(),
            ),
            "a failed supervisor receipt is only an incomplete lower bound"
        );
        assert!(
            history
                .complete_durable(
                    active.id,
                    &active.worker_id,
                    active.local_wrapper_id.as_deref(),
                    completion(Some(100 * GIB), 50 * GIB, 137),
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(
            selector
                .build_disk_budget_for_endpoint(&next, &endpoint)
                .unwrap()
                .max_growth_bytes,
            62 * GIB,
            "a duplicate terminal report cannot rewrite learned growth"
        );
    }

    #[tokio::test]
    async fn supervisor_growth_above_total_output_requires_owned_warm_accounting() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let history = BuildHistory::new(20);
        let endpoint = warm_test_endpoint().await;
        let request = warm_test_request("warm-failure", "cargo check -p first");
        let mut pools = [None; 8];
        pools[0] = Some(rch_common::BuildDiskPool {
            identity: [1; 32],
            state: [2; 32],
            retained_bytes: GIB,
        });
        let budget = rch_common::BuildDiskBudget {
            max_growth_bytes: 4 * GIB,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: 10 * GIB,
            warm_policy: Some(rch_common::BuildDiskWarmPolicy {
                cold_growth_bytes: 20 * GIB,
                pools,
            }),
        };
        let active = warm_test_admit(
            &history,
            &endpoint,
            &request,
            budget,
            "supervised-warm-growth",
            220.0,
        )
        .unwrap();
        record_test_execution(&history, &active);
        // Above the 6 GiB expected of an unmeasured check, which would hide them.
        let completion = |growth| BuildCompletion {
            disk_peak_output_bytes: Some(5 * GIB),
            disk_peak_growth_bytes: Some(DiskGrowth::Stopped(growth)),
            ..disk_budget_completion(137)
        };
        assert_eq!(
            history
                .complete_durable(
                    active.id,
                    &active.worker_id,
                    active.local_wrapper_id.as_deref(),
                    completion(11 * GIB),
                )
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert!(history.active_build(active.id).is_some());
        // Warm accounting can charge an unproven baseline plus its rewrite,
        // but neither component may exceed the observed total-output peak.
        history
            .complete_durable(
                active.id,
                &active.worker_id,
                active.local_wrapper_id.as_deref(),
                completion(9 * GIB),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            history.learned_footprint_gib("warm-failure", "cargo check --lib"),
            Some(9.0)
        );
        assert_eq!(
            history.learned_footprint_gib("warm-failure", request.command.as_deref().unwrap()),
            Some(9.0 * STOPPED_GROWTH_FACTOR),
            "the exact estimate includes the supervisor's owned warm accounting charge, \
             raised because the worker stopped this command at its budget"
        );
        assert_eq!(
            history.learned_warm_footprint(
                "warm-failure",
                request.command.as_deref().unwrap(),
                &WorkerEndpointIdentity::from_config(&endpoint.config),
            ),
            None,
            "a failed supervisor receipt grants no warm qualification"
        );
    }

    #[tokio::test]
    async fn a_budget_stop_is_logged_with_the_kind_of_budget_the_build_outgrew() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let log = tempfile::NamedTempFile::new().unwrap();
        let writer = log.reopen().unwrap();
        let logs = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.try_clone().unwrap())
            .finish();
        let _logs = tracing::subscriber::set_default(logs);
        let history = BuildHistory::new(20);
        let endpoint = warm_test_endpoint().await;
        let mut pools = [None; 8];
        pools[0] = Some(rch_common::BuildDiskPool {
            identity: [1; 32],
            state: [2; 32],
            retained_bytes: GIB,
        });
        let budget = |warm: bool| rch_common::BuildDiskBudget {
            max_growth_bytes: 4 * GIB,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: 10 * GIB,
            warm_policy: warm.then_some(rch_common::BuildDiskWarmPolicy {
                cold_growth_bytes: 20 * GIB,
                pools,
            }),
        };
        // A stop past a warm budget, one past a cold budget, and a stop by the
        // free-space floor below the budget, which outgrew nothing.
        let mut ids = Vec::new();
        for (project, warm, growth) in [
            ("warm-stop", true, 9),
            ("cold-stop", false, 4),
            ("floor-stop", false, 2),
        ] {
            let request = warm_test_request(project, "cargo check -p first");
            let active =
                warm_test_admit(&history, &endpoint, &request, budget(warm), project, 220.0)
                    .unwrap();
            record_test_execution(&history, &active);
            history
                .complete_durable(
                    active.id,
                    &active.worker_id,
                    active.local_wrapper_id.as_deref(),
                    BuildCompletion {
                        disk_peak_output_bytes: Some(10 * GIB),
                        disk_peak_growth_bytes: Some(DiskGrowth::Stopped(growth * GIB)),
                        ..disk_budget_completion(137)
                    },
                )
                .unwrap()
                .unwrap();
            ids.push(active.id);
        }
        let logged = std::fs::read_to_string(log.path()).unwrap();
        assert!(
            logged.contains(&format!(
                "Worker issue132-worker stopped build {} for warm-stop: it grew 9.0 GiB, \
                 past its warm disk budget of 4 GiB",
                ids[0]
            )),
            "{logged}"
        );
        assert!(
            logged.contains(&format!(
                "stopped build {} for cold-stop: it grew 4.0 GiB, past its cold disk budget of 4 GiB",
                ids[1]
            )),
            "{logged}"
        );
        assert!(!logged.contains("for floor-stop"), "{logged}");
    }

    #[tokio::test]
    async fn issue132_warm_pools_admit_three_concurrent_builds_and_preserve_cold_budget() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let history = Arc::new(BuildHistory::new(100));
        let endpoint = warm_test_endpoint().await;
        let mut config = rch_common::RchConfig::default();
        config.selection.min_free_gb = Some(10.0);
        let selector = crate::daemon_worker_selector(&config, Arc::clone(&history), None);
        let requests = [
            warm_test_request("issue132-a", "cargo check -p a"),
            warm_test_request("issue132-b", "cargo check -p b"),
            warm_test_request("issue132-c", "cargo check -p c"),
        ];
        let total_peaks = [81, 84, 95];
        let unguarded_fixture = rch_common::BuildDiskBudget {
            max_growth_bytes: 0,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: 0,
            warm_policy: None,
        };
        // Seed genuine cold measurements through actual owned completion.
        // A total-only receipt cannot prove that these bytes were allocated
        // by this command rather than already retained in a shared pool.
        for (index, request) in requests.iter().enumerate() {
            let state = warm_test_admit(
                &history,
                &endpoint,
                request,
                unguarded_fixture,
                &format!("cold-measurement-{index}"),
                220.0,
            )
            .unwrap();
            warm_test_complete(
                &history,
                &state,
                total_peaks[index],
                Some(cold_test_observation(total_peaks[index])),
                0,
            );
        }
        let cold_budgets = requests.each_ref().map(|request| {
            let budget = selector
                .build_disk_budget_for_endpoint(request, &endpoint)
                .unwrap();
            assert_eq!(
                budget.warm_policy, None,
                "a cold measurement alone cannot qualify a warm pool"
            );
            budget
        });
        assert_eq!(
            cold_budgets.map(|budget| budget.max_growth_bytes / GIB),
            [102, 105, 119]
        );
        let mut cold_states = Vec::new();
        let mut cold_admitted = [false; 3];
        for (index, request) in requests.iter().enumerate() {
            if let Some(state) = warm_test_admit(
                &history,
                &endpoint,
                request,
                cold_budgets[index],
                &format!("cold-{index}"),
                220.0,
            ) {
                cold_admitted[index] = true;
                cold_states.push(state);
            }
        }
        assert_eq!(cold_admitted, [true, true, false]);
        assert_eq!(history.reserved_disk_headroom_gib("issue132-worker"), 207);
        assert_eq!(
            history.check_disk_headroom(
                "issue132-worker",
                &warm_test_disk(&endpoint, cold_budgets[2], 220.0)
            ),
            Err(DiskHeadroomRejection::Insufficient {
                free_gib: 220,
                required_gib: 336
            }),
        );
        for state in &cold_states {
            finish_owned(&history, state, 130);
        }

        // Two serial, cold-funded runs qualify each exact pool. The first
        // establishes an anchor; only the matching second run teaches growth.
        for (index, request) in requests.iter().enumerate() {
            for receipt in 0..2 {
                let before = selector
                    .build_disk_budget_for_endpoint(request, &endpoint)
                    .unwrap();
                assert_eq!(before.warm_policy, None);
                let state = warm_test_admit(
                    &history,
                    &endpoint,
                    request,
                    before,
                    &format!("qualification-{index}-{receipt}"),
                    220.0,
                )
                .unwrap();
                warm_test_complete(
                    &history,
                    &state,
                    total_peaks[index],
                    Some(warm_test_observation(index as u8 + 1, total_peaks[index])),
                    0,
                );
            }
        }
        let warm_budgets = requests.each_ref().map(|request| {
            selector
                .build_disk_budget_for_endpoint(request, &endpoint)
                .unwrap()
        });
        assert_eq!(
            warm_budgets.map(|budget| budget.max_growth_bytes / GIB),
            [3, 3, 3]
        );
        for (index, request) in requests.iter().enumerate() {
            let policy = warm_budgets[index].warm_policy.unwrap();
            assert_eq!(
                policy.cold_growth_bytes,
                cold_budgets[index].max_growth_bytes
            );
            assert_eq!(
                policy.pools[0],
                Some(warm_test_observation(index as u8 + 1, total_peaks[index]).final_pool)
            );
            for version in [0, rch_common::BuildDiskObservation::VERSION + 1] {
                let mut incompatible = request.clone();
                incompatible.disk_observation_version = version;
                assert_eq!(
                    selector.build_disk_budget_for_endpoint(&incompatible, &endpoint),
                    Some(cold_budgets[index])
                );
            }
            let mut explicit_cold = request.clone();
            explicit_cold.disk_headroom_gib = (cold_budgets[index].max_growth_bytes / GIB) as u32;
            assert_eq!(
                selector.build_disk_budget_for_endpoint(&explicit_cold, &endpoint),
                Some(cold_budgets[index])
            );
            // A retry's earlier cold minimum may be below newer cold history.
            // Suppressing the warm capability, not just declaring the old
            // minimum, guarantees a fully funded unconditional retry.
            explicit_cold.disk_headroom_gib -= 1;
            assert!(
                selector
                    .build_disk_budget_for_endpoint(&explicit_cold, &endpoint)
                    .unwrap()
                    .warm_policy
                    .is_some(),
                "capable independent callers retain explicit-minimum semantics"
            );
            explicit_cold.disk_observation_version = 0;
            assert_eq!(
                selector.build_disk_budget_for_endpoint(&explicit_cold, &endpoint),
                Some(cold_budgets[index]),
                "a cold retry must remain unconditional after history increases"
            );
            let mut changed_endpoint = endpoint.clone();
            changed_endpoint.config.host = "replacement-host".into();
            assert_eq!(
                selector.build_disk_budget_for_endpoint(request, &changed_endpoint),
                Some(cold_budgets[index])
            );
        }

        let mut warm_admitted = [false; 3];
        for (index, request) in requests.iter().enumerate() {
            let disk = warm_test_disk(&endpoint, warm_budgets[index], 220.0);
            assert!(
                history
                    .check_disk_headroom("issue132-worker", &disk)
                    .is_ok(),
                "preview must agree with locked admission"
            );
            warm_admitted[index] = warm_test_admit(
                &history,
                &endpoint,
                request,
                warm_budgets[index],
                &format!("warm-{index}"),
                220.0,
            )
            .is_some();
        }
        assert_eq!(warm_admitted, [true, true, true]);
        assert_eq!(history.reserved_disk_headroom_gib("issue132-worker"), 9);
        assert_eq!(
            history.check_disk_headroom(
                "issue132-worker",
                &warm_test_disk(&endpoint, warm_budgets[0], 21.0)
            ),
            Err(DiskHeadroomRejection::Insufficient {
                free_gib: 21,
                required_gib: 22
            }),
            "warm evidence never bypasses real capacity pressure",
        );
        history.observe_build_disk("issue132-worker", 210, Instant::now());
        assert_eq!(
            history.reserved_disk_headroom_gib("issue132-worker"),
            9,
            "observed growth is never new admission credit"
        );
        eprintln!(
            "issue132 deterministic regression replay; modeled free_gib=220 floor_gib=10 total_peak_gib={total_peaks:?}; cold_budget_gib={:?} cold_admitted={cold_admitted:?}; warm_budget_gib={:?} warm_admitted={warm_admitted:?}; modeled_added_bytes_per_build={}; no live-worker or 220-GiB allocation measurement",
            cold_budgets.map(|budget| budget.max_growth_bytes / GIB),
            warm_budgets.map(|budget| budget.max_growth_bytes / GIB),
            300 * 1024 * 1024,
        );
    }

    #[tokio::test]
    async fn warm_disk_reservation_preserves_its_condition_through_recovery_and_cancellation() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = Arc::new(BuildHistory::new(20).with_persistence(path.clone()));
        let endpoint = warm_test_endpoint().await;
        let request = warm_test_request("recovered-warm", "cargo check");
        let config = rch_common::RchConfig::default();
        let selector = crate::daemon_worker_selector(&config, Arc::clone(&history), None);
        let cold_measurement = warm_test_admit(
            &history,
            &endpoint,
            &request,
            rch_common::BuildDiskBudget {
                max_growth_bytes: 102 * rch_common::BuildDiskBudget::GIB,
                uncapped_growth_bytes: None,
                growth_limit_bytes: None,
                min_free_bytes: 10 * rch_common::BuildDiskBudget::GIB,
                warm_policy: None,
            },
            "recovery-cold-measurement",
            220.0,
        )
        .unwrap();
        warm_test_complete(
            &history,
            &cold_measurement,
            81,
            Some(cold_test_observation(81)),
            0,
        );
        for index in 0..2 {
            let budget = selector
                .build_disk_budget_for_endpoint(&request, &endpoint)
                .unwrap();
            assert!(budget.warm_policy.is_none());
            let state = warm_test_admit(
                &history,
                &endpoint,
                &request,
                budget,
                &format!("anchor-{index}"),
                220.0,
            )
            .unwrap();
            warm_test_complete(&history, &state, 81, Some(warm_test_observation(1, 81)), 0);
        }
        let warm = selector
            .build_disk_budget_for_endpoint(&request, &endpoint)
            .unwrap();
        assert_eq!(warm.max_growth_bytes, 3 * rch_common::BuildDiskBudget::GIB);
        let active =
            warm_test_admit(&history, &endpoint, &request, warm, "recover-me", 14.0).unwrap();
        assert_eq!(active.disk_warm_policy, warm.warm_policy);
        // The daemon restarts while this build's remote command is running.
        record_test_execution(&history, &active);
        drop(selector);
        drop(history);

        let ownership_path = path.with_extension("ownership.json");
        let ownership = std::fs::read(&ownership_path).unwrap();

        // Pre-warm ActiveBuildState deserialization ignores the new field.
        // The outer format version must reject that reader before it can
        // reinterpret the small reservation as an unconditional allowance.
        #[derive(Deserialize)]
        struct LegacyDiskOwner {
            disk_headroom_gib: u32,
        }
        #[derive(Deserialize)]
        struct LegacyOwnership {
            version: u32,
            active: Vec<LegacyDiskOwner>,
            #[serde(default)]
            next_queue_id: Option<u64>,
            #[serde(default)]
            queued: Option<VecDeque<serde_json::Value>>,
        }
        let legacy: LegacyOwnership = serde_json::from_slice(&ownership).unwrap();
        assert_eq!(legacy.active[0].disk_headroom_gib, 3);
        assert_eq!(legacy.version, 3);
        let old_loader_accepts = match (legacy.version, legacy.queued) {
            (1, None) => true,
            (2, Some(_)) if legacy.next_queue_id.is_some() => true,
            _ => false,
        };
        assert!(
            !old_loader_accepts,
            "downgrade must not discard the warm condition"
        );

        // Even the new loader must refuse an incorrectly down-versioned
        // snapshot, retaining the original ownership evidence unchanged.
        for version in [1, 2] {
            let mut downgraded: serde_json::Value = serde_json::from_slice(&ownership).unwrap();
            downgraded["version"] = serde_json::json!(version);
            if version == 1 {
                downgraded.as_object_mut().unwrap().remove("queued");
                downgraded.as_object_mut().unwrap().remove("next_queue_id");
            }
            let bytes = serde_json::to_vec(&downgraded).unwrap();
            std::fs::write(&ownership_path, &bytes).unwrap();
            let error = match BuildHistory::load_from_file(&path, 20) {
                Err(error) => error,
                Ok(_) => panic!("warm ownership accepted in version {version}"),
            };
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(std::fs::read(&ownership_path).unwrap(), bytes);
        }

        // Corrupted policy must not deserialize into an unconditional small
        // recovered allowance. Restore the original snapshot after the check.
        let mut malformed: serde_json::Value = serde_json::from_slice(&ownership).unwrap();
        malformed["active"][0]["disk_warm_policy"]["cold_growth_bytes"] = serde_json::json!(0);
        std::fs::write(&ownership_path, serde_json::to_vec(&malformed).unwrap()).unwrap();
        let error = match BuildHistory::load_from_file(&path, 20) {
            Err(error) => error,
            Ok(_) => panic!("invalid conditional ownership was accepted"),
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        std::fs::write(&ownership_path, ownership).unwrap();

        let restored = Arc::new(BuildHistory::load_from_file(&path, 20).unwrap());
        let recovered = restored.active_build(active.id).unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.disk_warm_policy, warm.warm_policy);
        assert_eq!(recovered.disk_headroom_gib, 3);
        assert_eq!(restored.reserved_disk_headroom_gib("issue132-worker"), 3);
        let mut no_floor = warm_test_disk(&endpoint, warm, 15.0);
        no_floor.floor_gib = 0;
        assert_eq!(
            restored.check_disk_headroom("issue132-worker", &no_floor),
            Err(DiskHeadroomRejection::Insufficient {
                free_gib: 15,
                required_gib: 16
            }),
            "a new request cannot remove the recovered owner's reserve floor",
        );
        let before_completion = warm_test_disk(&endpoint, warm, 14.0);
        assert!(
            restored
                .complete_durable(
                    active.id,
                    "issue132-worker",
                    Some("forged"),
                    disk_budget_completion(130)
                )
                .is_err()
        );
        assert_eq!(restored.reserved_disk_headroom_gib("issue132-worker"), 3);
        finish_owned(&restored, &active, 130);
        assert_eq!(restored.reserved_disk_headroom_gib("issue132-worker"), 0);
        assert_eq!(
            restored.check_disk_headroom("issue132-worker", &before_completion),
            Err(DiskHeadroomRejection::Stale)
        );
        let identity = WorkerEndpointIdentity::from_config(&endpoint.config);
        assert_eq!(
            restored.learned_warm_footprint(&request.project, "cargo check", &identity),
            None
        );
        let selector = crate::daemon_worker_selector(&config, Arc::clone(&restored), None);
        let cold = selector
            .build_disk_budget_for_endpoint(&request, &endpoint)
            .unwrap();
        assert_eq!(cold.warm_policy, None);
        assert_eq!(
            cold.max_growth_bytes,
            102 * rch_common::BuildDiskBudget::GIB
        );
        assert!(
            warm_test_admit(&restored, &endpoint, &request, cold, "after-cancel", 14.0).is_none()
        );
    }

    #[tokio::test]
    async fn legacy_cold_ownership_upgrades_without_losing_reservations_or_queue() {
        for version in [1, 2] {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let history = BuildHistory::new(20).with_persistence(path.clone());
            let endpoint = warm_test_endpoint().await;
            let request = warm_test_request("legacy-cold", "cargo check");
            let cold = rch_common::BuildDiskBudget {
                max_growth_bytes: 102 * rch_common::BuildDiskBudget::GIB,
                uncapped_growth_bytes: None,
                growth_limit_bytes: None,
                min_free_bytes: 10 * rch_common::BuildDiskBudget::GIB,
                warm_policy: None,
            };
            let active =
                warm_test_admit(&history, &endpoint, &request, cold, "legacy-owner", 220.0)
                    .unwrap();
            let queued = (version == 2).then(|| {
                history
                    .enqueue_build(
                        "queued-project".into(),
                        "cargo check".into(),
                        0,
                        1,
                        Some("queued-owner".into()),
                    )
                    .unwrap()
            });
            let ownership_path = path.with_extension("ownership.json");
            let mut legacy: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&ownership_path).unwrap()).unwrap();
            legacy["version"] = serde_json::json!(version);
            assert!(legacy["active"][0].get("disk_warm_policy").is_none());
            if version == 1 {
                legacy.as_object_mut().unwrap().remove("queued");
                legacy.as_object_mut().unwrap().remove("next_queue_id");
            }
            std::fs::write(&ownership_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
            drop(history);

            let restored = BuildHistory::load_from_file(&path, 20).unwrap();
            let recovered = restored.active_build(active.id).unwrap();
            assert!(recovered.recovered);
            assert_eq!(recovered.disk_headroom_gib, 102);
            assert_eq!(recovered.disk_floor_gib, 10);
            assert_eq!(recovered.disk_warm_policy, None);
            assert_eq!(recovered.local_wrapper_id.as_deref(), Some("legacy-owner"));
            assert_eq!(restored.reserved_disk_headroom_gib("issue132-worker"), 102);
            if let Some(queued) = queued {
                let recovered_waiter = restored.queued_build(queued.id).unwrap();
                assert!(recovered_waiter.recovered);
                assert_eq!(
                    recovered_waiter.local_wrapper_id.as_deref(),
                    Some("queued-owner")
                );
            } else {
                assert_eq!(restored.queue_depth(), 0);
            }
            let rewritten: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&ownership_path).unwrap()).unwrap();
            assert_eq!(rewritten["version"], 3);
            assert!(rewritten["active"][0].get("disk_warm_policy").is_none());
            assert!(rewritten["queued"].is_array());
            assert!(rewritten["next_queue_id"].as_u64().unwrap() >= QUEUE_ID_NAMESPACE);
        }
    }

    #[tokio::test]
    async fn attributed_warm_receipts_allow_overlap_but_failed_or_partial_jobs_remove_eligibility()
    {
        let history = Arc::new(BuildHistory::new(30));
        let endpoint = warm_test_endpoint().await;
        let requests = [
            warm_test_request("overlap-a", "cargo check"),
            warm_test_request("overlap-b", "cargo check"),
        ];
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let identity = WorkerEndpointIdentity::from_config(&endpoint.config);
        for round in 0..2 {
            let states: Vec<_> = requests
                .iter()
                .enumerate()
                .map(|(index, request)| {
                    let budget = selector
                        .build_disk_budget_for_endpoint(request, &endpoint)
                        .unwrap();
                    warm_test_admit(
                        &history,
                        &endpoint,
                        request,
                        budget,
                        &format!("overlap-{round}-{index}"),
                        220.0,
                    )
                    .unwrap()
                })
                .collect();
            assert!(
                states
                    .iter()
                    .all(|state| history.active_build(state.id).unwrap().disk_shared)
            );
            // Aggregate probes cannot be attributed to either job. Complete
            // per-build output observations still qualify their distinct pools.
            history.observe_build_disk("issue132-worker", 100, Instant::now());
            for (index, state) in states.iter().enumerate() {
                let mut observation = warm_test_observation(index as u8 + 1, 81);
                observation.peak_free_drop_bytes = if index == 0 {
                    6 * rch_common::BuildDiskBudget::GIB
                } else {
                    0
                };
                warm_test_complete(&history, state, 81, Some(observation), 0);
            }
        }
        assert_eq!(
            history
                .learned_warm_footprint("overlap-a", "cargo check", &identity)
                .unwrap()
                .0,
            6.0
        );
        assert_eq!(
            history
                .learned_warm_footprint("overlap-b", "cargo check", &identity)
                .unwrap()
                .0,
            1.0
        );

        let mut funded = requests[0].clone();
        funded.disk_headroom_gib = 128;
        let budget = selector
            .build_disk_budget_for_endpoint(&funded, &endpoint)
            .unwrap();
        let failed =
            warm_test_admit(&history, &endpoint, &funded, budget, "failed", 220.0).unwrap();
        let mut observation = warm_test_observation(1, 81);
        observation.peak_added_output_bytes = 20 * rch_common::BuildDiskBudget::GIB;
        observation.peak_free_drop_bytes = 0;
        warm_test_complete(&history, &failed, 101, Some(observation), 101);
        assert_eq!(
            history.learned_warm_footprint("overlap-a", "cargo check", &identity),
            None
        );
        assert!(
            selector
                .build_disk_budget_for_endpoint(&requests[0], &endpoint)
                .unwrap()
                .warm_policy
                .is_none()
        );

        let small = selector
            .build_disk_budget_for_endpoint(&requests[1], &endpoint)
            .unwrap();
        let partial =
            warm_test_admit(&history, &endpoint, &requests[1], small, "partial", 220.0).unwrap();
        warm_test_complete(&history, &partial, 81, None, 0);
        assert_eq!(
            history.learned_warm_footprint("overlap-b", "cargo check", &identity),
            None
        );
        for round in 0..2 {
            let budget = selector
                .build_disk_budget_for_endpoint(&requests[0], &endpoint)
                .unwrap();
            assert!(budget.warm_policy.is_none());
            let recovered = warm_test_admit(
                &history,
                &endpoint,
                &requests[0],
                budget,
                &format!("after-failure-{round}"),
                220.0,
            )
            .unwrap();
            warm_test_complete(
                &history,
                &recovered,
                81,
                Some(warm_test_observation(1, 81)),
                0,
            );
        }
        assert_eq!(
            history
                .learned_warm_footprint("overlap-a", "cargo check", &identity)
                .unwrap()
                .0,
            20.0,
            "later small successes cannot erase the failed job's larger observed allocation"
        );
        assert_eq!(
            history.learned_footprint_gib("overlap-a", "cargo check"),
            Some(20.0),
            "failed additional growth survives; the retained pool is not new allocation"
        );
    }

    #[tokio::test]
    async fn footprint_is_learned_from_an_unshared_remote_build_and_persisted() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let active = disk_budget_admit(&history, "fgdb", "ovh-b", 0, 120.0).unwrap();
        assert_eq!(active.disk_free_start_gib, Some(120));

        // A probe taken before admission says nothing about this build.
        history.observe_build_disk("ovh-b", 10, active.started_at_mono);
        // Probes on another worker are not this build's.
        history.observe_build_disk("other", 1, Instant::now());
        history.observe_build_disk("ovh-b", 70, Instant::now());
        history.observe_build_disk("ovh-b", 56, Instant::now());
        history.observe_build_disk("ovh-b", 90, Instant::now());
        assert_eq!(
            history.active_build(active.id).unwrap().disk_free_min_gib,
            Some(56)
        );
        // While running, the learned footprint is still unknown.
        assert_eq!(history.pending_footprint_gib("ovh-b"), 0.0);

        // A failing test run (101) still filled the disk: learn from it.
        finish_owned(&history, &active, 101);
        assert_eq!(
            history.learned_footprint_gib("fgdb", "cargo test"),
            Some(64.0)
        );
        // The command class is part of the identity.
        assert_eq!(history.learned_footprint_gib("fgdb", "cargo check"), None);
        assert_eq!(history.learned_footprint_gib("other", "cargo test"), None);

        // The book survives a daemon restart beside the history log.
        drop(history);
        let reloaded = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(
            reloaded.learned_footprint_gib("fgdb", "cargo test"),
            Some(64.0)
        );
    }

    /// Many queued builds look their budgets up at the same time. A lookup in
    /// progress must not hold up the others (bd-27vpy).
    #[tokio::test]
    async fn disk_budget_lookups_do_not_wait_for_each_other() {
        let history = Arc::new(BuildHistory::new(10));
        let command = "cargo test --test busy";
        let endpoint = warm_test_endpoint().await;
        let identity = WorkerEndpointIdentity::from_config(&endpoint.config);
        let request = warm_test_request("engine", command);
        let budget = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        )
        .build_disk_budget_for_endpoint(&request, &endpoint)
        .unwrap();
        let active =
            warm_test_admit(&history, &endpoint, &request, budget, "running", 220.0).unwrap();
        let now = Utc::now().timestamp();
        {
            let mut book = history.footprints.write().unwrap();
            book.record(&footprint_key("engine", command), 40.0, now, true);
            let key = warm_footprint_key("engine", command, &identity);
            let observation = warm_test_observation(1, 40);
            book.record_pool(&key, &observation, now, true);
            book.record_pool(&key, &observation, now, true);
        }

        let in_progress = history.footprints.read().unwrap();
        let (sender, answers) = mpsc::channel();
        let other = Arc::clone(&history);
        let worker = active.worker_id.clone();
        std::thread::spawn(move || {
            let cold = other.learned_footprint_gib("engine", command);
            let _ = sender.send(("cold budget", cold == Some(40.0)));
            let warm = other.learned_warm_footprint("engine", command, &identity);
            let _ = sender.send(("warm budget", warm.is_some()));
            let report = other.footprint_snapshot("engine", Some(command));
            let _ = sender.send(("footprint report", report.learned_gib == Some(40.0)));
            let reserved = other.active_disk_reservations_for_worker(&worker, None);
            let _ = sender.send(("active reservations", reserved.len() == 1));
        });
        for expected in [
            "cold budget",
            "warm budget",
            "footprint report",
            "active reservations",
        ] {
            let answer = answers.recv_timeout(Duration::from_secs(10));
            assert_eq!(
                answer,
                Ok((expected, true)),
                "{expected} waited or was wrong"
            );
        }
        drop(in_progress);
    }

    #[tokio::test]
    async fn footprint_forget_persists_scoped_reset_without_releasing_live_reservations() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("history.jsonl");
        let history = Arc::new(BuildHistory::new(10).with_persistence(path.clone()));
        let command = "cargo test --test stale";
        let now = Utc::now().timestamp();
        {
            let mut book = history.footprints.write().unwrap();
            book.record(&footprint_key("engine", command), 81.0, now, false);
            book.record(&family_footprint_key("engine", command), 7.6, now, false);
            book.record(
                &serde_json::to_string(&(2_u8, "engine", command)).unwrap(),
                999.0,
                now,
                true,
            );
            book.record(
                &serde_json::to_string(&(3_u8, "engine", "family", "CargoTest", false)).unwrap(),
                999.0,
                now,
                false,
            );
            book.record(
                &footprint_key("engine", "cargo test --test other"),
                60.0,
                now,
                true,
            );
            book.record(&footprint_key("engine-copy", command), 90.0, now, true);
            book.persist(&footprint_path(&path)).unwrap();
        }
        let endpoint = warm_test_endpoint().await;
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        let request = warm_test_request("engine", command);
        let budget = selector
            .build_disk_budget_for_endpoint(&request, &endpoint)
            .unwrap();
        assert_eq!(budget.max_growth_bytes, 102 * GIB);
        let active = warm_test_admit(
            &history,
            &endpoint,
            &request,
            budget,
            "operator-active",
            220.0,
        )
        .unwrap();
        let queued = history
            .enqueue_build(
                "engine".into(),
                "cargo test --test waiting".into(),
                0,
                1,
                Some("operator-queued".into()),
            )
            .unwrap();
        let ownership_path = path.with_extension("ownership.json");
        let ownership = std::fs::read(&ownership_path).unwrap();
        {
            let mut book = history.footprints.write().unwrap();
            let key = warm_footprint_key(
                "engine",
                command,
                &WorkerEndpointIdentity::from_config(&endpoint.config),
            );
            let observation = warm_test_observation(1, 81);
            book.record_pool(&key, &observation, now, true);
            book.record_pool(&key, &observation, now, true);
            book.persist(&footprint_path(&path)).unwrap();
        }
        let before = history.footprint_snapshot("engine", Some(command));
        assert_eq!(before.cold_prior_gib, Some(12.0));
        assert_eq!(before.learned_gib, Some(81.0));
        assert_eq!(before.growth_budget_gib, Some(102));
        assert_eq!(before.records.len(), 5);
        assert_eq!(
            before
                .records
                .iter()
                .filter(|record| record.retired)
                .count(),
            2
        );
        let reset = history
            .forget_footprints("engine", Some(" cargo test --test stale "))
            .unwrap();
        assert_eq!(reset.command.as_deref(), Some(command));
        assert_eq!(reset.removed_entries, 3);
        assert_eq!(reset.removed_pools, 1);
        assert_eq!(reset.removed_samples, 3);
        assert!(reset.persisted);
        let after = history.footprint_snapshot("engine", Some(command));
        assert_eq!(
            after.records.len(),
            2,
            "current and retired shared family evidence remains"
        );
        assert_eq!(after.learned_gib, Some(12.0));
        assert_eq!(after.growth_budget_gib, Some(15));
        assert_eq!(
            history.learned_footprint_gib("engine", "cargo test --test other"),
            Some(60.0)
        );
        assert_eq!(
            std::fs::read(&ownership_path).unwrap(),
            ownership,
            "a scoped forget leaves durable ownership untouched"
        );

        // Loading is a daemon restart, and a restart rewrites ownership with
        // max(saved next_queue_id, the clock's queue epoch). Once a second
        // has passed since `history` was built the clock wins and the bytes
        // change, so the full forget is compared with what the restart left.
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        let restarted_ownership = std::fs::read(&ownership_path).unwrap();
        assert_eq!(
            restored.footprint_snapshot("engine", Some(command)).records,
            after.records
        );
        let full_reset = history.forget_footprints("engine", None).unwrap();
        assert_eq!(full_reset.removed_entries, 3);
        assert!(full_reset.persisted);
        let cold = history.footprint_snapshot("engine", Some(command));
        assert!(cold.records.is_empty());
        assert_eq!(cold.learned_gib, None);
        assert_eq!(cold.growth_budget_gib, Some(15));
        assert_eq!(
            history.learned_footprint_gib("engine-copy", command),
            Some(90.0)
        );
        assert_eq!(
            std::fs::read(&ownership_path).unwrap(),
            restarted_ownership,
            "a full forget leaves durable ownership untouched"
        );
        let retained = history.active_build(active.id).unwrap();
        assert_eq!(retained.disk_headroom_gib, active.disk_headroom_gib);
        assert_eq!(retained.disk_floor_gib, active.disk_floor_gib);
        assert_eq!(retained.disk_warm_policy, active.disk_warm_policy);
        assert_eq!(
            active_disk_reservation_gib(&retained),
            active_disk_reservation_gib(&active)
        );
        assert_eq!(
            history.queued_build(queued.id).unwrap().local_wrapper_id,
            queued.local_wrapper_id
        );
        let restarted = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(
            restarted
                .footprint_snapshot("engine", None)
                .records
                .is_empty()
        );
        assert_eq!(
            restarted.active_build(active.id).unwrap().disk_headroom_gib,
            102
        );
        assert!(restarted.queued_build(queued.id).is_some());
    }

    #[test]
    fn footprint_forget_failed_persistence_keeps_memory_and_disk_unchanged() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("history.jsonl");
        let book_path = footprint_path(&path);
        let history = BuildHistory::new(10).with_persistence(path);
        {
            let mut book = history.footprints.write().unwrap();
            book.record(
                &footprint_key("engine", "cargo test"),
                81.0,
                Utc::now().timestamp(),
                true,
            );
            book.persist(&book_path).unwrap();
        }
        let bytes = std::fs::read(&book_path).unwrap();
        let before = history.footprint_snapshot("engine", Some("cargo test"));
        let staged = book_path.with_extension(format!("tmp.{}", std::process::id()));
        std::fs::create_dir(&staged).unwrap();
        assert!(history.forget_footprints("engine", None).is_err());
        let after = history.footprint_snapshot("engine", Some("cargo test"));
        assert_eq!(after.records, before.records);
        assert_eq!(after.learned_gib, before.learned_gib);
        assert_eq!(std::fs::read(&book_path).unwrap(), bytes);
        assert_eq!(
            history.forget_footprints(" ", None).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        let missing = history.forget_footprints("absent", None).unwrap();
        assert_eq!(missing.removed_entries, 0);
        assert!(!missing.persisted);
        assert_eq!(std::fs::read(&book_path).unwrap(), bytes);
    }

    #[test]
    fn footprint_forget_noop_preserves_unreadable_books_and_reports_memory_only_reset() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("history.jsonl");
        let book_path = footprint_path(&path);
        std::fs::write(&book_path, b"unreadable retained evidence").unwrap();
        let history = BuildHistory::load_from_file(&path, 10).unwrap();
        let reset = history.forget_footprints("engine", None).unwrap();
        assert_eq!(reset.removed_entries, 0);
        assert!(!reset.persisted);
        assert_eq!(
            std::fs::read(&book_path).unwrap(),
            b"unreadable retained evidence"
        );
        let memory = BuildHistory::new(10);
        memory.footprints.write().unwrap().record(
            &footprint_key("engine", "cargo test"),
            81.0,
            Utc::now().timestamp(),
            true,
        );
        let reset = memory
            .forget_footprints("engine", Some("cargo test"))
            .unwrap();
        assert_eq!(reset.removed_entries, 1);
        assert!(!reset.persisted);
        let snapshot = memory.footprint_snapshot("engine", Some("cargo test"));
        assert!(!snapshot.persistence_enabled);
        assert_eq!(snapshot.growth_budget_gib, Some(15));
    }

    #[tokio::test]
    async fn footprint_scope_migration_keeps_old_attributed_growth_for_wide_jobs_only() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("history.jsonl");
        let history = Arc::new(BuildHistory::new(10).with_persistence(path.clone()));
        let narrow = warm_test_request("engine", "cargo test --test focused");
        let wide = warm_test_request("engine", "cargo test --workspace");
        let now = Utc::now().timestamp();
        let old = legacy_scoped_family_footprint_keys("engine", "cargo test");
        {
            let mut book = history.footprints.write().unwrap();
            // Raw whitespace could misclassify a quoted workspace flag as
            // narrow. Its genuine attributed high-water must survive for wide
            // work, while unrelated narrow commands return to their prior.
            book.record(&old[0], 81.0, now, false);
            book.record(&old[1], 40.0, now, false);
            book.record(
                &unscoped_family_footprint_key("engine", "cargo test"),
                50.0,
                now,
                false,
            );
            book.record(
                &family_footprint_key("engine", narrow.command.as_deref().unwrap()),
                7.6,
                now,
                false,
            );
            book.record(
                &family_footprint_key("engine", wide.command.as_deref().unwrap()),
                36.0,
                now,
                false,
            );
            book.persist(&footprint_path(&path)).unwrap();
        }
        let endpoint = warm_test_endpoint().await;
        let selector = crate::daemon_worker_selector(
            &rch_common::RchConfig::default(),
            Arc::clone(&history),
            None,
        );
        assert_eq!(
            selector
                .build_disk_budget_for_endpoint(&narrow, &endpoint)
                .unwrap()
                .max_growth_bytes,
            warm_test_cold_gib(&narrow).1 * GIB
        );
        assert_eq!(
            selector
                .build_disk_budget_for_endpoint(&wide, &endpoint)
                .unwrap()
                .max_growth_bytes,
            102 * GIB
        );
        {
            let mut book = history.footprints.write().unwrap();
            book.record(&old[1], 96.0, now, false);
            book.record(
                &footprint_key("engine", wide.command.as_deref().unwrap()),
                8.0,
                now,
                false,
            );
            book.persist(&footprint_path(&path)).unwrap();
        }
        assert_eq!(
            selector
                .build_disk_budget_for_endpoint(&wide, &endpoint)
                .unwrap()
                .max_growth_bytes,
            120 * GIB
        );
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(
            restored.learned_footprint_gib("engine", narrow.command.as_deref().unwrap()),
            Some(warm_test_cold_gib(&narrow).0)
        );
        assert_eq!(
            restored.learned_footprint_gib("engine", wide.command.as_deref().unwrap()),
            Some(96.0)
        );
        let book = restored.footprints.read().unwrap();
        assert_eq!(book.estimate_gib(&old[0], now), Some(81.0));
        assert_eq!(book.estimate_gib(&old[1], now), Some(96.0));
    }

    #[test]
    fn footprint_running_build_reserves_its_remaining_growth() {
        let history = BuildHistory::new(10);
        let first = disk_budget_admit(&history, "fgdb", "ovh-b", 0, 120.0).unwrap();
        history.observe_build_disk("ovh-b", 56, Instant::now());
        finish_owned(&history, &first, 0);

        let second = disk_budget_admit(&history, "fgdb", "ovh-b", 0, 100.0).unwrap();
        assert_eq!(history.pending_footprint_gib("ovh-b"), 64.0);
        history.observe_build_disk("ovh-b", 80, Instant::now());
        assert_eq!(history.pending_footprint_gib("ovh-b"), 44.0);
        history.observe_build_disk("ovh-b", 10, Instant::now());
        assert_eq!(history.pending_footprint_gib("ovh-b"), 0.0);
        assert_eq!(history.pending_footprint_gib("elsewhere"), 0.0);
        finish_owned(&history, &second, 0);
        // The larger observation is now the estimate.
        assert_eq!(
            history.learned_footprint_gib("fgdb", "cargo test"),
            Some(90.0)
        );
    }

    #[tokio::test]
    async fn prelaunch_refusal_survives_execute_heartbeat_duplicate_release_and_restart() {
        for refused in [false, true] {
            let directory = TempDir::new().unwrap();
            let path = directory.path().join("history.jsonl");
            let history = BuildHistory::new(10).with_persistence(path.clone());
            let state = disk_budget_admit(&history, "sources", "worker", 0, 100.0).unwrap();
            let wrapper = state.local_wrapper_id.as_deref().unwrap();
            history.record_test_remote_execution(&state);
            assert!(
                history
                    .active_build(state.id)
                    .unwrap()
                    .remote_command_started()
            );
            let release = |owner: &str, code, no_start| {
                history.complete_durable_with_disk_fault(
                    state.id,
                    "worker",
                    Some(owner),
                    disk_budget_completion(code),
                    None,
                    no_start,
                )
            };
            assert!(release("foreign", 120, true).is_err());
            assert!(release(wrapper, 0, true).is_err());
            assert!(history.active_build(state.id).is_some());
            assert!(release(wrapper, 120, refused).unwrap().is_some());
            assert!(release(wrapper, 120, !refused).unwrap().is_none());
            assert!(history.active_build(state.id).is_none());
            let restored = BuildHistory::load_from_file(&path, 10).unwrap();
            for source in [&history, &restored] {
                let (record, preparation) = source.terminal_operation(state.id, wrapper).unwrap();
                assert_eq!(record.exit_code, 120);
                assert_eq!(preparation, refused);
                assert!(source.terminal_operation(state.id, "foreign").is_none());
            }
        }
    }

    #[tokio::test]
    async fn preparation_receipts_do_not_train_build_history_or_disk_budgets() {
        for exit_code in [0, 101] {
            let directory = TempDir::new().unwrap();
            let path = directory.path().join("history.jsonl");
            let history = BuildHistory::new(10).with_persistence(path.clone());
            let state = disk_budget_admit(&history, "sources", "worker", 0, 100.0).unwrap();
            let wrapper = state.local_wrapper_id.as_deref().unwrap();
            assert!(!state.remote_command_started());
            history.observe_build_disk("worker", 20, Instant::now());
            let completion = || BuildCompletion {
                duration_ms: Some(250),
                bytes_transferred: Some(1024),
                // Neither a caller-supplied output observation nor filesystem
                // growth can turn preparation into a compiler measurement.
                disk_peak_output_bytes: Some(80 * rch_common::BuildDiskBudget::GIB),
                disk_observation: Some(cold_test_observation(80)),
                ..disk_budget_completion(exit_code)
            };
            assert!(
                history
                    .complete_durable(state.id, "worker", Some("different-owner"), completion())
                    .is_err()
            );
            assert!(history.active_build(state.id).is_some());
            history
                .complete_durable(state.id, "worker", Some(wrapper), completion())
                .unwrap()
                .unwrap();
            assert!(history.active_build(state.id).is_none());
            assert_eq!(history.learned_footprint_gib("sources", "cargo test"), None);
            assert_eq!(history.stats().success_count, 0);
            assert_eq!(history.saved_time_stats().builds_counted, 0);
            assert_eq!(history.recent(10).len(), usize::from(exit_code != 0));
            assert_eq!(
                history.terminal_build(state.id, wrapper).unwrap().exit_code,
                exit_code
            );
            assert!(
                history
                    .complete_durable(state.id, "worker", Some(wrapper), completion())
                    .unwrap()
                    .is_none(),
                "the exact completed preparation is acknowledged without a second release"
            );

            let restored = BuildHistory::load_from_file(&path, 10).unwrap();
            assert_eq!(
                restored.learned_footprint_gib("sources", "cargo test"),
                None
            );
            assert_eq!(restored.stats().success_count, 0);
            assert_eq!(restored.saved_time_stats().builds_counted, 0);
            assert_eq!(restored.recent(10).len(), usize::from(exit_code != 0));
            assert_eq!(
                restored
                    .terminal_build(state.id, wrapper)
                    .unwrap()
                    .exit_code,
                exit_code,
                "restart preserves the operation receipt separately from compiler success"
            );
        }
    }

    #[test]
    fn footprint_is_not_learned_from_shared_cancelled_or_unprobed_builds() {
        let history = BuildHistory::new(10);

        // Two of this daemon's builds overlapped on one worker: neither can
        // claim the drop, including the one that finishes after the other.
        let a = disk_budget_admit(&history, "a", "w", 0, 200.0).unwrap();
        let b = disk_budget_admit(&history, "b", "w", 0, 200.0).unwrap();
        history.observe_build_disk("w", 100, Instant::now());
        finish_owned(&history, &a, 0);
        history.observe_build_disk("w", 90, Instant::now());
        finish_owned(&history, &b, 0);
        assert_eq!(history.learned_footprint_gib("a", "cargo test"), None);
        assert_eq!(history.learned_footprint_gib("b", "cargo test"), None);

        // Cancelled builds stopped early.
        let cancelled = disk_budget_admit(&history, "c", "w", 0, 200.0).unwrap();
        history.observe_build_disk("w", 100, Instant::now());
        finish_owned(&history, &cancelled, 130);
        assert_eq!(history.learned_footprint_gib("c", "cargo test"), None);

        // No probe arrived during the build.
        let unprobed = disk_budget_admit(&history, "d", "w", 0, 200.0).unwrap();
        finish_owned(&history, &unprobed, 0);
        assert_eq!(history.learned_footprint_gib("d", "cargo test"), None);

        // A stale admission sample cannot be a starting point.
        let stale = disk_budget_admit_snapshot(
            &history,
            "e",
            "w",
            DiskHeadroomAdmission {
                requested_gib: 0,
                floor_gib: 0,
                warm_policy: None,
                capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                    "w",
                    200.0,
                    Duration::from_secs(3600),
                )),
            },
        )
        .unwrap();
        assert_eq!(stale.disk_free_start_gib, None);
        history.observe_build_disk("w", 100, Instant::now());
        finish_owned(&history, &stale, 0);
        assert_eq!(history.learned_footprint_gib("e", "cargo test"), None);
    }

    #[test]
    fn total_only_or_invalid_receipts_cannot_repopulate_attributed_footprints() {
        let history = BuildHistory::new(20);
        let valid = cold_test_observation(80);
        let invalid_version = rch_common::BuildDiskObservation {
            version: rch_common::BuildDiskObservation::VERSION + 1,
            ..valid
        };
        let invalid_baseline = rch_common::BuildDiskObservation {
            baseline_output_bytes: 81 * rch_common::BuildDiskBudget::GIB,
            ..valid
        };
        let invalid_pool = rch_common::BuildDiskObservation {
            final_pool: rch_common::BuildDiskPool {
                identity: [9; 32],
                ..valid.final_pool
            },
            ..valid
        };
        for (project, observation) in [
            ("total-only", None),
            ("invalid-version", Some(invalid_version)),
            ("invalid-baseline", Some(invalid_baseline)),
            ("invalid-pool", Some(invalid_pool)),
        ] {
            let state = disk_budget_admit(&history, project, "w", 0, 200.0).unwrap();
            warm_test_complete(&history, &state, 80, observation, 0);
            assert_eq!(
                history.learned_footprint_gib(project, "cargo test"),
                None,
                "{project} must fall back to the cold prior"
            );
            assert_eq!(
                history.footprints.write().unwrap().estimate_gib(
                    &family_footprint_key(project, "cargo test"),
                    Utc::now().timestamp()
                ),
                None,
                "unattributed totals must not poison related commands either"
            );
        }
    }

    #[test]
    fn attributed_empty_baseline_is_required_to_lower_cold_build_estimates() {
        let history = BuildHistory::new(20);
        let measured = |state: &ActiveBuildState, gib: u64, exit_code| {
            record_test_execution(&history, state);
            history
                .complete_durable(
                    state.id,
                    &state.worker_id,
                    state.local_wrapper_id.as_deref(),
                    BuildCompletion {
                        disk_peak_output_bytes: Some(gib * rch_common::BuildDiskBudget::GIB),
                        disk_observation: Some(cold_test_observation(gib)),
                        ..disk_budget_completion(exit_code)
                    },
                )
                .unwrap()
                .unwrap();
        };
        let df_only = disk_budget_admit(&history, "df-only", "w", 0, 100.0).unwrap();
        history.observe_build_disk("w", 98, Instant::now());
        finish_owned(&history, &df_only, 0);
        assert_eq!(
            history.learned_footprint_gib("df-only", "cargo test"),
            cold_build_footprint_gib("cargo test")
        );

        let first = disk_budget_admit(
            &history,
            "numpy::clean-overlay::0123456789abcdef",
            "w",
            0,
            100.0,
        )
        .unwrap();
        // External cleanup hid most of the 21 GiB pool from the df delta.
        history.observe_build_disk("w", 98, Instant::now());
        measured(&first, 21, 0);
        let warm = disk_budget_admit(
            &history,
            "numpy::clean-overlay::fedcba9876543210",
            "w",
            0,
            100.0,
        )
        .unwrap();
        measured(&warm, 2, 0);
        assert_eq!(
            history.learned_footprint_gib("numpy", "cargo test"),
            Some(21.0)
        );
        assert_eq!(
            history.learned_footprint_gib("numpy", "cargo test --workspace"),
            None,
            "narrow executions cannot establish the wide family's footprint"
        );
        assert_eq!(history.learned_footprint_gib("other", "cargo test"), None);

        let small = disk_budget_admit(&history, "small", "shared", 0, 100.0).unwrap();
        let neighbour = disk_budget_admit(&history, "neighbour", "shared", 0, 100.0).unwrap();
        history.observe_build_disk("shared", 70, Instant::now());
        measured(&small, 2, 0);
        finish_owned(&history, &neighbour, 0);
        // The shared 30 GiB decline is not charged to either job: the small
        // job learns only its own 2 GiB output. With a neighbour writing to
        // the same filesystem that output is a lower bound, not complete cold
        // evidence, so the cold prior still governs its admission.
        let small_exact = footprint_key("small", "cargo test");
        assert_eq!(
            history
                .footprints
                .read()
                .unwrap()
                .estimate_gib(&small_exact, Utc::now().timestamp()),
            Some(2.0)
        );
        assert_eq!(
            history.learned_footprint_gib("small", "cargo test"),
            cold_build_footprint_gib("cargo test")
        );
        assert_eq!(
            history.learned_footprint_gib("neighbour", "cargo test"),
            None
        );
        let failed = disk_budget_admit(&history, "failed", "w", 0, 100.0).unwrap();
        measured(&failed, 2, 101);
        assert_eq!(
            history.learned_footprint_gib("failed", "cargo test"),
            cold_build_footprint_gib("cargo test")
        );
        let zero = disk_budget_admit(&history, "zero", "w", 0, 100.0).unwrap();
        measured(&zero, 0, 0);
        assert_eq!(history.learned_footprint_gib("zero", "cargo test"), None);

        history.footprints.write().unwrap().record(
            &legacy_footprint_key("legacy", "cargo test"),
            2.0,
            Utc::now().timestamp(),
            false,
        );
        assert_eq!(
            history.learned_footprint_gib("legacy", "cargo test"),
            cold_build_footprint_gib("cargo test")
        );
    }

    #[test]
    fn output_measurement_requires_the_owner_and_first_terminal_completion() {
        let history = BuildHistory::new(10);
        let state = disk_budget_admit(&history, "numpy", "w", 0, 100.0).unwrap();
        record_test_execution(&history, &state);
        let completion = |gib| BuildCompletion {
            disk_peak_output_bytes: Some(gib * rch_common::BuildDiskBudget::GIB),
            disk_observation: Some(cold_test_observation(gib)),
            ..disk_budget_completion(0)
        };
        assert!(
            history
                .complete_durable(state.id, "w", Some("forged"), completion(1))
                .is_err()
        );
        assert_eq!(history.learned_footprint_gib("numpy", "cargo test"), None);
        assert!(
            history
                .complete_durable(
                    state.id,
                    "w",
                    state.local_wrapper_id.as_deref(),
                    completion(21),
                )
                .unwrap()
                .is_some()
        );
        assert!(
            history
                .complete_durable(
                    state.id,
                    "w",
                    state.local_wrapper_id.as_deref(),
                    completion(1),
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(
            history.learned_footprint_gib("numpy", "cargo test"),
            Some(21.0)
        );
    }

    #[tokio::test]
    async fn automatic_disk_reservation_charges_floor_once_and_survives_restart() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let sample = || DiskHeadroomAdmission {
            requested_gib: 4,
            floor_gib: 13,
            warm_policy: None,
            capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                "hz3",
                33.0,
                Duration::ZERO,
            )),
        };
        let first = disk_budget_admit_snapshot(&history, "p0", "hz3", sample()).unwrap();
        // A lost reply cannot create a second reservation for the same owner,
        // even though four more independent small builds still fit.
        assert!(disk_budget_admit_snapshot(&history, "p0", "hz3", sample()).is_none());
        for index in 1..5 {
            assert!(
                disk_budget_admit_snapshot(&history, &format!("p{index}"), "hz3", sample(),)
                    .is_some()
            );
        }
        assert_eq!(history.reserved_disk_headroom_gib("hz3"), 20);
        assert!(disk_budget_admit_snapshot(&history, "overflow", "hz3", sample()).is_none());
        history.observe_build_disk("hz3", 25, Instant::now());
        assert_eq!(
            history.reserved_disk_headroom_gib("hz3"),
            20,
            "observed growth does not release reservations"
        );
        drop(history);

        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(restored.reserved_disk_headroom_gib("hz3"), 20);
        assert!(
            restored
                .active_builds()
                .iter()
                .all(|state| state.disk_floor_gib == 13)
        );
        let mut lowered_floor = sample();
        lowered_floor.floor_gib = 0;
        assert!(
            disk_budget_admit_snapshot(&restored, "lower-floor", "hz3", lowered_floor,).is_none(),
            "new configuration cannot erase active jobs' reserve floor"
        );
        let old = sample();
        assert!(
            restored
                .complete_durable(first.id, "hz3", Some("forged"), disk_budget_completion(130),)
                .is_err()
        );
        assert!(restored.disk_budget_completed_at.lock().unwrap().is_empty());
        finish_owned(&restored, &first, 130);
        assert_eq!(restored.reserved_disk_headroom_gib("hz3"), 16);
        assert_eq!(
            restored.check_disk_headroom("hz3", &old),
            Err(DiskHeadroomRejection::Stale)
        );
        assert!(disk_budget_admit_snapshot(&restored, "replacement", "hz3", sample()).is_some());
    }

    #[tokio::test]
    async fn recovered_legacy_job_reserves_cold_growth_until_owned_completion_and_new_probe() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let legacy = disk_budget_admit(&history, "old", "w", 0, 100.0).unwrap();
        drop(history);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(restored.active_build(legacy.id).unwrap().recovered);
        assert_eq!(restored.reserved_disk_headroom_gib("w"), 15);
        // One GiB short of the recovered job's 15, this job's 4 and the floor.
        let sample = || DiskHeadroomAdmission {
            requested_gib: 4,
            floor_gib: 10,
            warm_policy: None,
            capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                "w",
                28.0,
                Duration::ZERO,
            )),
        };
        let old = sample();
        assert!(disk_budget_admit_snapshot(&restored, "new", "w", old.clone()).is_none());
        finish_owned(&restored, &legacy, 0);
        assert_eq!(restored.reserved_disk_headroom_gib("w"), 0);
        assert_eq!(
            restored.check_disk_headroom("w", &old),
            Err(DiskHeadroomRejection::Stale)
        );
        assert!(disk_budget_admit_snapshot(&restored, "new", "w", sample()).is_some());
    }

    /// A build for "worker", whose ledger held `held` GiB of its 60 free GiB
    /// at `observed_at`.
    fn ledger_request(
        observed_at: Instant,
        requested_gib: u32,
        held: u64,
    ) -> DiskHeadroomAdmission {
        use crate::disk_pressure::DiskCapacityObservation;
        use rch_common::types::BuildDiskReservation;
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;

        DiskHeadroomAdmission {
            requested_gib,
            floor_gib: 10,
            warm_policy: None,
            capacity: DiskCapacityObservation::from_capabilities(
                "worker".into(),
                &rch_common::WorkerCapabilities {
                    build_disk_free_gb: Some(60.0),
                    build_disk_total_gb: Some(100.0),
                    build_disk_reservations_v1: vec![BuildDiskReservation {
                        free_bytes: 60 * GIB,
                        reserved_bytes: held * GIB,
                        floor_bytes: 10 * GIB,
                        written_bytes: 0,
                    }],
                    ..Default::default()
                },
                1,
                std::sync::Arc::new(AtomicU64::new(1)),
                1,
                std::sync::Arc::new(AtomicU64::new(1)),
                observed_at,
            ),
        }
    }

    #[tokio::test]
    async fn disk_reservations_cover_uploads_and_new_owners_without_recharging_executing_jobs() {
        let history = BuildHistory::new(10);
        let request = ledger_request;
        // Only other dispatchers own space. Raw df would allow this request.
        let busy = request(Instant::now(), 20, 31);
        assert!(matches!(
            history.disk_headroom_availability("worker", &busy),
            DiskHeadroomAvailability::Reserved(_)
        ));
        assert!(disk_budget_admit_snapshot(&history, "first", "worker", busy).is_none());
        let owner = disk_budget_admit(&history, "syncing", "worker", 8, 60.0).unwrap();
        let in_flight = request(Instant::now(), 20, 30);
        assert!(history.check_disk_headroom("worker", &in_flight).is_err());
        history.record_test_remote_execution(&owner);
        let launch = history
            .active_build(owner.id)
            .unwrap()
            .disk_launch_reported_at
            .unwrap();
        for disk in [in_flight, request(launch, 20, 30)] {
            assert_eq!(
                history.check_disk_headroom("worker", &disk),
                Err(DiskHeadroomRejection::Insufficient {
                    free_gib: 60,
                    required_gib: 68
                })
            );
        }
        // A newer probe may include this owner. There is room for exactly
        // one new 20 GiB job, even if a second selection races on that probe.
        let fresh = request(Instant::now(), 20, 30);
        let second =
            disk_budget_admit_snapshot(&history, "second", "worker", fresh.clone()).unwrap();
        assert_eq!(second.disk_free_start_gib, Some(60));
        let mut tiny = fresh.clone();
        tiny.requested_gib = 1;
        history.record_test_remote_execution(&second);
        assert!(disk_budget_admit_snapshot(&history, "third", "worker", tiny.clone()).is_none());
        finish_owned(&history, &second, 0);
        assert_eq!(
            history.check_disk_headroom("worker", &tiny),
            Err(DiskHeadroomRejection::Stale)
        );
        assert!(
            history
                .check_disk_headroom("worker", &request(Instant::now(), 1, 30))
                .is_ok()
        );
    }

    /// bd-q7cdr: a Cargo build needs its whole budget on the cache's own drive
    /// too. It may wait for room that other builds hold there, but not for a
    /// drive that is full of something else.
    #[tokio::test]
    async fn a_cargo_build_waits_only_for_room_that_builds_hold_on_the_cache_drive() {
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;
        let history = BuildHistory::new(10);
        let request = |command: Option<&str>, free: u64, held: u64| {
            let sample = DiskCapacityObservation::from_capabilities(
                "worker".into(),
                &rch_common::WorkerCapabilities {
                    build_disk_free_gb: Some(400.0),
                    build_disk_total_gb: Some(1000.0),
                    cargo_cache_disk_v1: Some(rch_common::types::BuildDiskReservation {
                        free_bytes: free * GIB,
                        reserved_bytes: held * GIB,
                        floor_bytes: 0,
                        written_bytes: 0,
                    }),
                    ..Default::default()
                },
                1,
                Arc::new(AtomicU64::new(1)),
                1,
                Arc::new(AtomicU64::new(1)),
                Instant::now(),
            );
            DiskHeadroomAdmission {
                requested_gib: 20,
                floor_gib: 10,
                warm_policy: None,
                capacity: sample.map(|sample| sample.for_command(command)),
            }
        };
        let judge = |command, free, held| {
            history.disk_headroom_availability("worker", &request(command, free, held))
        };
        let filled_by_others = |command, free, held| {
            history.disk_filled_by_others("worker", &request(command, free, held))
        };
        let short = |free_gib, required_gib| DiskHeadroomRejection::CargoCacheFull {
            free_gib,
            required_gib,
        };
        for command in [Some("cargo test"), None] {
            for (free, held, expected) in [
                (30, 0, DiskHeadroomAvailability::Available),
                (29, 0, DiskHeadroomAvailability::Unavailable(short(29, 30))),
                (60, 30, DiskHeadroomAvailability::Available),
                (60, 31, DiskHeadroomAvailability::Reserved(short(60, 61))),
                (29, 5, DiskHeadroomAvailability::Unavailable(short(29, 35))),
            ] {
                assert_eq!(
                    judge(command, free, held),
                    expected,
                    "{command:?}, {free} GiB free, {held} held"
                );
                assert_eq!(
                    filled_by_others(command, free, held),
                    expected != DiskHeadroomAvailability::Available,
                    "{command:?}, {free} GiB free, {held} held by others"
                );
            }
        }
        for (free, held) in [(0, 0), (60, 60)] {
            assert_eq!(
                judge(Some("bun test"), free, held),
                DiskHeadroomAvailability::Available
            );
            assert!(!filled_by_others(Some("bun test"), free, held));
        }
        // 8 of the held GiB belong to a build of this daemon, which will end.
        disk_budget_admit(&history, "own", "worker", 8, 60.0).unwrap();
        assert!(!filled_by_others(Some("cargo test"), 60, 38));
        assert!(filled_by_others(Some("cargo test"), 60, 39));
    }

    /// A worker whose staging root is on a share: the free GiB of its projects
    /// disk and of the share, each with what the ledger holds there. Older
    /// workers do not tell the two apart.
    fn two_disk_sample(
        projects: (u64, u64),
        share: (u64, u64),
        told_apart: bool,
    ) -> DiskCapacityObservation {
        use rch_common::types::{BuildDiskReservation, SeparateStagingDisk, StagingDiskProbe};
        const GIB: u64 = rch_common::BuildDiskBudget::GIB;

        let rows = [share, projects]
            .into_iter()
            .filter(|(_, held)| *held > 0)
            .map(|(free, held)| BuildDiskReservation {
                free_bytes: free * GIB,
                reserved_bytes: held * GIB,
                floor_bytes: 10 * GIB,
                written_bytes: 0,
            })
            .collect();
        DiskCapacityObservation::from_capabilities(
            "mini".into(),
            &rch_common::WorkerCapabilities {
                build_disk_free_gb: Some(projects.0 as f64),
                build_disk_total_gb: Some(2000.0),
                staging_disk: Some(StagingDiskProbe {
                    root: "/mnt/share/rch".into(),
                    free_gb: Some(share.0 as f64),
                    total_gb: Some(5000.0),
                }),
                separate_staging_disk_v1: told_apart.then_some(SeparateStagingDisk {
                    reservation_row: (share.1 > 0).then_some(0),
                }),
                build_disk_reservations_v1: rows,
                ..Default::default()
            },
            1,
            Arc::new(AtomicU64::new(1)),
            1,
            Arc::new(AtomicU64::new(1)),
            Instant::now(),
        )
        .unwrap()
    }

    /// bd-m4cd8: a build under the staging share and one in the project mirror
    /// of the same worker were both held to the smaller disk, and to the sum of
    /// what all builds there had reserved.
    #[tokio::test]
    async fn builds_take_room_only_on_the_disk_they_write_to() {
        let worker = crate::workers::WorkerState::new(rch_common::WorkerConfig {
            id: WorkerId::new("mini"),
            remote_base: Some("/mnt/share/rch".into()),
            ..Default::default()
        });
        let endpoint = worker.endpoint_snapshot().await;
        let admit = |history: &BuildHistory,
                     root: Option<&str>,
                     requested_gib: u32,
                     sample: &DiskCapacityObservation| {
            let owner = format!("{root:?}-{requested_gib}");
            let admission = history
                .try_start_active_build_in_lanes(
                    owner.clone(),
                    "mini".into(),
                    "cargo test".into(),
                    0,
                    Some(owner),
                    1,
                    BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission {
                        requested_gib,
                        floor_gib: 10,
                        capacity: Some(sample.clone()),
                        warm_policy: None,
                    },
                    Some(endpoint.clone()),
                    root.map(|root| rch_common::SourceTopology {
                        canonical_root: root.into(),
                        alias_root: root.into(),
                    }),
                    1,
                )
                .unwrap();
            match admission {
                ActiveBuildAdmission::Admitted(state) => Some(*state),
                ActiveBuildAdmission::DiskHeadroomRejected(_) => None,
                other => panic!("neither admitted nor short of disk: {other:?}"),
            }
        };
        let (mirror, share) = (Some("/data/projects"), Some("/mnt/share/rch"));

        // Each build leaves the other's disk alone, and only that one.
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let sample = || two_disk_sample((40, 0), (100, 0), true);
        let isolated = admit(&history, share, 50, &sample()).expect("the share has room");
        let mirrored = admit(&history, mirror, 25, &sample()).expect("the projects disk has room");
        assert_eq!(isolated.disk_free_start_gib, Some(100));
        assert_eq!(mirrored.disk_free_start_gib, Some(40));
        let full = |history: &BuildHistory| {
            admit(history, share, 41, &sample()).is_none()
                && admit(history, mirror, 6, &sample()).is_none()
        };
        assert!(full(&history));
        // A refusal says what others hold on the refused build's disk.
        let held_by_others = |disk, free_gib| {
            let refused = RefusedDiskPlacement {
                growth_gib: 10,
                floor_gib: 10,
                disk,
                placed_at: Instant::now(),
            };
            history.unseen_disk_reservation_gib("mini", free_gib, &refused)
        };
        assert_eq!(held_by_others(Some(BuildDisk::Staging), 100), 31);
        assert_eq!(held_by_others(Some(BuildDisk::Projects), 50), 6);
        assert_eq!(held_by_others(None, 100), 6);

        // Growth is read from the figure that the build started with, also when
        // a report does not tell the disks apart. A share shows no growth.
        let lowest = |id| history.active_build(id).unwrap().disk_free_min_gib;
        for (projects_gib, share_gib, told_apart) in [(30, 60, true), (35, 20, false)] {
            history.observe_build_sample(
                "mini",
                &two_disk_sample((projects_gib, 0), (share_gib, 0), told_apart),
            );
            assert_eq!(lowest(mirrored.id), Some(30));
            assert_eq!(lowest(isolated.id), None);
        }

        // A restarted daemon still knows where its builds write.
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(
            restored.active_build(mirrored.id).unwrap().disk_measured,
            Some(BuildDisk::Projects)
        );
        assert!(full(&restored));
        assert!(admit(&restored, share, 40, &sample()).is_some());
        assert!(admit(&restored, mirror, 5, &sample()).is_some());

        // A build of unknown whereabouts needs room on both, and takes it.
        let history = BuildHistory::new(10);
        assert!(admit(&history, None, 31, &sample()).is_none());
        let unknown = admit(&history, None, 25, &sample()).unwrap();
        assert_eq!(unknown.disk_free_start_gib, Some(40));
        assert!(admit(&history, share, 66, &sample()).is_none());
        assert!(admit(&history, mirror, 6, &sample()).is_none());
        assert!(admit(&history, share, 65, &sample()).is_some());

        // One pool of free space, or a worker that does not say: as before.
        let history = BuildHistory::new(10);
        let sample = || two_disk_sample((40, 0), (100, 0), false);
        assert!(admit(&history, share, 31, &sample()).is_none());
        let isolated = admit(&history, share, 25, &sample()).unwrap();
        assert_eq!(isolated.disk_free_start_gib, Some(40));
        assert!(admit(&history, mirror, 6, &sample()).is_none());
        history.observe_build_sample("mini", &two_disk_sample((35, 0), (20, 0), true));
        assert_eq!(
            history.active_build(isolated.id).unwrap().disk_free_min_gib,
            Some(20)
        );

        // Other dispatchers' builds count on their own disk too.
        let history = BuildHistory::new(10);
        let sample = |told_apart| two_disk_sample((40, 10), (100, 45), told_apart);
        assert!(admit(&history, share, 46, &sample(true)).is_none());
        assert!(admit(&history, mirror, 21, &sample(true)).is_none());
        assert!(admit(&history, share, 21, &sample(false)).is_none());
        assert!(admit(&history, share, 45, &sample(true)).is_some());
        assert!(admit(&history, mirror, 20, &sample(true)).is_some());

        // A queue hold asks what others alone leave free there (bd-8oubc).
        // Only this daemon's builds on the same disk come off its ledger.
        let left_by_others = |history: &BuildHistory, disk, told_apart| {
            (0..100).rev().find(|&requested_gib| {
                let request = DiskHeadroomAdmission {
                    requested_gib,
                    floor_gib: 10,
                    capacity: Some(sample(told_apart).on(disk)),
                    warm_policy: None,
                };
                !history.disk_filled_by_others("mini", &request)
            })
        };
        let (on_share, in_mirror) = (Some(BuildDisk::Staging), Some(BuildDisk::Projects));
        let history = BuildHistory::new(10);
        assert_eq!(left_by_others(&history, on_share, true), Some(45));
        assert_eq!(left_by_others(&history, in_mirror, true), Some(20));
        assert_eq!(left_by_others(&history, None, true), Some(20));
        assert_eq!(left_by_others(&history, on_share, false), Some(20));
        assert!(admit(&history, share, 5, &sample(true)).is_some());
        assert_eq!(left_by_others(&history, on_share, true), Some(50));
        assert_eq!(left_by_others(&history, in_mirror, true), Some(20));
        assert_eq!(left_by_others(&history, None, true), Some(25));
        assert_eq!(left_by_others(&history, on_share, false), Some(25));
    }

    /// bd-8oubc: 20 GiB fit beside 30 of others' on the 60 free GiB, of which
    /// 10 are protected.
    #[tokio::test]
    async fn only_what_other_dispatchers_reserve_cannot_be_drained() {
        let history = BuildHistory::new(10);
        let held = |gib| ledger_request(Instant::now(), 20, gib);
        let filled = |disk: &DiskHeadroomAdmission| history.disk_filled_by_others("worker", disk);
        assert!(!filled(&held(30)));
        assert!(filled(&held(31)));

        // The ledger can have the 8 GiB of an uploading build already.
        let owner = disk_budget_admit(&history, "own", "worker", 8, 60.0).unwrap();
        assert!(history.check_disk_headroom("worker", &held(30)).is_err());
        assert!(!filled(&held(38)));
        assert!(filled(&held(39)));

        // It has them for certain once the build runs.
        history.record_test_remote_execution(&owner);
        assert!(history.check_disk_headroom("worker", &held(38)).is_err());
        assert!(!filled(&held(38)));
        let too_full = held(39);
        assert!(filled(&too_full));

        // This sample still has the build that has ended, so it cannot tell.
        finish_owned(&history, &owner, 0);
        assert!(!filled(&too_full));
        assert!(filled(&held(31)));
    }

    /// bd-xehux.3: while a worker holds an uploading build's room, that room is
    /// in its ledger and must not count a second time.
    #[tokio::test]
    async fn room_held_during_an_upload_counts_once() {
        let policy = rch_common::BuildDiskWarmPolicy {
            cold_growth_bytes: 9 * rch_common::BuildDiskBudget::GIB,
            pools: Default::default(),
        };
        for warm_policy in [None, Some(policy)] {
            let history = BuildHistory::new(10);
            let owner = disk_budget_admit(&history, "syncing", "worker", 8, 60.0).unwrap();
            history
                .active
                .write()
                .unwrap()
                .get_mut(&owner.id)
                .unwrap()
                .disk_warm_policy = warm_policy;
            let beat = |phase, room_held| {
                history
                    .record_build_heartbeat(BuildHeartbeatRequest {
                        build_id: owner.id,
                        worker_id: WorkerId::new("worker"),
                        hook_pid: None,
                        local_wrapper_id: owner.local_wrapper_id.clone(),
                        remote_pgid_file: None,
                        room_held,
                        phase,
                        detail: None,
                        progress_counter: None,
                        progress_percent: None,
                    })
                    .unwrap();
            };
            // The ledger holds 30 GiB: this fits only if the 8 are among them.
            let fits = |sampled_at| {
                history
                    .check_disk_headroom("worker", &ledger_request(sampled_at, 20, 30))
                    .is_ok()
            };
            // Its upload reserves a warm budget later, so that still counts.
            let covered = warm_policy.is_none();

            assert!(!fits(Instant::now()));
            assert_eq!(history.running_slots("worker"), 0);
            let before = Instant::now();
            beat(BuildHeartbeatPhase::SyncUp, true);
            assert_eq!(history.running_slots("worker"), owner.slots);
            assert!(!fits(before), "that probe cannot have seen the hold");
            assert_eq!(fits(Instant::now()), covered);

            beat(BuildHeartbeatPhase::SyncUp, false);
            assert_eq!(history.running_slots("worker"), 0);
            assert!(!fits(Instant::now()), "a lost hold covers nothing");

            // The worker lets go of a build that has gone silent.
            beat(BuildHeartbeatPhase::SyncUp, true);
            history
                .active
                .write()
                .unwrap()
                .get_mut(&owner.id)
                .unwrap()
                .recovered_heartbeat_age_floor =
                rch_common::timing::scale_duration(rch_common::BuildDiskBudget::HOLD_SILENCE);
            assert_eq!(history.running_slots("worker"), 0);
            assert!(!fits(Instant::now()));

            beat(BuildHeartbeatPhase::SyncUp, true);
            let during = Instant::now();
            beat(BuildHeartbeatPhase::Execute, true);
            beat(BuildHeartbeatPhase::Execute, false);
            assert_eq!(fits(during), covered, "the launch takes the hold over");
            assert!(fits(Instant::now()));
            assert_eq!(history.running_slots("worker"), owner.slots);
        }
    }

    #[tokio::test]
    async fn disk_contention_classification_never_relaxes_owned_admission() {
        let history = BuildHistory::new(10);
        let request = |worker, free, age| DiskHeadroomAdmission {
            requested_gib: 64,
            floor_gib: 10,
            warm_policy: None,
            capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                worker, free, age,
            )),
        };
        let original = request("worker", 100.0, Duration::ZERO);
        let owner =
            disk_budget_admit_snapshot(&history, "owner", "worker", original.clone()).unwrap();
        assert!(matches!(
            history.disk_headroom_availability("worker", &original),
            DiskHeadroomAvailability::Reserved(_)
        ));
        assert!(
            disk_budget_admit_snapshot(&history, "waiter", "worker", original.clone()).is_none()
        );
        assert_eq!(history.reserved_disk_headroom_gib("worker"), 64);

        for (disk, expected) in [
            (
                request("worker", 51.0, Duration::ZERO),
                DiskHeadroomRejection::Insufficient {
                    free_gib: 51,
                    required_gib: 138,
                },
            ),
            (
                // Expired, and too small for this request even by itself.
                request("worker", 51.0, Duration::from_secs(91)),
                DiskHeadroomRejection::Stale,
            ),
            (
                request("wrong-worker", 100.0, Duration::ZERO),
                DiskHeadroomRejection::Unknown,
            ),
            (
                DiskHeadroomAdmission {
                    capacity: None,
                    ..original.clone()
                },
                DiskHeadroomRejection::Unknown,
            ),
        ] {
            assert_eq!(
                history.disk_headroom_availability("worker", &disk),
                DiskHeadroomAvailability::Unavailable(expected)
            );
        }

        // An expired sample that last fit this request by itself lets only an
        // existing waiter keep waiting for the next probe (bd-cdlw9). It funds
        // no admission, with or without a competing owner.
        let expired = request("worker", 100.0, Duration::from_secs(91));
        let late_probe = history.disk_headroom_availability("worker", &expired);
        assert_eq!(
            late_probe,
            DiskHeadroomAvailability::AwaitingProbe(DiskHeadroomRejection::Stale)
        );
        assert!(late_probe.can_wait(true));
        assert!(!late_probe.can_wait(false));
        assert_eq!(
            history.check_disk_headroom("worker", &expired),
            Err(DiskHeadroomRejection::Stale)
        );
        assert!(
            disk_budget_admit_snapshot(&history, "waiter", "worker", expired.clone()).is_none()
        );

        // Cancellation/failure releases the owner's reservation, never its
        // retained bytes. An existing waiter bridges only the fresh-probe gap.
        finish_owned(&history, &owner, 130);
        let awaiting = history.disk_headroom_availability("worker", &original);
        assert_eq!(
            awaiting,
            DiskHeadroomAvailability::AwaitingProbe(DiskHeadroomRejection::Stale)
        );
        assert!(awaiting.can_wait(true));
        assert!(!awaiting.can_wait(false));
        assert_eq!(
            history.check_disk_headroom("worker", &original),
            Err(DiskHeadroomRejection::Stale)
        );
        assert!(disk_budget_admit_snapshot(&history, "waiter", "worker", original).is_none());
        assert_eq!(
            history.disk_headroom_availability("worker", &expired),
            DiskHeadroomAvailability::AwaitingProbe(DiskHeadroomRejection::Stale)
        );
        assert!(disk_budget_admit_snapshot(&history, "waiter", "worker", expired).is_none());
        let retained = request("worker", 20.0, Duration::ZERO);
        assert!(matches!(
            history.disk_headroom_availability("worker", &retained),
            DiskHeadroomAvailability::Unavailable(DiskHeadroomRejection::Insufficient { .. })
        ));
        let fresh = request("worker", 100.0, Duration::ZERO);
        assert_eq!(
            history.disk_headroom_availability("worker", &fresh),
            DiskHeadroomAvailability::Available
        );
        assert!(disk_budget_admit_snapshot(&history, "waiter", "worker", fresh).is_some());
        assert_eq!(history.reserved_disk_headroom_gib("worker"), 64);
    }

    /// Superseded evidence never funds admission. An endpoint change also
    /// requires a connection probe, which takes the worker out of selection,
    /// so a superseded sample still in play describes the same endpoint: an
    /// existing waiter may wait on it for the next probe if it last fit the
    /// request by itself (bd-cdlw9), and is refused if it did not.
    #[tokio::test]
    async fn disk_contention_probe_wait_never_admits_superseded_endpoint_evidence() {
        use crate::disk_pressure::DiskCapacityObservation;
        let history = BuildHistory::new(10);
        let generation = std::sync::Arc::new(AtomicU64::new(1));
        let transport = std::sync::Arc::new(AtomicU64::new(1));
        let admission = |free_gb: f64| DiskHeadroomAdmission {
            requested_gib: 64,
            floor_gib: 10,
            warm_policy: None,
            capacity: DiskCapacityObservation::from_capabilities(
                "worker".into(),
                &rch_common::WorkerCapabilities {
                    build_disk_free_gb: Some(free_gb),
                    build_disk_total_gb: Some(200.0),
                    ..Default::default()
                },
                1,
                generation.clone(),
                1,
                transport.clone(),
                Instant::now(),
            ),
        };
        let disk = admission(100.0);
        let too_small = admission(73.0);
        let assert_superseded = |history: &BuildHistory| {
            for epoch in [&generation, &transport] {
                epoch.store(2, Ordering::Release);
                let waiting = history.disk_headroom_availability("worker", &disk);
                assert_eq!(
                    waiting,
                    DiskHeadroomAvailability::AwaitingProbe(DiskHeadroomRejection::Stale)
                );
                assert!(waiting.can_wait(true));
                assert!(!waiting.can_wait(false));
                assert_eq!(
                    history.check_disk_headroom("worker", &disk),
                    Err(DiskHeadroomRejection::Stale)
                );
                assert!(
                    disk_budget_admit_snapshot(history, "waiter", "worker", disk.clone()).is_none()
                );
                assert_eq!(
                    history.disk_headroom_availability("worker", &too_small),
                    DiskHeadroomAvailability::Unavailable(DiskHeadroomRejection::Stale)
                );
                epoch.store(1, Ordering::Release);
            }
        };
        let owner = disk_budget_admit_snapshot(&history, "owner", "worker", disk.clone()).unwrap();
        assert_superseded(&history);
        assert_eq!(history.reserved_disk_headroom_gib("worker"), 64);
        finish_owned(&history, &owner, 0);
        assert_superseded(&history);
        assert_eq!(history.reserved_disk_headroom_gib("worker"), 0);
    }

    #[tokio::test]
    async fn disk_budget_completion_cannot_spend_the_same_capacity_sample_twice() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path);
        let request = |worker, free| DiskHeadroomAdmission {
            requested_gib: 80,
            floor_gib: 0,
            warm_policy: None,
            capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                worker,
                free,
                Duration::ZERO,
            )),
        };
        let old = request("worker", 100.0);
        let other = request("other-worker", 100.0);
        let active = disk_budget_admit_snapshot(&history, "a", "worker", old.clone()).unwrap();
        assert!(
            history
                .complete_durable(
                    active.id,
                    "worker",
                    Some("wrong-owner"),
                    disk_budget_completion(0)
                )
                .is_err()
        );
        assert!(
            history
                .check_disk_headroom(
                    "worker",
                    &DiskHeadroomAdmission {
                        requested_gib: 20,
                        ..old.clone()
                    }
                )
                .is_ok(),
            "a rejected completion cannot invalidate the still-funded sample"
        );
        history
            .complete_durable(
                active.id,
                "worker",
                active.local_wrapper_id.as_deref(),
                disk_budget_completion(0),
            )
            .unwrap()
            .unwrap();
        assert_eq!(history.reserved_disk_headroom_gib("worker"), 0);
        assert_eq!(
            history.check_disk_headroom("worker", &old),
            Err(DiskHeadroomRejection::Stale)
        );
        assert!(
            disk_budget_admit_snapshot(&history, "b", "worker", old).is_none(),
            "completion cannot reuse a pre-build sample even within the probe TTL"
        );
        assert!(disk_budget_admit_snapshot(&history, "other", "other-worker", other).is_some());

        // Neither an idempotent release nor a forged owner may advance the
        // cutoff and invalidate evidence observed after the real completion.
        let fresh = request("worker", 100.0);
        assert!(
            history
                .complete_durable(
                    active.id,
                    "worker",
                    active.local_wrapper_id.as_deref(),
                    disk_budget_completion(0)
                )
                .unwrap()
                .is_none()
        );
        assert!(
            history
                .complete_durable(
                    active.id,
                    "wrong-worker",
                    active.local_wrapper_id.as_deref(),
                    disk_budget_completion(0)
                )
                .is_err()
        );
        assert!(history.check_disk_headroom("worker", &fresh).is_ok());

        // A genuine post-build sample reports the remaining 20 GiB. The 80 GiB
        // request still does not fit, but a smaller declared build can proceed.
        let mut remaining = request("worker", 20.0);
        assert!(matches!(
            history.check_disk_headroom("worker", &remaining),
            Err(DiskHeadroomRejection::Insufficient { .. })
        ));
        remaining.requested_gib = 20;
        assert!(disk_budget_admit_snapshot(&history, "fits", "worker", remaining).is_some());
        assert_eq!(history.reserved_disk_headroom_gib("worker"), 20);
        assert_eq!(history.reserved_disk_headroom_gib("other-worker"), 80);
    }

    #[tokio::test]
    async fn disk_budget_completion_racing_admission_never_exposes_unfunded_capacity() {
        use std::sync::{Arc, Barrier};
        for _ in 0..8 {
            let root = TempDir::new().unwrap();
            let history =
                Arc::new(BuildHistory::new(10).with_persistence(root.path().join("history.jsonl")));
            let sample = DiskHeadroomAdmission {
                requested_gib: 80,
                floor_gib: 0,
                warm_policy: None,
                capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                    "worker",
                    100.0,
                    Duration::ZERO,
                )),
            };
            let first =
                disk_budget_admit_snapshot(&history, "a", "worker", sample.clone()).unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let admitting = Arc::clone(&history);
            let admission_barrier = Arc::clone(&barrier);
            let retry = std::thread::spawn(move || {
                admission_barrier.wait();
                disk_budget_admit_snapshot(&admitting, "b", "worker", sample)
            });
            barrier.wait();
            history
                .complete_durable(
                    first.id,
                    "worker",
                    first.local_wrapper_id.as_deref(),
                    disk_budget_completion(0),
                )
                .unwrap()
                .unwrap();
            assert!(
                retry.join().unwrap().is_none(),
                "admission must see either the active budget or the completion cutoff"
            );
            assert_eq!(history.reserved_disk_headroom_gib("worker"), 0);
            assert!(disk_budget_admit(&history, "fresh", "worker", 20, 20.0).is_some());
        }
    }

    #[tokio::test]
    async fn disk_budget_completion_failed_commit_retains_budget_and_refuses_advice() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let active = disk_budget_admit(&history, "a", "worker", 80, 100.0).unwrap();
        history
            .fail_after_ownership_rename
            .store(true, Ordering::SeqCst);
        assert!(
            history
                .complete_durable(
                    active.id,
                    "worker",
                    active.local_wrapper_id.as_deref(),
                    disk_budget_completion(0)
                )
                .is_err()
        );
        assert_eq!(history.reserved_disk_headroom_gib("worker"), 80);
        assert!(history.disk_budget_completed_at.lock().unwrap().is_empty());
        let sample = DiskHeadroomAdmission {
            requested_gib: 1,
            floor_gib: 0,
            warm_policy: None,
            capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                "worker",
                100.0,
                Duration::ZERO,
            )),
        };
        assert_eq!(
            history.check_disk_headroom("worker", &sample),
            Err(DiskHeadroomRejection::Unknown)
        );
        assert!(disk_budget_admit_snapshot(&history, "b", "worker", sample).is_none());
        drop(history);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(restored.reserved_disk_headroom_gib("worker"), 0);
        // Restarted WorkerStates have no cached observation. A subsequent live
        // probe can fund only the headroom it actually reports after restart.
        assert_eq!(
            restored.check_disk_headroom(
                "worker",
                &DiskHeadroomAdmission {
                    requested_gib: 20,
                    floor_gib: 0,
                    warm_policy: None,
                    capacity: None
                }
            ),
            Err(DiskHeadroomRejection::Unknown)
        );
        assert!(disk_budget_admit(&restored, "after-restart", "worker", 20, 20.0).is_some());
    }

    #[tokio::test]
    async fn disk_budget_completion_only_fences_positive_remote_budgets() {
        let history = BuildHistory::new(10);
        let sample = DiskHeadroomAdmission {
            requested_gib: 80,
            floor_gib: 0,
            warm_policy: None,
            capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                "worker",
                100.0,
                Duration::ZERO,
            )),
        };
        let undeclared = disk_budget_admit(&history, "undeclared", "worker", 0, 100.0).unwrap();
        history
            .complete_durable(
                undeclared.id,
                "worker",
                undeclared.local_wrapper_id.as_deref(),
                disk_budget_completion(0),
            )
            .unwrap()
            .unwrap();
        assert!(history.check_disk_headroom("worker", &sample).is_ok());
        let local = history
            .try_start_active_build_with_waiter(
                "local".into(),
                "worker".into(),
                "build".into(),
                0,
                Some("local-owner".into()),
                1,
                BuildLocation::Local,
                None,
                sample.clone(),
                None,
            )
            .unwrap()
            .unwrap();
        history
            .complete_durable(
                local.id,
                "worker",
                Some("local-owner"),
                disk_budget_completion(0),
            )
            .unwrap()
            .unwrap();
        assert!(history.check_disk_headroom("worker", &sample).is_ok());
        assert!(history.disk_budget_completed_at.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn declared_disk_budget_is_atomic_across_projects_and_durable_until_owned_completion() {
        use std::sync::{Arc, Barrier};
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = Arc::new(BuildHistory::new(10).with_persistence(path.clone()));
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|project| {
                let history = Arc::clone(&history);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    disk_budget_admit(&history, project, "worker", 64, 100.0)
                })
            })
            .collect();
        let admitted: Vec<_> = handles
            .into_iter()
            .filter_map(|handle| handle.join().unwrap())
            .collect();
        assert_eq!(
            admitted.len(),
            1,
            "the same free space cannot fund both projects"
        );
        assert_eq!(history.reserved_disk_headroom_gib("worker"), 64);
        assert!(disk_budget_admit(&history, "other", "second-worker", 64, 100.0).is_some());
        drop(history);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(restored.reserved_disk_headroom_gib("worker"), 64);
        assert!(disk_budget_admit(&restored, "c", "worker", 37, 100.0).is_none());
        let exact = disk_budget_admit(&restored, "c", "worker", 36, 100.0).unwrap();
        assert_eq!(restored.reserved_disk_headroom_gib("worker"), 100);
        let completion = || BuildCompletion {
            exit_code: 0,
            duration_ms: None,
            bytes_transferred: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            timing: None,
            cancellation: None,
        };
        assert!(
            restored
                .complete_durable(exact.id, "worker", Some("wrong-owner"), completion())
                .is_err()
        );
        assert_eq!(restored.reserved_disk_headroom_gib("worker"), 100);
        restored
            .complete_durable(
                exact.id,
                "worker",
                exact.local_wrapper_id.as_deref(),
                completion(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(restored.reserved_disk_headroom_gib("worker"), 64);
        assert_eq!(restored.reserved_disk_headroom_gib("second-worker"), 64);
        drop(restored);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(restored.reserved_disk_headroom_gib("worker"), 64);
        // Completed output still occupies disk: reduced telemetry plus the
        // whole running budget is conservative, never an implicit release.
        assert!(disk_budget_admit(&restored, "d", "worker", 1, 64.0).is_none());
    }

    #[test]
    fn declared_disk_budget_rejects_stale_snapshot_at_final_admission() {
        let history = BuildHistory::new(10);
        let rejected = history
            .try_start_active_build_with_waiter(
                "a".into(),
                "worker".into(),
                "cargo test".into(),
                0,
                Some("owner".into()),
                1,
                BuildLocation::Remote,
                None,
                DiskHeadroomAdmission {
                    requested_gib: 64,
                    floor_gib: 0,
                    warm_policy: None,
                    capacity: Some(crate::disk_pressure::DiskCapacityObservation::fixture(
                        "worker",
                        100.0,
                        Duration::from_secs(91),
                    )),
                },
                None,
            )
            .unwrap();
        assert!(rejected.is_none());
        assert!(history.active_builds().is_empty());
        assert_eq!(history.reserved_disk_headroom_gib("worker"), 0);
    }

    fn queue_resume_enqueue(
        history: &BuildHistory,
        wrapper: Option<&str>,
    ) -> (QueuedBuildState, QueuedWaiterClaim) {
        history
            .enqueue_selection_build(
                "project".into(),
                "cargo build".into(),
                observable_test_process_id(),
                2,
                wrapper.map(str::to_owned),
                QueueSelectionContract {
                    digest: [7; 32],
                    timeout_secs: 45,
                },
                Duration::ZERO,
            )
            .unwrap()
    }

    #[test]
    fn queue_hold_reserves_against_younger_requests_only() {
        let history = BuildHistory::new(10);
        let (old, old_claim) = queue_resume_enqueue(&history, Some("old"));
        let (young, young_claim) = queue_resume_enqueue(&history, Some("young"));
        let admit = |row: &QueuedBuildState, claim: &QueuedWaiterClaim, worker: &str| {
            history
                .try_start_active_build_in_lanes(
                    row.project_id.clone(),
                    worker.into(),
                    row.command.clone(),
                    row.hook_pid,
                    row.local_wrapper_id.clone(),
                    row.slots_needed,
                    BuildLocation::Remote,
                    Some(claim),
                    DiskHeadroomAdmission::default(),
                    None,
                    None,
                    2,
                )
                .unwrap()
        };
        assert!(old.queued_at_mono <= young.queued_at_mono && old.id < young.id);
        assert_eq!(history.queue_hold_against(None), None);

        // The younger waiter claims first; the older one displaces it.
        assert!(history.claim_queue_hold(young.id, young.queued_at_mono, "w1".into()));
        assert_eq!(history.queue_hold_against(None).as_deref(), Some("w1"));
        assert_eq!(history.queue_hold_against(Some(&young_claim)), None);
        assert_eq!(history.queue_hold_against(Some(&old_claim)), None);
        assert!(history.claim_queue_hold(old.id, old.queued_at_mono, "w2".into()));
        assert_eq!(history.queue_hold_of(young.id), None);
        assert_eq!(history.queue_hold_of(old.id).as_deref(), Some("w2"));
        assert!(matches!(
            admit(&young, &young_claim, "w2"),
            ActiveBuildAdmission::HeldForOlderWaiter
        ));
        assert!(history.owns_queued_waiter(&young_claim));
        assert_eq!(
            history.queue_hold_against(Some(&young_claim)).as_deref(),
            Some("w2")
        );
        assert_eq!(history.queue_hold_against(Some(&old_claim)), None);

        // A younger waiter cannot take it back; a refresh is not a change.
        assert!(!history.claim_queue_hold(young.id, young.queued_at_mono, "w1".into()));
        assert!(!history.claim_queue_hold(old.id, old.queued_at_mono, "w2".into()));
        assert!(history.claim_queue_hold(old.id, old.queued_at_mono, "w3".into()));

        // Only the holder's release drops it.
        history.release_queue_hold(young.id);
        assert_eq!(history.queue_hold_of(old.id).as_deref(), Some("w3"));
        history.release_queue_hold(old.id);
        assert_eq!(history.queue_hold_against(None), None);

        // An unrefreshed hold goes stale.
        assert!(history.claim_queue_hold(old.id, old.queued_at_mono, "w1".into()));
        history.expire_queue_hold();
        assert_eq!(history.queue_hold_against(None), None);
        assert!(history.claim_queue_hold(young.id, young.queued_at_mono, "w4".into()));
        // Both the older waiter and the holder may commit on this worker,
        // using separate project lanes under the ordinary admission policy.
        for (row, claim, lane) in [(&old, &old_claim, 0), (&young, &young_claim, 1)] {
            assert!(matches!(
                admit(row, claim, "w4"),
                ActiveBuildAdmission::Admitted(state) if state.project_lane == lane
            ));
        }
    }

    #[test]
    fn queue_resume_requires_recovery_contract_and_original_process_birth() {
        let pid = observable_test_process_id();
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let (queued, _) = queue_resume_enqueue(&history, Some("owner"));
        assert!(history.resume_queued_build("owner", pid, &[7; 32]).is_err());
        drop(history);
        let history = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(
            history
                .resume_queued_build("missing", pid, &[7; 32])
                .is_err()
        );
        assert!(history.resume_queued_build("owner", 1, &[7; 32]).is_err());
        assert!(history.resume_queued_build("owner", pid, &[8; 32]).is_err());
        for missing_identity in [false, true] {
            let mut rows = history.queued.write().unwrap();
            rows[0].hook_process_identity = if missing_identity {
                None
            } else {
                Some("another-process-birth".into())
            };
            drop(rows);
            assert!(history.resume_queued_build("owner", pid, &[7; 32]).is_err());
        }
        let mut rows = history.queued.write().unwrap();
        rows[0].hook_process_identity = queued.hook_process_identity;
        rows[0].selection_contract = None;
        drop(rows);
        assert!(history.resume_queued_build("owner", pid, &[7; 32]).is_err());
        assert_eq!(history.queue_depth(), 1);
        assert!(history.active_builds().is_empty());
    }

    #[test]
    fn queue_resume_claim_is_exclusive_and_survives_another_restart_without_resetting_age() {
        use std::sync::{Arc, Barrier};
        let pid = observable_test_process_id();
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let (first, _) = queue_resume_enqueue(&history, Some("first"));
        let (second, _) = queue_resume_enqueue(&history, Some("second"));
        drop(history);
        let history = Arc::new(BuildHistory::load_from_file(&path, 10).unwrap());
        let barrier = Arc::new(Barrier::new(3));
        let tasks: Vec<_> = (0..2)
            .map(|_| {
                let history = history.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    history.resume_queued_build("first", pid, &[7; 32])
                })
            })
            .collect();
        barrier.wait();
        let claims: Vec<_> = tasks
            .into_iter()
            .filter_map(|task| task.join().unwrap().ok())
            .collect();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].0.id, first.id);
        assert_eq!(
            history
                .queued_builds()
                .iter()
                .map(|row| row.id)
                .collect::<Vec<_>>(),
            vec![first.id, second.id]
        );
        let age = claims[0].0.queued_at_mono.elapsed();
        drop(history);
        let restarted = BuildHistory::load_from_file(&path, 10).unwrap();
        let (again, _) = restarted
            .resume_queued_build("first", pid, &[7; 32])
            .unwrap();
        assert_eq!(again.id, first.id);
        assert_eq!(again.queued_at, first.queued_at);
        assert!(again.queued_at_mono.elapsed() >= age);
        assert_eq!(again.selection_contract.unwrap().timeout_secs, 45);
    }

    #[test]
    fn queue_resume_claimed_admission_atomically_replaces_queue_and_cannot_replay() {
        let pid = observable_test_process_id();
        for wrapper in [Some("owner"), None] {
            let tmp = TempDir::new().unwrap();
            let path = tmp.path().join("history.jsonl");
            let history = BuildHistory::new(10).with_persistence(path.clone());
            let (queued, claim) = queue_resume_enqueue(&history, wrapper);
            if wrapper.is_some() {
                assert!(
                    history
                        .try_start_active_build_with_wrapper(
                            "project".into(),
                            "worker".into(),
                            "cargo build".into(),
                            pid,
                            wrapper.map(str::to_owned),
                            2,
                            BuildLocation::Remote,
                        )
                        .unwrap()
                        .is_none()
                );
            }
            let active = history
                .try_start_active_build_with_waiter(
                    "project".into(),
                    "worker".into(),
                    "cargo build".into(),
                    pid,
                    wrapper.map(str::to_owned),
                    2,
                    BuildLocation::Remote,
                    Some(&claim),
                    DiskHeadroomAdmission::default(),
                    None,
                )
                .unwrap()
                .unwrap();
            assert!(!history.owns_queued_waiter(&claim));
            assert!(history.queued_build(queued.id).is_none());
            assert!(
                history
                    .try_start_active_build_with_waiter(
                        "project".into(),
                        "second-worker".into(),
                        "cargo build".into(),
                        pid,
                        wrapper.map(str::to_owned),
                        2,
                        BuildLocation::Remote,
                        Some(&claim),
                        DiskHeadroomAdmission::default(),
                        None,
                    )
                    .unwrap()
                    .is_none()
            );
            // Observe the durable commit before any handler cleanup can run.
            let restored = BuildHistory::load_from_file(&path, 10).unwrap();
            assert_eq!(restored.queue_depth(), 0);
            assert_eq!(restored.active_builds().len(), 1);
            assert!(restored.active_build(active.id).is_some());
            assert!(
                restored
                    .resume_queued_build("owner", pid, &[7; 32])
                    .is_err()
            );
        }
    }

    #[test]
    fn queue_resume_cancellation_and_claimed_admission_have_one_durable_winner() {
        use std::sync::{Arc, Barrier};
        let pid = observable_test_process_id();
        for _ in 0..8 {
            let tmp = TempDir::new().unwrap();
            let path = tmp.path().join("history.jsonl");
            let history = BuildHistory::new(10).with_persistence(path.clone());
            queue_resume_enqueue(&history, Some("owner"));
            drop(history);
            let history = Arc::new(BuildHistory::load_from_file(&path, 10).unwrap());
            let (_, claim) = history.resume_queued_build("owner", pid, &[7; 32]).unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let admission_history = history.clone();
            let admission_barrier = barrier.clone();
            let admission = std::thread::spawn(move || {
                admission_barrier.wait();
                admission_history
                    .try_start_active_build_with_waiter(
                        "project".into(),
                        "worker".into(),
                        "cargo build".into(),
                        pid,
                        Some("owner".into()),
                        2,
                        BuildLocation::Remote,
                        Some(&claim),
                        DiskHeadroomAdmission::default(),
                        None,
                    )
                    .unwrap()
            });
            barrier.wait();
            let cancellation = history.cancel_wrapper("owner").unwrap();
            let admitted = admission.join().unwrap();
            let restored = BuildHistory::load_from_file(&path, 10).unwrap();
            assert_eq!(restored.queue_depth(), 0);
            match cancellation {
                WrapperCancellation::BeforeStart => {
                    assert!(admitted.is_none());
                    assert!(restored.active_builds().is_empty());
                    assert!(restored.wrapper_cancelled("owner"));
                }
                WrapperCancellation::Active(id) => {
                    assert_eq!(admitted.unwrap().id, id);
                    assert!(restored.active_build(id).is_some());
                    assert!(!restored.wrapper_cancelled("owner"));
                }
                WrapperCancellation::Completed(_) | WrapperCancellation::NotQueued => {
                    panic!("queued cancellation lost both queue and execution")
                }
            }
            assert!(
                restored
                    .resume_queued_build("owner", pid, &[7; 32])
                    .is_err()
            );
        }
    }

    #[test]
    fn queue_resume_uncertain_admission_never_restores_a_second_waiter() {
        let pid = observable_test_process_id();
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        queue_resume_enqueue(&history, Some("owner"));
        drop(history);
        let history = BuildHistory::load_from_file(&path, 10).unwrap();
        let (_, claim) = history.resume_queued_build("owner", pid, &[7; 32]).unwrap();
        history
            .fail_after_ownership_rename
            .store(true, Ordering::SeqCst);
        assert!(
            history
                .try_start_active_build_with_waiter(
                    "project".into(),
                    "worker".into(),
                    "cargo build".into(),
                    pid,
                    Some("owner".into()),
                    2,
                    BuildLocation::Remote,
                    Some(&claim),
                    DiskHeadroomAdmission::default(),
                    None,
                )
                .is_err()
        );
        assert!(history.ownership_failed());
        assert!(history.resume_queued_build("owner", pid, &[7; 32]).is_err());
        drop(history);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(restored.queue_depth(), 0);
        assert_eq!(restored.active_builds().len(), 1);
        assert!(
            restored
                .resume_queued_build("owner", pid, &[7; 32])
                .is_err()
        );
    }

    fn recovery_validation_fixture(
        path: &Path,
        version: u32,
    ) -> (serde_json::Value, ActiveBuildState) {
        let history = BuildHistory::new(10).with_persistence(path.to_owned());
        let active = history.start_active_build_with_wrapper(
            "recovery-validation".into(),
            "original-worker".into(),
            "cargo check".into(),
            std::process::id(),
            Some("recovery-owner".into()),
            2,
            BuildLocation::Remote,
        );
        let mut snapshot: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path.with_extension("ownership.json")).unwrap())
                .unwrap();
        if version == 1 {
            snapshot["version"] = serde_json::json!(1);
            snapshot.as_object_mut().unwrap().remove("queued");
        }
        (snapshot, active)
    }

    fn recovery_validation_receipt(id: u64, wrapper: Option<&str>) -> serde_json::Value {
        let mut record = make_build_record(id);
        record.completed_at = Utc::now().to_rfc3339();
        record.worker_id = Some("previous-worker".into());
        record.location = BuildLocation::Remote;
        serde_json::json!({
            "record": record,
            "local_wrapper_id": wrapper,
        })
    }

    fn assert_recovery_rejects_without_rewriting(path: &Path, snapshot: &serde_json::Value) {
        let ownership = path.with_extension("ownership.json");
        let temporary = ownership.with_extension("tmp");
        let bytes = serde_json::to_vec(snapshot).unwrap();
        std::fs::write(&ownership, &bytes).unwrap();
        // The real writer truncates this path before committing a snapshot.
        // A rejected load must not touch it, even if it already holds evidence.
        let prior_temporary = b"retained preexisting ownership-write evidence";
        std::fs::write(&temporary, prior_temporary).unwrap();
        let Err(error) = BuildHistory::load_from_file(path, 10) else {
            panic!("contradictory ownership must not start the daemon");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
        assert_eq!(std::fs::read(&ownership).unwrap(), bytes);
        assert_eq!(
            std::fs::read(&temporary).unwrap().as_slice(),
            &prior_temporary[..]
        );
    }

    #[tokio::test]
    async fn admitted_endpoint_persists_coordinates_without_restoring_runtime_authority() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let config = rch_common::WorkerConfig {
            id: WorkerId::new("durable-endpoint"),
            host: "admitted.example".into(),
            user: "build-user".into(),
            identity_file: "/keys/admitted key".into(),
            tags: vec!["os:linux".into()],
            ..rch_common::WorkerConfig::default()
        };
        let worker = crate::workers::WorkerState::new(config.clone());
        let endpoint = worker.endpoint_snapshot().await;
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let active = history
            .try_start_active_build_with_waiter(
                "persist-endpoint".into(),
                config.id.to_string(),
                "cargo test".into(),
                std::process::id(),
                Some("endpoint-owner".into()),
                3,
                BuildLocation::Remote,
                None,
                DiskHeadroomAdmission::default(),
                Some(endpoint.clone()),
            )
            .unwrap()
            .unwrap();
        assert!(
            worker
                .lock_current_endpoint(active.worker_endpoint.as_ref().unwrap())
                .await
                .is_some()
        );
        let snapshot: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path.with_extension("ownership.json")).unwrap())
                .unwrap();
        let saved = snapshot["active"][0]["worker_endpoint"]
            .as_object()
            .unwrap();
        assert_eq!(
            saved.len(),
            1,
            "only endpoint coordinates are durable, never a process-local epoch"
        );
        assert_eq!(saved["config"]["host"], "admitted.example");
        assert_eq!(saved["config"]["identity_file"], "/keys/admitted key");

        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        let recovered = restored.active_build(active.id).unwrap();
        let recovered_endpoint = recovered.worker_endpoint.as_ref().unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.slots, 3);
        assert_eq!(recovered_endpoint.config.id, config.id);
        assert_eq!(recovered_endpoint.config.host, config.host);
        assert_eq!(recovered_endpoint.config.user, config.user);
        assert_eq!(
            recovered_endpoint.config.identity_file,
            config.identity_file
        );
        assert_eq!(recovered_endpoint.config.tags, config.tags);
        assert!(
            worker
                .lock_current_endpoint(recovered_endpoint)
                .await
                .is_none()
        );
        let restarted_worker = crate::workers::WorkerState::new(config);
        assert!(
            restarted_worker
                .lock_current_endpoint(&endpoint)
                .await
                .is_none()
        );
        assert!(
            restarted_worker
                .lock_current_endpoint(recovered_endpoint)
                .await
                .is_none(),
            "same coordinates and generation zero cannot credit an earlier daemon's build"
        );
    }

    #[tokio::test]
    async fn active_endpoint_rejects_mismatched_worker_at_admission_and_recovery() {
        let config = rch_common::WorkerConfig {
            id: WorkerId::new("original-worker"),
            ..rch_common::WorkerConfig::default()
        };
        let worker = crate::workers::WorkerState::new(config);
        let endpoint = worker.endpoint_snapshot().await;
        for (worker_id, location) in [
            ("other-worker", BuildLocation::Remote),
            ("original-worker", BuildLocation::Local),
        ] {
            let history = BuildHistory::new(10);
            let error = history
                .try_start_active_build_with_waiter(
                    "invalid-endpoint".into(),
                    worker_id.into(),
                    "cargo check".into(),
                    0,
                    None,
                    2,
                    location,
                    None,
                    DiskHeadroomAdmission::default(),
                    Some(endpoint.clone()),
                )
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(history.active_builds().is_empty());
        }
        for version in [1, 2] {
            for mismatch in ["worker_id", "location"] {
                let root = TempDir::new().unwrap();
                let path = root.path().join("history.jsonl");
                let (mut snapshot, _) = recovery_validation_fixture(&path, version);
                snapshot["active"][0]["worker_endpoint"] = serde_json::to_value(&endpoint).unwrap();
                if mismatch == "worker_id" {
                    snapshot["active"][0]["worker_endpoint"]["config"]["id"] =
                        serde_json::json!("other-worker");
                } else {
                    snapshot["active"][0]["location"] =
                        serde_json::to_value(BuildLocation::Local).unwrap();
                }
                assert_recovery_rejects_without_rewriting(&path, &snapshot);
            }
        }
    }

    #[tokio::test]
    async fn legacy_active_ownership_keeps_unknown_endpoint_after_recovery() {
        for version in [1, 2] {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let (snapshot, active) = recovery_validation_fixture(&path, version);
            assert!(snapshot["active"][0].get("worker_endpoint").is_none());
            std::fs::write(
                path.with_extension("ownership.json"),
                serde_json::to_vec(&snapshot).unwrap(),
            )
            .unwrap();
            let restored = BuildHistory::load_from_file(&path, 10).unwrap();
            let recovered = restored.active_build(active.id).unwrap();
            assert!(recovered.worker_endpoint.is_none());
            assert_eq!(recovered.worker_id, "original-worker");
            assert_eq!(recovered.slots, 2);
            let (completed, _) = restored
                .complete_durable(
                    active.id,
                    "original-worker",
                    Some("recovery-owner"),
                    disk_budget_completion(0),
                )
                .unwrap()
                .unwrap();
            assert!(completed.worker_endpoint.is_none());
            assert_eq!(completed.slots, 2);
        }
    }

    #[tokio::test]
    async fn disk_fault_archive_is_durable_owner_validated_and_endpoint_scoped() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let config = rch_common::WorkerConfig {
            id: WorkerId::new("disk-worker"),
            host: "admitted.example".into(),
            ..Default::default()
        };
        let worker = crate::workers::WorkerState::new(config.clone());
        let endpoint = worker.endpoint_snapshot().await;
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let build = history
            .try_start_active_build_with_waiter(
                "failed-volume".into(),
                config.id.to_string(),
                "cargo test".into(),
                0,
                Some("disk-owner".into()),
                2,
                BuildLocation::Remote,
                None,
                DiskHeadroomAdmission::default(),
                Some(endpoint.clone()),
            )
            .unwrap()
            .unwrap();
        history
            .complete_durable_with_disk_fault(
                build.id,
                "disk-worker",
                Some("disk-owner"),
                disk_budget_completion(101),
                Some(vec!["/admitted-volume/rch".into()]),
                false,
            )
            .unwrap()
            .unwrap();
        let fault = history.pending_disk_fault(build.id).unwrap();
        assert!(fault.runtime_endpoint.is_some());
        assert!(
            history
                .has_pending_disk_fault_for_endpoint(&WorkerEndpointIdentity::from_config(&config))
        );
        assert!(
            history
                .try_start_active_build_with_waiter(
                    "same-endpoint".into(),
                    config.id.to_string(),
                    "cargo build".into(),
                    0,
                    None,
                    1,
                    BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission::default(),
                    Some(endpoint),
                )
                .unwrap()
                .is_none()
        );
        let replacement = crate::workers::WorkerState::new(rch_common::WorkerConfig {
            host: "replacement.example".into(),
            ..config
        });
        let replacement_endpoint = replacement.endpoint_snapshot().await;
        assert!(!history.has_pending_disk_fault_for_endpoint(
            &WorkerEndpointIdentity::from_config(&replacement_endpoint.config)
        ));
        assert!(
            history
                .try_start_active_build_with_waiter(
                    "different-endpoint".into(),
                    "disk-worker".into(),
                    "cargo build".into(),
                    0,
                    None,
                    1,
                    BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission::default(),
                    Some(replacement_endpoint),
                )
                .unwrap()
                .is_some(),
            "an absent endpoint's fault cannot fence a replacement ID"
        );

        assert_eq!(
            history
                .archive_disk_fault(build.id, "wrong-incident")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(history.pending_disk_fault(build.id), Some(fault.clone()));
        history
            .archive_disk_fault(build.id, &fault.incident_id)
            .unwrap();
        assert!(history.pending_disk_fault(build.id).is_none());
        assert_eq!(history.unapplied_disk_fault(build.id), Some(fault.clone()));
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        let archived = restored.unapplied_disk_fault(build.id).unwrap();
        assert_eq!(archived, fault);
        assert!(archived.runtime_endpoint.is_none());
        assert!(restored.pending_disk_faults().is_empty());
        let snapshot: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path.with_extension("ownership.json")).unwrap())
                .unwrap();
        for corruption in [
            "mismatched_worker",
            "pending_and_archived",
            "wrong_incident",
        ] {
            let mut invalid = snapshot.clone();
            match corruption {
                "mismatched_worker" => {
                    invalid["completed"][0]["unapplied_disk_fault"]["worker_endpoint"]["id"] =
                        serde_json::json!("replacement-owner")
                }
                "pending_and_archived" => {
                    invalid["completed"][0]["pending_disk_fault"] =
                        invalid["completed"][0]["unapplied_disk_fault"].clone()
                }
                "wrong_incident" => {
                    invalid["completed"][0]["unapplied_disk_fault"]["incident_id"] =
                        serde_json::json!("new-unowned-incident")
                }
                _ => unreachable!(),
            }
            assert_recovery_rejects_without_rewriting(&path, &invalid);
        }
    }

    #[tokio::test]
    async fn disk_fault_first_terminal_commit_preserves_known_retarget_across_restart() {
        for change in ["aba", "retarget_removed", "removed", "active_restarted"] {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let store_path = root.path().join("bypasses.json");
            let original = rch_common::WorkerConfig {
                id: WorkerId::new("disk-worker"),
                host: "admitted.example".into(),
                total_slots: 8,
                ..Default::default()
            };
            let pool = crate::workers::WorkerPool::new();
            pool.add_worker(original.clone()).await;
            let worker = pool.get(&original.id).await.unwrap();
            let mut history = BuildHistory::new(10).with_persistence(path.clone());
            let build = history
                .try_start_active_build_with_waiter(
                    "late-disk-fault".into(),
                    original.id.to_string(),
                    "cargo build".into(),
                    0,
                    Some("disk-owner".into()),
                    2,
                    BuildLocation::Remote,
                    None,
                    DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            if matches!(change, "aba" | "retarget_removed") {
                pool.add_worker(rch_common::WorkerConfig {
                    host: "replacement.example".into(),
                    ..original.clone()
                })
                .await;
                if change == "aba" {
                    pool.add_worker(original.clone()).await;
                }
            }
            if matches!(change, "removed" | "retarget_removed") {
                assert!(pool.remove_worker(&original.id).await);
            } else if change == "active_restarted" {
                history = BuildHistory::load_from_file(&path, 10).unwrap();
            }
            let (completed, record) = history
                .complete_durable_with_disk_fault(
                    build.id,
                    "disk-worker",
                    Some("disk-owner"),
                    disk_budget_completion(101),
                    Some(vec!["/admitted-volume/rch".into()]),
                    false,
                )
                .unwrap()
                .unwrap();
            assert_eq!(completed.slots, 2);
            let known_retarget = matches!(change, "aba" | "retarget_removed");
            let evidence = if known_retarget {
                assert!(history.pending_disk_fault(build.id).is_none(), "{change}");
                history.unapplied_disk_fault(build.id).unwrap()
            } else {
                assert!(history.unapplied_disk_fault(build.id).is_none(), "{change}");
                history.pending_disk_fault(build.id).unwrap()
            };
            assert_eq!(
                evidence.incident_id,
                format!("build:{}:{}", build.id, record.completed_at)
            );
            assert_eq!(evidence.roots, ["/admitted-volume/rch"]);
            assert!(
                evidence
                    .worker_endpoint
                    .as_ref()
                    .unwrap()
                    .matches_config(&original)
            );

            // Stop at the actual first ownership commit: no bypass producer or
            // archive acknowledgment runs before reopening the durable file.
            drop(history);
            let restored = BuildHistory::load_from_file(&path, 10).unwrap();
            let worker = std::sync::Arc::new(crate::workers::WorkerState::new(original));
            assert!(worker.reserve_slots(1).await); // Unrelated surviving work.
            let store = std::sync::Arc::new(tokio::sync::Mutex::new(
                rch_common::BypassRecordStore::with_path(&store_path),
            ));
            let restored_evidence = if known_retarget {
                assert!(restored.pending_disk_faults().is_empty());
                restored.unapplied_disk_fault(build.id).unwrap()
            } else {
                restored.pending_disk_fault(build.id).unwrap()
            };
            assert_eq!(restored_evidence, evidence);
            assert!(restored_evidence.runtime_endpoint.is_none());
            crate::bypass_recovery_service::apply_owned_disk_fault(
                &store,
                Some(&worker),
                &restored,
                &restored_evidence,
            )
            .await
            .unwrap();
            assert_eq!(
                worker.used_slots(),
                1,
                "replay cannot release another build"
            );
            assert_eq!(
                worker.lifecycle().await.is_schedulable(),
                known_retarget,
                "{change}"
            );
            assert_eq!(
                rch_common::BypassRecordStore::load(&store_path).contains("disk-worker"),
                !known_retarget,
                "{change}"
            );
            if known_retarget {
                assert_eq!(restored.unapplied_disk_fault(build.id), Some(evidence));
            } else {
                assert!(restored.pending_disk_faults().is_empty());
                assert!(restored.unapplied_disk_fault(build.id).is_none());
            }
        }
    }

    #[test]
    fn recovery_rejects_duplicate_active_wrappers_across_projects_and_workers() {
        for version in [1, 2] {
            for worker in ["original-worker", "other-worker"] {
                let root = TempDir::new().unwrap();
                let path = root.path().join("history.jsonl");
                let (mut snapshot, original) = recovery_validation_fixture(&path, version);
                let mut duplicate = snapshot["active"][0].clone();
                duplicate["id"] = serde_json::json!(original.id + 1);
                duplicate["project_id"] = serde_json::json!("different-project");
                duplicate["worker_id"] = serde_json::json!(worker);
                snapshot["active"].as_array_mut().unwrap().push(duplicate);
                assert_recovery_rejects_without_rewriting(&path, &snapshot);
            }
        }
    }

    #[test]
    fn recovery_rejects_empty_and_cancelled_active_wrapper_identities() {
        for version in [1, 2] {
            for case in ["empty_active", "cancelled_active", "empty_cancellation"] {
                let root = TempDir::new().unwrap();
                let path = root.path().join("history.jsonl");
                let (mut snapshot, _) = recovery_validation_fixture(&path, version);
                match case {
                    "empty_active" => {
                        snapshot["active"][0]["local_wrapper_id"] = serde_json::json!("");
                    }
                    "cancelled_active" => {
                        snapshot["cancelled_wrappers"] = serde_json::json!(["recovery-owner"]);
                    }
                    _ => snapshot["cancelled_wrappers"] = serde_json::json!([""]),
                }
                assert_recovery_rejects_without_rewriting(&path, &snapshot);
            }
        }
    }

    #[test]
    fn recovery_rejects_terminal_ids_that_would_exhaust_the_active_namespace() {
        for version in [1, 2] {
            for id in [0, QUEUE_ID_NAMESPACE, u64::MAX] {
                let root = TempDir::new().unwrap();
                let path = root.path().join("history.jsonl");
                let (mut snapshot, _) = recovery_validation_fixture(&path, version);
                snapshot["completed"] =
                    serde_json::json!([recovery_validation_receipt(id, Some("completed-owner"))]);
                assert_recovery_rejects_without_rewriting(&path, &snapshot);
            }
        }
    }

    #[test]
    fn recovery_rejects_empty_terminal_wrapper_identities() {
        for version in [1, 2] {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let (mut snapshot, original) = recovery_validation_fixture(&path, version);
            snapshot["completed"] =
                serde_json::json!([recovery_validation_receipt(original.id - 1, Some(""))]);
            assert_recovery_rejects_without_rewriting(&path, &snapshot);
        }
    }

    #[test]
    fn recovery_preserves_sequential_failover_receipts_for_one_active_wrapper() {
        for version in [1, 2] {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let (mut snapshot, original) = recovery_validation_fixture(&path, version);
            let earlier_ids = [original.id - 2, original.id - 1];
            snapshot["completed"] = serde_json::json!(
                earlier_ids.map(|id| recovery_validation_receipt(id, Some("recovery-owner")))
            );
            std::fs::write(
                path.with_extension("ownership.json"),
                serde_json::to_vec(&snapshot).unwrap(),
            )
            .unwrap();
            // Repeat recovery: migration/rewrite must retain every attempt,
            // not mistake an older receipt for a second active admission.
            for _ in 0..2 {
                let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
                assert_eq!(recovered.active_builds().len(), 1);
                let active = recovered.active_build(original.id).unwrap();
                assert!(active.recovered);
                assert_eq!(active.local_wrapper_id, original.local_wrapper_id);
                for id in earlier_ids {
                    assert!(recovered.terminal_build(id, "recovery-owner").is_some());
                }
                assert!(!recovered.wrapper_cancelled("recovery-owner"));
                assert!(recovered.next_id() > original.id);
            }
        }
    }

    #[test]
    fn recovery_does_not_guess_wrapper_identity_for_anonymous_active_builds() {
        for version in [1, 2] {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let (mut snapshot, original) = recovery_validation_fixture(&path, version);
            snapshot["active"][0]["local_wrapper_id"] = serde_json::Value::Null;
            let mut second = snapshot["active"][0].clone();
            second["id"] = serde_json::json!(original.id + 1);
            second["worker_id"] = serde_json::json!("another-worker");
            snapshot["active"].as_array_mut().unwrap().push(second);
            snapshot["completed"] =
                serde_json::json!([recovery_validation_receipt(original.id - 1, None)]);
            std::fs::write(
                path.with_extension("ownership.json"),
                serde_json::to_vec(&snapshot).unwrap(),
            )
            .unwrap();
            let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
            assert_eq!(recovered.active_builds().len(), 2);
            assert!(
                recovered
                    .active_builds()
                    .iter()
                    .all(|state| { state.recovered && state.local_wrapper_id.is_none() })
            );
            assert!(recovered.has_terminal_build(original.id - 1));
        }
    }

    /// bd-si7xb: a receipt that only the ownership snapshot still holds ended
    /// before the builds in the file. After a restart it must not take their
    /// places as the newest builds, nor push them out of a full history.
    #[test]
    fn restored_receipts_keep_the_order_in_which_builds_ended() {
        let ended = |minutes_ago| (Utc::now() - ChronoDuration::minutes(minutes_ago)).to_rfc3339();
        for capacity in [10, 3] {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let (mut snapshot, original) = recovery_validation_fixture(&path, 2);
            let (receipt, filed) = (
                original.id - 4,
                [original.id - 3, original.id - 2, original.id - 1],
            );
            let lines: String = filed
                .iter()
                .zip([30, 20, 10])
                .map(|(&id, minutes_ago)| {
                    let mut record = make_build_record(id);
                    record.completed_at = ended(minutes_ago);
                    serde_json::to_string(&record).unwrap() + "\n"
                })
                .collect();
            std::fs::write(&path, lines).unwrap();
            let mut old = recovery_validation_receipt(receipt, Some("earlier-owner"));
            old["record"]["completed_at"] = serde_json::json!(ended(40));
            snapshot["completed"] = serde_json::json!([old]);
            std::fs::write(
                path.with_extension("ownership.json"),
                serde_json::to_vec(&snapshot).unwrap(),
            )
            .unwrap();

            let recovered = BuildHistory::load_from_file(&path, capacity).unwrap();
            let newest_first: Vec<u64> = recovered
                .recent(10)
                .iter()
                .map(|record| record.id)
                .collect();
            let expected: Vec<u64> = if capacity > 3 {
                vec![filed[2], filed[1], filed[0], receipt]
            } else {
                filed.iter().rev().copied().collect()
            };
            assert_eq!(newest_first, expected, "capacity {capacity}");
            assert!(recovered.terminal_build(receipt, "earlier-owner").is_some());
        }
    }

    fn now_iso() -> String {
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        format!("2024-01-01T00:00:{}Z", since_epoch % 60)
    }

    fn make_build_record(id: u64) -> BuildRecord {
        BuildRecord {
            id,
            started_at: now_iso(),
            completed_at: now_iso(),
            project_id: "test-project".to_string(),
            worker_id: None,
            command: "cargo build".to_string(),
            exit_code: 0,
            duration_ms: 100,
            location: BuildLocation::Local,
            bytes_transferred: None,
            timing: None,
            cancellation: None,
        }
    }

    #[tokio::test]
    async fn active_build_survives_history_restart() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        // Ensure the persistence file exists through the normal completed
        // history path, so a missing file cannot mask loss of the active job.
        history
            .record(make_build_record(1))
            .expect("persistence task")
            .await
            .unwrap();
        let running = history.start_active_build_with_wrapper(
            "restart-project".to_string(),
            "worker-1".to_string(),
            "cargo check".to_string(),
            std::process::id(),
            Some("restart-wrapper".to_string()),
            2,
            BuildLocation::Remote,
        );
        drop(history);

        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(
            recovered.active_build(running.id).is_some(),
            "restart lost active build {}; surviving work must remain tracked",
            running.id
        );
    }

    #[test]
    fn test_ring_buffer_capacity() {
        let _guard = test_guard!();
        let history = BuildHistory::new(3);

        for i in 1..=5 {
            history.record(make_build_record(i));
        }

        let recent = history.recent(10);
        assert_eq!(recent.len(), 3); // Capped at capacity
        assert_eq!(recent[0].id, 5); // Most recent first
        assert_eq!(recent[2].id, 3); // Oldest retained
    }

    #[test]
    fn test_recent_ordering() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);
        history.record(make_build_record(1));
        history.record(make_build_record(2));
        history.record(make_build_record(3));

        let recent = history.recent(2);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].id, 3); // Most recent first
        assert_eq!(recent[1].id, 2);
    }

    #[test]
    fn test_by_worker_filter() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        let mut record1 = make_build_record(1);
        record1.worker_id = Some("worker-1".to_string());
        history.record(record1);

        let mut record2 = make_build_record(2);
        record2.worker_id = Some("worker-2".to_string());
        history.record(record2);

        let mut record3 = make_build_record(3);
        record3.worker_id = Some("worker-1".to_string());
        history.record(record3);

        let worker1_builds = history.by_worker("worker-1", 10);
        assert_eq!(worker1_builds.len(), 2);
        assert!(
            worker1_builds
                .iter()
                .all(|b| b.worker_id.as_deref() == Some("worker-1"))
        );
    }

    #[test]
    fn test_by_project_filter() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        let mut record1 = make_build_record(1);
        record1.project_id = "proj-a".to_string();
        history.record(record1);

        let mut record2 = make_build_record(2);
        record2.project_id = "proj-b".to_string();
        history.record(record2);

        let mut record3 = make_build_record(3);
        record3.project_id = "proj-a".to_string();
        history.record(record3);

        let proj_a_builds = history.by_project("proj-a", 10);
        assert_eq!(proj_a_builds.len(), 2);
        assert!(proj_a_builds.iter().all(|b| b.project_id == "proj-a"));
    }

    #[test]
    fn test_stats_calculation() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        // 2 successes, 1 failure, 2 remote, 1 local
        let mut record1 = make_build_record(1);
        record1.exit_code = 0;
        record1.location = BuildLocation::Remote;
        record1.duration_ms = 1000;
        history.record(record1);

        let mut record2 = make_build_record(2);
        record2.exit_code = 0;
        record2.location = BuildLocation::Remote;
        record2.duration_ms = 2000;
        history.record(record2);

        let mut record3 = make_build_record(3);
        record3.exit_code = 1;
        record3.location = BuildLocation::Local;
        record3.duration_ms = 500;
        history.record(record3);

        let stats = history.stats();
        assert_eq!(stats.total_builds, 3);
        assert_eq!(stats.success_count, 2);
        assert_eq!(stats.failure_count, 1);
        assert_eq!(stats.remote_count, 2);
        assert_eq!(stats.local_count, 1);
        assert_eq!(stats.avg_duration_ms, 1166); // (1000+2000+500)/3
    }

    #[test]
    fn test_stats_preserve_terminal_outcomes_across_command_kinds() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        // Exit 101 does not tell us whether compilation or assertions failed.
        let mut failing_test = make_build_record(1);
        failing_test.command =
            "env cargo test -p frankenterm-core some_test -- --nocapture".to_string();
        failing_test.exit_code = 101;
        history.record(failing_test);

        // A real build command that failed to compile — genuine build failure.
        let mut failing_build = make_build_record(2);
        failing_build.command = "cargo build --release".to_string();
        failing_build.exit_code = 1;
        history.record(failing_build);

        // A different nonzero test exit is also a failed command.
        let mut test_compile_error = make_build_record(3);
        test_compile_error.command = "cargo test --workspace".to_string();
        test_compile_error.exit_code = 1;
        history.record(test_compile_error);

        // A passing test command.
        let mut passing_test = make_build_record(4);
        passing_test.command = "cargo nextest run".to_string();
        passing_test.exit_code = 0;
        history.record(passing_test);

        let stats = history.stats();
        assert_eq!(stats.total_builds, 4);
        assert_eq!(
            stats.success_count, 1,
            "only a successful terminal command belongs in the success numerator"
        );
        assert_eq!(stats.failure_count, 3);
    }

    #[test]
    fn test_stats_never_promote_nonzero_exits_to_success() {
        let _guard = test_guard!();
        for command in [
            "cargo test",
            "cargo bench",
            "cargo nextest run",
            "bun test",
            "cargo build",
            "cargo check",
            "env cargo test --workspace",
        ] {
            let history = BuildHistory::new(256);
            for exit_code in 0..=255 {
                let mut record = make_build_record(exit_code as u64);
                record.command = command.to_string();
                record.exit_code = exit_code;
                history.record(record);
            }
            let stats = history.stats();
            assert_eq!(stats.total_builds, 256, "{command}");
            assert_eq!(stats.success_count, 1, "{command}");
            assert_eq!(stats.failure_count, 255, "{command}");
            assert_eq!(history.recent(1)[0].exit_code, 255);
        }
    }

    #[test]
    fn test_empty_history() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        assert!(history.recent(10).is_empty());
        assert!(history.by_worker("any", 10).is_empty());

        let stats = history.stats();
        assert_eq!(stats.total_builds, 0);
        assert_eq!(stats.avg_duration_ms, 0);
    }

    #[test]
    fn test_next_id() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        // IDs use a timestamp-based epoch, so we verify monotonic sequence
        // rather than exact values.
        let id1 = history.next_id();
        let id2 = history.next_id();
        let id3 = history.next_id();
        assert!(id1 > 0, "first ID should be positive");
        assert_eq!(id2, id1 + 1, "IDs should be sequential");
        assert_eq!(id3, id2 + 1, "IDs should be sequential");
    }

    #[test]
    fn test_try_start_active_build_blocks_same_project_on_same_worker() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        let first = history.try_start_active_build(
            "proj-a".to_string(),
            "worker-1".to_string(),
            "cargo test".to_string(),
            1111,
            2,
            BuildLocation::Remote,
        );
        assert!(first.is_some(), "first active build should be registered");

        let second = history.try_start_active_build(
            "proj-a".to_string(),
            "worker-1".to_string(),
            "cargo test".to_string(),
            2222,
            2,
            BuildLocation::Remote,
        );
        assert!(
            second.is_none(),
            "same project on same worker must be rejected"
        );

        let different_worker = history.try_start_active_build(
            "proj-a".to_string(),
            "worker-2".to_string(),
            "cargo test".to_string(),
            3333,
            2,
            BuildLocation::Remote,
        );
        assert!(
            different_worker.is_some(),
            "same project on a different worker should still be allowed"
        );

        let different_project = history.try_start_active_build(
            "proj-b".to_string(),
            "worker-1".to_string(),
            "cargo test".to_string(),
            4444,
            2,
            BuildLocation::Remote,
        );
        assert!(
            different_project.is_some(),
            "different project on the same worker should still be allowed"
        );
    }

    #[test]
    fn test_active_workers_for_project_tracks_current_workers() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        history.start_active_build(
            "proj-a".to_string(),
            "worker-1".to_string(),
            "cargo build".to_string(),
            1111,
            2,
            BuildLocation::Remote,
        );
        history.start_active_build(
            "proj-a".to_string(),
            "worker-2".to_string(),
            "cargo build".to_string(),
            2222,
            2,
            BuildLocation::Remote,
        );
        history.start_active_build(
            "proj-b".to_string(),
            "worker-3".to_string(),
            "cargo build".to_string(),
            3333,
            2,
            BuildLocation::Remote,
        );

        let active_workers = history.active_workers_for_project("proj-a");
        assert_eq!(active_workers.len(), 2);
        assert!(active_workers.contains("worker-1"));
        assert!(active_workers.contains("worker-2"));
        assert!(!active_workers.contains("worker-3"));
    }

    #[test]
    fn test_cancel_active_build_records_cancellation_metadata() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);
        let active = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo test".to_string(),
            0,
            4,
            BuildLocation::Remote,
        );

        let metadata = BuildCancellationMetadata {
            operation_id: "cancel-1".to_string(),
            origin: "timeout".to_string(),
            reason_code: "timeout".to_string(),
            decision_path: vec![
                "requested".to_string(),
                "term_sent".to_string(),
                "remote_kill_sent".to_string(),
                "completed".to_string(),
            ],
            escalation_stage: "remote_kill".to_string(),
            escalation_count: 1,
            remote_kill_attempted: true,
            cleanup_ok: true,
            history_cancelled: true,
            final_state: "completed".to_string(),
            worker_health: Some(rch_common::BuildCancellationWorkerHealth {
                status: "healthy".to_string(),
                speed_score: 91.2,
                used_slots: 0,
                available_slots: 8,
                pressure_state: "healthy".to_string(),
                pressure_reason_code: "healthy".to_string(),
            }),
        };

        let cancelled = history
            .cancel_active_build(active.id, None, Some(metadata.clone()))
            .expect("cancelled build record");
        assert_eq!(cancelled.exit_code, 130);
        assert_eq!(
            cancelled
                .cancellation
                .as_ref()
                .expect("cancellation metadata")
                .operation_id,
            metadata.operation_id
        );
        assert!(history.active_build(active.id).is_none());

        let recent = history.recent(1);
        assert_eq!(recent.len(), 1);
        assert_eq!(
            recent[0]
                .cancellation
                .as_ref()
                .expect("persisted cancellation metadata")
                .escalation_stage,
            "remote_kill"
        );
    }

    #[test]
    fn test_record_build_heartbeat_updates_progress_metadata() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);
        let build = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo build".to_string(),
            1234,
            4,
            BuildLocation::Remote,
        );
        let initial_progress_at = build.last_progress_at.clone();

        let updated = history
            .record_build_heartbeat(BuildHeartbeatRequest {
                build_id: build.id,
                worker_id: rch_common::WorkerId::new("worker-a"),
                hook_pid: Some(1234),
                local_wrapper_id: Some("rchw-test".to_string()),
                remote_pgid_file: Some("/tmp/rch/proj/hash/.rch-run/1.pgid".to_string()),
                room_held: false,
                phase: BuildHeartbeatPhase::Execute,
                detail: Some("Compiling".to_string()),
                progress_counter: Some(3),
                progress_percent: Some(25.0),
            })
            .expect("active build should be updated");

        assert_eq!(updated.heartbeat_phase, BuildHeartbeatPhase::Execute);
        assert_eq!(updated.heartbeat_counter, 3);
        assert_eq!(updated.heartbeat_percent, Some(25.0));
        assert_eq!(updated.heartbeat_count, 1);
        assert_eq!(
            updated.remote_pgid_file.as_deref(),
            Some("/tmp/rch/proj/hash/.rch-run/1.pgid")
        );
        assert_ne!(updated.last_progress_at, initial_progress_at);
    }

    #[test]
    fn heartbeat_progress_is_durable_on_identity_phase_or_interval_only() {
        let _guard = test_guard!();
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        std::fs::write(&path, b"").unwrap();
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let build = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo build".to_string(),
            1234,
            4,
            BuildLocation::Remote,
        );
        let ownership = path.with_extension("ownership.json");
        let beat = |counter, phase| BuildHeartbeatRequest {
            build_id: build.id,
            worker_id: rch_common::WorkerId::new("worker-a"),
            hook_pid: Some(1234),
            local_wrapper_id: None,
            remote_pgid_file: None,
            room_held: false,
            phase,
            detail: None,
            progress_counter: Some(counter),
            progress_percent: None,
        };

        history
            .record_build_heartbeat(beat(1, BuildHeartbeatPhase::Execute))
            .unwrap();
        let first = std::fs::read(&ownership).unwrap();
        history
            .record_build_heartbeat(beat(2, BuildHeartbeatPhase::Execute))
            .unwrap();
        assert_eq!(
            std::fs::read(&ownership).unwrap(),
            first,
            "progress-only beat was fsynced"
        );
        assert_eq!(history.active_build(build.id).unwrap().heartbeat_counter, 2);

        history
            .record_build_heartbeat(beat(3, BuildHeartbeatPhase::SyncDown))
            .unwrap();
        assert_ne!(
            std::fs::read(&ownership).unwrap(),
            first,
            "phase change must be durable"
        );
    }

    #[test]
    fn ownership_timing_distinguishes_progress_revalidation_and_failed_writes() {
        let dir = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let history = BuildHistory::new(10).with_persistence(dir.path().join("history.jsonl"));
        let build = history
            .try_start_active_build(
                "project".into(),
                "worker".into(),
                "cargo check".into(),
                0,
                1,
                BuildLocation::Remote,
            )
            .unwrap();
        let beat = |phase| BuildHeartbeatRequest {
            build_id: build.id,
            worker_id: WorkerId::new("worker"),
            hook_pid: None,
            local_wrapper_id: None,
            remote_pgid_file: None,
            room_held: false,
            phase,
            detail: None,
            progress_counter: Some(1),
            progress_percent: None,
        };
        let timed = || OwnershipTiming::new("heartbeat", build.id);

        // A progress update may run while another operation holds the edit
        // gate. It neither requests a sequence nor waits for the writer.
        let mut progress = timed();
        let gate = history.journal.edit();
        history
            .update_heartbeat(beat(BuildHeartbeatPhase::SyncUp), None, &mut progress)
            .unwrap();
        drop(gate);
        assert_eq!(progress.sequence, None);
        assert_eq!(progress.durability_wait, Duration::ZERO);

        // A phase change must reacquire the gate and revalidate the owner.
        // Charge the wait to the original request, even on a failed commit.
        let mut changed = timed();
        history
            .update_heartbeat(beat(BuildHeartbeatPhase::Execute), None, &mut changed)
            .unwrap();
        assert_eq!(changed.sequence, Some(2));
        assert_eq!(history.journal.writer.progress.lock().unwrap().durable, 2);
        history
            .fail_after_ownership_rename
            .store(true, Ordering::SeqCst);
        let mut failed = timed();
        assert!(
            history
                .update_heartbeat(beat(BuildHeartbeatPhase::SyncDown), None, &mut failed)
                .is_none()
        );
        assert_eq!(failed.sequence, Some(3));
        assert_eq!(history.journal.writer.progress.lock().unwrap().durable, 2);
        assert!(history.ownership_failed());
        assert!(history.active.try_write().is_ok());
        assert!(history.journal.edit.try_lock().is_ok());
    }

    #[test]
    fn terminal_receipts_are_bounded_by_age_then_count() {
        let receipt = |id: u64, completed: DateTime<Utc>| {
            let mut record = make_build_record(id);
            record.completed_at = completed.to_rfc3339();
            (
                id,
                TerminalOwnership {
                    source_topology_mismatch: None,
                    record,
                    local_wrapper_id: None,
                    preparation_only: false,
                    pending_disk_fault: None,
                    unapplied_disk_fault: None,
                },
            )
        };
        let now = Utc::now();
        let mut terminal: HashMap<_, _> = (1..=MAX_TERMINAL_RECEIPTS as u64 + 10)
            .map(|id| receipt(id, now - ChronoDuration::seconds(id as i64)))
            .collect();
        terminal.extend([receipt(9_999, now - ChronoDuration::days(4))]);
        prune_terminal_receipts(&mut terminal, now, &HashSet::new());
        assert_eq!(terminal.len(), MAX_TERMINAL_RECEIPTS);
        assert!(!terminal.contains_key(&9_999), "expired receipt kept");
        assert!(terminal.contains_key(&1), "newest receipt dropped");
        assert!(
            !terminal.contains_key(&(MAX_TERMINAL_RECEIPTS as u64 + 10)),
            "oldest kept"
        );
    }

    #[test]
    fn queued_retry_predecessor_survives_receipt_age_and_count_limits() {
        let now = Utc::now();
        let previous_id = MAX_TERMINAL_RECEIPTS as u64 + 10;
        let mut terminal: HashMap<_, _> = (1..=previous_id)
            .map(|id| {
                let mut record = make_build_record(id);
                record.completed_at = if id == previous_id {
                    now - ChronoDuration::days(4)
                } else {
                    now - ChronoDuration::seconds(id as i64)
                }
                .to_rfc3339();
                (
                    id,
                    TerminalOwnership {
                        record,
                        local_wrapper_id: None,
                        preparation_only: false,
                        source_topology_mismatch: None,
                        pending_disk_fault: None,
                        unapplied_disk_fault: None,
                    },
                )
            })
            .collect();
        prune_terminal_receipts(&mut terminal, now, &HashSet::from([previous_id]));
        assert_eq!(terminal.len(), MAX_TERMINAL_RECEIPTS);
        assert!(terminal.contains_key(&previous_id));
        assert!(terminal.contains_key(&1));
        assert!(!terminal.contains_key(&(previous_id - 1)));
        // Once the successor leaves the bounded queue, normal retention applies.
        prune_terminal_receipts(&mut terminal, now, &HashSet::new());
        assert!(!terminal.contains_key(&previous_id));
    }

    #[tokio::test]
    async fn disk_fault_intent_is_owned_durable_and_cannot_be_replaced_by_a_retry() {
        let temporary = TempDir::new().unwrap();
        let path = temporary.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let build = history.start_active_build_with_wrapper(
            "project".into(),
            "worker".into(),
            "cargo build".into(),
            12345,
            Some("owner".into()),
            2,
            BuildLocation::Remote,
        );
        let completion = || BuildCompletion {
            exit_code: 101,
            duration_ms: Some(10),
            bytes_transferred: None,
            disk_peak_output_bytes: None,
            disk_peak_growth_bytes: None,
            disk_observation: None,
            timing: None,
            cancellation: None,
        };
        for (worker, wrapper, roots) in [
            ("other-worker", "owner", vec!["/build-volume/rch".into()]),
            ("worker", "other-owner", vec!["/build-volume/rch".into()]),
            ("worker", "owner", vec!["../relative".into()]),
        ] {
            assert!(
                history
                    .complete_durable_with_disk_fault(
                        build.id,
                        worker,
                        Some(wrapper),
                        completion(),
                        Some(roots),
                        false,
                    )
                    .is_err()
            );
            assert!(history.active_build(build.id).is_some());
            assert!(!history.has_pending_disk_fault("worker"));
        }
        history
            .complete_durable_with_disk_fault(
                build.id,
                "worker",
                Some("owner"),
                completion(),
                Some(vec!["/build-volume/rch".into(), "/build-volume/rch".into()]),
                false,
            )
            .unwrap()
            .unwrap();
        let fault = history.pending_disk_fault(build.id).unwrap();
        assert_eq!(fault.roots, ["/build-volume/rch"]);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(restored.active_build(build.id).is_none());
        assert_eq!(restored.pending_disk_fault(build.id), Some(fault.clone()));
        assert!(
            restored
                .complete_durable_with_disk_fault(
                    build.id,
                    "worker",
                    Some("owner"),
                    completion(),
                    Some(vec!["../untrusted-retry".into()]),
                    false,
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(restored.pending_disk_fault(build.id), Some(fault.clone()));
        assert!(
            restored
                .acknowledge_disk_fault(build.id, "wrong-incident")
                .is_err()
        );
        restored
            .acknowledge_disk_fault(build.id, &fault.incident_id)
            .unwrap();
        restored
            .acknowledge_disk_fault(build.id, &fault.incident_id)
            .unwrap();
        let acknowledged = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(acknowledged.pending_disk_faults().is_empty());
        assert!(acknowledged.has_terminal_build(build.id));
    }

    #[tokio::test]
    async fn disk_fault_pending_receipt_survives_retention_and_uncertain_acknowledgment() {
        let temporary = TempDir::new().unwrap();
        let path = temporary.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let build = history.start_active_build_with_wrapper(
            "project".into(),
            "worker".into(),
            "gcc main.c".into(),
            12345,
            Some("owner".into()),
            1,
            BuildLocation::Remote,
        );
        history
            .complete_durable_with_disk_fault(
                build.id,
                "worker",
                Some("owner"),
                BuildCompletion {
                    exit_code: 1,
                    duration_ms: None,
                    bytes_transferred: None,
                    disk_peak_output_bytes: None,
                    disk_peak_growth_bytes: None,
                    disk_observation: None,
                    timing: None,
                    cancellation: None,
                },
                Some(vec!["/build-volume/rch".into()]),
                false,
            )
            .unwrap();
        // A fault that was never delivered cannot expire as routine history.
        {
            let mut terminal = history.terminal.write().unwrap();
            prune_terminal_receipts(
                &mut terminal,
                Utc::now() + ChronoDuration::days(4),
                &HashSet::new(),
            );
            assert!(terminal.contains_key(&build.id));
        }
        let fault = history.pending_disk_fault(build.id).unwrap();
        history
            .fail_after_ownership_rename
            .store(true, Ordering::SeqCst);
        assert!(
            history
                .acknowledge_disk_fault(build.id, &fault.incident_id)
                .is_err()
        );
        assert!(history.ownership_failed());
        assert!(history.has_pending_disk_fault("worker"));
        // The renamed file may have committed. Only a restart resolves that
        // uncertainty; it must not resurrect an active owner or duplicate ID.
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(!restored.has_pending_disk_fault("worker"));
        assert!(restored.has_terminal_build(build.id));
        assert!(restored.active_builds().is_empty());
    }

    #[tokio::test]
    async fn disk_fault_pending_intent_fences_transient_healthy_admission_until_acknowledged() {
        let temporary = TempDir::new().unwrap();
        let path = temporary.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let failed = history.start_active_build_with_wrapper(
            "failed-project".into(),
            "worker".into(),
            "cargo build".into(),
            12345,
            Some("failed-owner".into()),
            2,
            BuildLocation::Remote,
        );
        let running = history.start_active_build_with_wrapper(
            "running-project".into(),
            "worker".into(),
            "cargo build".into(),
            12346,
            Some("running-owner".into()),
            7,
            BuildLocation::Remote,
        );
        history
            .complete_durable_with_disk_fault(
                failed.id,
                "worker",
                Some("failed-owner"),
                BuildCompletion {
                    exit_code: 101,
                    duration_ms: None,
                    bytes_transferred: None,
                    disk_peak_output_bytes: None,
                    disk_peak_growth_bytes: None,
                    disk_observation: None,
                    timing: None,
                    cancellation: None,
                },
                Some(vec!["/build-volume/rch".into()]),
                false,
            )
            .unwrap()
            .unwrap();
        let fault = history.pending_disk_fault(failed.id).unwrap();
        let durable_before = std::fs::read(path.with_extension("ownership.json")).unwrap();
        let attempt = |history: &BuildHistory| {
            history.try_start_active_build_with_wrapper(
                "new-project".into(),
                "worker".into(),
                "cargo build".into(),
                12347,
                Some("new-owner".into()),
                4,
                BuildLocation::Remote,
            )
        };
        // This is the race's exact admission boundary: a stale healthy
        // selection reaches history while the completed fault is waiting for
        // the bypass-store lock. No lifecycle flag is trusted by this fence.
        assert!(attempt(&history).unwrap().is_none());
        let held = history.active_builds();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].id, running.id);
        assert_eq!(held[0].slots, 7, "another build's reservation stays owned");
        assert_eq!(
            std::fs::read(path.with_extension("ownership.json")).unwrap(),
            durable_before
        );
        assert_eq!(history.pending_disk_fault(failed.id), Some(fault.clone()));

        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(
            attempt(&restored).unwrap().is_none(),
            "restart preserves the admission fence"
        );
        restored
            .acknowledge_disk_fault(failed.id, &fault.incident_id)
            .unwrap();
        let admitted = attempt(&restored).unwrap().unwrap();
        assert_eq!(admitted.local_wrapper_id.as_deref(), Some("new-owner"));
        assert_eq!(restored.active_build(running.id).unwrap().slots, 7);
        assert_eq!(restored.active_builds().len(), 2);
    }

    #[test]
    fn test_record_build_heartbeat_rejects_worker_mismatch() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);
        let build = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo check".to_string(),
            9999,
            2,
            BuildLocation::Remote,
        );

        let updated = history.record_build_heartbeat(BuildHeartbeatRequest {
            build_id: build.id,
            worker_id: rch_common::WorkerId::new("worker-b"),
            hook_pid: Some(9999),
            local_wrapper_id: None,
            remote_pgid_file: None,
            room_held: false,
            phase: BuildHeartbeatPhase::Execute,
            detail: Some("Unexpected".to_string()),
            progress_counter: Some(1),
            progress_percent: Some(10.0),
        });
        assert!(
            updated.is_none(),
            "mismatched worker heartbeat must be ignored"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mod heartbeat_identity {
        use super::*;

        struct OwnedWrapper(std::process::Child);

        impl OwnedWrapper {
            fn start() -> Self {
                Self(
                    std::process::Command::new("/bin/sleep")
                        .arg("60")
                        .spawn()
                        .unwrap(),
                )
            }

            fn assert_running(&mut self) {
                assert!(self.0.try_wait().unwrap().is_none());
            }
        }

        impl Drop for OwnedWrapper {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        fn register(history: &BuildHistory, pid: u32) -> ActiveBuildState {
            history.start_active_build_with_wrapper(
                "heartbeat-owner-project".to_owned(),
                "heartbeat-owner-worker".to_owned(),
                "controlled heartbeat fixture".to_owned(),
                pid,
                Some("exact-heartbeat-wrapper".to_owned()),
                2,
                BuildLocation::Remote,
            )
        }

        fn heartbeat(build: &ActiveBuildState, pid: Option<u32>) -> BuildHeartbeatRequest {
            BuildHeartbeatRequest {
                build_id: build.id,
                worker_id: rch_common::WorkerId::new(&build.worker_id),
                hook_pid: pid,
                local_wrapper_id: build.local_wrapper_id.clone(),
                remote_pgid_file: Some("/tmp/rch/heartbeat-owner/.rch-run/owned.pgid".to_owned()),
                room_held: false,
                phase: BuildHeartbeatPhase::Execute,
                detail: Some("owned wrapper making progress".to_owned()),
                progress_counter: Some(3),
                progress_percent: Some(25.0),
            }
        }

        fn persistent_history(root: &TempDir) -> (BuildHistory, PathBuf) {
            let path = root.path().join("history.jsonl");
            std::fs::write(&path, b"").unwrap();
            (BuildHistory::new(10).with_persistence(path.clone()), path)
        }

        fn persist_process_identity(
            history: &BuildHistory,
            build_id: u64,
            identity: Option<String>,
        ) {
            let edit = history.journal.edit();
            let mut active = history.active.write().unwrap();
            active.get_mut(&build_id).unwrap().hook_process_identity = identity;
            history.persist_ownership(active, edit, None).unwrap();
        }

        fn assert_unchanged(history: &BuildHistory, before: &ActiveBuildState) {
            let after = history.active_build(before.id).unwrap();
            assert_eq!(
                serde_json::to_value(&after).unwrap(),
                serde_json::to_value(before).unwrap()
            );
            assert_eq!(after.started_at_mono, before.started_at_mono);
            assert_eq!(after.last_heartbeat_mono, before.last_heartbeat_mono);
            assert_eq!(after.last_progress_mono, before.last_progress_mono);
        }

        #[test]
        fn live_heartbeat_preserves_established_process_identity() {
            let mut owner = OwnedWrapper::start();
            let history = BuildHistory::new(10);
            let build = register(&history, owner.0.id());
            let identity = process_identity(owner.0.id()).unwrap();
            assert_eq!(
                build.hook_process_identity.as_deref(),
                Some(identity.as_str())
            );

            let updated = history
                .record_build_heartbeat(heartbeat(&build, Some(owner.0.id())))
                .unwrap();
            assert_eq!(updated.hook_process_identity, Some(identity));
            assert_eq!(updated.hook_pid, build.hook_pid);
            assert_eq!(updated.local_wrapper_id, build.local_wrapper_id);
            assert_eq!(updated.heartbeat_counter, 3);
            assert_eq!(updated.heartbeat_count, 1);
            assert_eq!(updated.heartbeat_phase, BuildHeartbeatPhase::Execute);
            owner.assert_running();
        }

        #[test]
        fn heartbeat_cannot_replace_wrapper_pid_even_with_exact_wrapper_id() {
            let mut owner = OwnedWrapper::start();
            let mut unrelated = OwnedWrapper::start();
            let root = TempDir::new().unwrap();
            let (history, path) = persistent_history(&root);
            let build = register(&history, owner.0.id());
            let journal = std::fs::read(path.with_extension("ownership.json")).unwrap();

            assert!(
                history
                    .record_build_heartbeat(heartbeat(&build, Some(unrelated.0.id())))
                    .is_none()
            );
            assert_unchanged(&history, &build);
            assert_eq!(
                std::fs::read(path.with_extension("ownership.json")).unwrap(),
                journal
            );
            owner.assert_running();
            unrelated.assert_running();
        }

        #[test]
        fn delayed_recovered_heartbeat_rejects_modelled_pid_reuse_without_adoption() {
            let mut unrelated = OwnedWrapper::start();
            let actual = process_identity(unrelated.0.id()).unwrap();
            use rch_common::process_identity::{ProcessIdentity, ProcessStart};
            let mut prior = ProcessIdentity::from_record(&actual).unwrap();
            match &mut prior.start {
                ProcessStart::Linux { ticks } => *ticks = if *ticks > 0 { *ticks - 1 } else { 1 },
                ProcessStart::Darwin { microseconds, .. } => {
                    *microseconds = (*microseconds + 1) % 1_000_000;
                }
            }
            let prior_identity = prior.to_record().unwrap();
            assert_ne!(prior_identity, actual);

            let root = TempDir::new().unwrap();
            let (history, path) = persistent_history(&root);
            let build = register(&history, unrelated.0.id());
            // Model PID reuse by recording the prior owner's distinct start
            // marker (only microseconds on Darwin). The current occupant is live;
            // this test does not claim to force operating-system PID reuse.
            persist_process_identity(&history, build.id, Some(prior_identity));
            drop(history);
            let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
            let before = recovered.active_build(build.id).unwrap();
            assert!(before.recovered);
            let journal = std::fs::read(path.with_extension("ownership.json")).unwrap();

            for pid in [Some(unrelated.0.id()), None] {
                assert!(
                    recovered
                        .record_build_heartbeat(heartbeat(&before, pid))
                        .is_none(),
                    "a delayed heartbeat must not authorize the current PID occupant"
                );
                assert_unchanged(&recovered, &before);
                assert_eq!(
                    std::fs::read(path.with_extension("ownership.json")).unwrap(),
                    journal
                );
            }
            assert_eq!(process_identity(unrelated.0.id()).unwrap(), actual);
            unrelated.assert_running();
        }

        #[test]
        fn recovered_heartbeat_accepts_matching_live_process_without_rebinding() {
            let mut owner = OwnedWrapper::start();
            let root = TempDir::new().unwrap();
            let (history, path) = persistent_history(&root);
            let build = register(&history, owner.0.id());
            assert!(build.hook_process_identity.is_some());
            drop(history);
            let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
            assert!(recovered.active_build(build.id).unwrap().recovered);

            let updated = recovered
                .record_build_heartbeat(heartbeat(&build, Some(owner.0.id())))
                .unwrap();
            assert_eq!(updated.hook_process_identity, build.hook_process_identity);
            assert_eq!(updated.hook_pid, build.hook_pid);
            assert_eq!(updated.local_wrapper_id, build.local_wrapper_id);
            assert!(updated.recovered);
            assert_eq!(updated.heartbeat_count, 1);
            drop(recovered);

            let reopened = BuildHistory::load_from_file(&path, 10).unwrap();
            let persisted = reopened.active_build(build.id).unwrap();
            assert_eq!(persisted.hook_process_identity, build.hook_process_identity);
            assert_eq!(persisted.heartbeat_count, 1);
            assert_eq!(persisted.heartbeat_counter, 3);
            owner.assert_running();
        }

        #[test]
        fn heartbeat_never_captures_identity_for_preexisting_unverified_pid() {
            let mut unrelated = OwnedWrapper::start();
            let history = BuildHistory::new(10);
            let build = register(&history, unrelated.0.id());
            persist_process_identity(&history, build.id, None);
            let before = history.active_build(build.id).unwrap();
            assert!(!before.recovered);

            let _ = history.record_build_heartbeat(heartbeat(&before, Some(unrelated.0.id())));
            let after = history.active_build(build.id).unwrap();
            assert!(after.hook_process_identity.is_none());
            assert_eq!(after.hook_pid, before.hook_pid);
            assert!(!after.recovered);
            unrelated.assert_running();
        }

        #[test]
        fn recovered_heartbeat_refuses_missing_process_identity() {
            let mut unrelated = OwnedWrapper::start();
            let root = TempDir::new().unwrap();
            let (history, path) = persistent_history(&root);
            let build = register(&history, unrelated.0.id());
            persist_process_identity(&history, build.id, None);
            drop(history);
            let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
            let before = recovered.active_build(build.id).unwrap();
            assert!(before.recovered);
            let journal = std::fs::read(path.with_extension("ownership.json")).unwrap();

            assert!(
                recovered
                    .record_build_heartbeat(heartbeat(&before, Some(unrelated.0.id())))
                    .is_none()
            );
            assert_unchanged(&recovered, &before);
            assert_eq!(
                std::fs::read(path.with_extension("ownership.json")).unwrap(),
                journal
            );
            unrelated.assert_running();
        }
    }

    #[test]
    fn test_record_stuck_detector_snapshot_updates_active_build() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);
        let build = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo test".to_string(),
            4321,
            6,
            BuildLocation::Remote,
        );

        let updated = history
            .record_stuck_detector_snapshot(
                build.id,
                StuckDetectorSnapshot {
                    hook_alive: false,
                    heartbeat_stale: true,
                    progress_stale: true,
                    confidence: 0.91,
                    build_age_secs: 140,
                    slots_owned: 6,
                },
            )
            .expect("active build should exist");

        assert!(!updated.detector_hook_alive);
        assert!(updated.detector_heartbeat_stale);
        assert!(updated.detector_progress_stale);
        assert_eq!(updated.detector_confidence, 0.91);
        assert_eq!(updated.detector_build_age_secs, 140);
        assert_eq!(updated.detector_slots_owned, 6);
        assert!(updated.detector_last_evaluated_at.is_some());
    }

    #[tokio::test]
    async fn test_thread_safety() {
        use std::sync::Arc;

        let history = Arc::new(BuildHistory::new(100));

        let handles: Vec<_> = (0..10)
            .map(|i| {
                let h = Arc::clone(&history);
                tokio::spawn(async move {
                    for j in 0..10 {
                        h.record(make_build_record((i * 10 + j) as u64));
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.await.unwrap();
        }

        let recent = history.recent(200);
        assert_eq!(recent.len(), 100); // All 100 recorded
    }

    #[tokio::test]
    async fn test_persisted_stats_do_not_invent_compilation_success() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let exits = [0, 1, 101, 130, 137, 143];
        for (id, exit_code) in exits.into_iter().enumerate() {
            let mut record = make_build_record(id as u64);
            record.command = "cargo test".to_string();
            record.exit_code = exit_code;
            if let Some(handle) = history.record(record) {
                handle.await.unwrap();
            }
        }
        let loaded = BuildHistory::load_from_file(&path, 10).unwrap();
        for stats in [history.stats(), loaded.stats()] {
            assert_eq!(stats.total_builds, exits.len());
            assert_eq!(stats.success_count, 1);
            assert_eq!(stats.failure_count, exits.len() - 1);
        }
        let persisted_exits: Vec<_> = loaded
            .recent(10)
            .iter()
            .rev()
            .map(|record| record.exit_code)
            .collect();
        assert_eq!(persisted_exits, exits);
    }

    #[tokio::test]
    async fn test_persistence_save_load() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");

        // Create and populate history
        let history = BuildHistory::new(5).with_persistence(path.clone());
        for i in 1..=3 {
            if let Some(handle) = history.record(make_build_record(i)) {
                handle.await.unwrap();
            }
        }

        // Load into new instance
        let loaded = BuildHistory::load_from_file(&path, 5).unwrap();
        let recent = loaded.recent(10);

        assert_eq!(recent.len(), 3);
        assert_eq!(recent[0].id, 3);
    }

    /// A torn append (disk full / crash mid multi-byte char) must cost one
    /// record, not the daemon's ability to start.
    #[tokio::test]
    async fn test_load_skips_non_utf8_line_instead_of_failing() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(5).with_persistence(path.clone());
        if let Some(handle) = history.record(make_build_record(1)) {
            handle.await.unwrap();
        }
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"{\"id\":2,\"command\":\"cargo build \xE2\x82\n");
        std::fs::write(&path, &bytes).unwrap();
        let history = BuildHistory::new(5).with_persistence(path.clone());
        if let Some(handle) = history.record(make_build_record(3)) {
            handle.await.unwrap();
        }

        let loaded = BuildHistory::load_from_file(&path, 5).unwrap();
        let ids: Vec<u64> = loaded.recent(10).iter().map(|record| record.id).collect();
        assert_eq!(ids, vec![3, 1]);
    }

    #[tokio::test]
    async fn test_persistence_append_mode() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");

        // First session
        {
            let history = BuildHistory::new(10).with_persistence(path.clone());
            if let Some(handle) = history.record(make_build_record(1)) {
                handle.await.unwrap();
            }
            if let Some(handle) = history.record(make_build_record(2)) {
                handle.await.unwrap();
            }
        }

        // Second session - load and add more
        {
            let history = BuildHistory::load_from_file(&path, 10).unwrap();
            // Use next_id to ensure we don't duplicate IDs
            let id = history.next_id();
            if let Some(handle) = history.record(make_build_record(id)) {
                handle.await.unwrap();
            }
        }

        // Third session - verify all records
        let history = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(history.len(), 3);
    }

    #[tokio::test]
    async fn test_compaction() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");

        // Create history with 3 records but capacity 2
        let history = BuildHistory::new(2).with_persistence(path.clone());
        for i in 1..=3 {
            if let Some(handle) = history.record(make_build_record(i)) {
                handle.await.unwrap();
            }
        }

        // Compact
        history.compact().unwrap();

        // Verify file only has 2 records
        let loaded = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(loaded.len(), 2);
    }

    #[tokio::test]
    async fn test_compaction_bounds_15000_records_atomically_preserving_newest() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let capacity = 500usize;
        let seeded_total = 15_000u64;

        // Seed 15,000 appended records on disk simulating an uncompacted daemon log.
        {
            let file = File::create(&path).unwrap();
            let mut writer = BufWriter::new(file);
            for id in 1..=seeded_total {
                serde_json::to_writer(&mut writer, &make_build_record(id)).unwrap();
                writer.write_all(b"\n").unwrap();
            }
            writer.flush().unwrap();
        }

        let history = BuildHistory::load_from_file(&path, capacity).unwrap();
        assert_eq!(history.len(), capacity);
        assert!(
            history.needs_compaction(),
            "loading 15,000 lines with capacity 500 must schedule compaction"
        );

        // Append 50 more records live while competing with compaction.
        let mut handles = Vec::new();
        for id in (seeded_total + 1)..=(seeded_total + 50) {
            if let Some(handle) = history.record(make_build_record(id)) {
                handles.push(handle);
            }
            if id == seeded_total + 25 {
                assert!(history.compact_if_needed().unwrap());
            }
        }
        for handle in handles {
            handle.await.unwrap();
        }

        history.compact().unwrap();
        assert!(!history.needs_compaction());

        // Verify the on-disk file is bounded to exactly `capacity` records and
        // preserves the newest 500 build IDs (14,551..=15,050) without duplicates.
        let raw_lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(raw_lines.len(), capacity);

        let loaded = BuildHistory::load_from_file(&path, 10_000).unwrap();
        assert_eq!(loaded.len(), capacity);
        let ids: Vec<u64> = loaded
            .recent(capacity)
            .into_iter()
            .rev()
            .map(|r| r.id)
            .collect();
        let expected_first = seeded_total + 50 - (capacity as u64) + 1;
        let expected: Vec<u64> = (expected_first..=(seeded_total + 50)).collect();
        assert_eq!(ids, expected);

        // No temporary compaction artifacts may remain in the directory.
        let leftover_temps: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "leftover temp files after compaction: {leftover_temps:?}"
        );
    }

    #[test]
    fn test_clear() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);
        history.record(make_build_record(1));
        history.record(make_build_record(2));

        assert_eq!(history.len(), 2);

        history.clear();

        assert_eq!(history.len(), 0);
        assert!(history.is_empty());
    }

    // =========================================================================
    // Queue Tests
    // =========================================================================

    fn complete_retry_attempt(history: &BuildHistory, worker: &str, wrapper: &str) -> BuildRecord {
        let attempt = history
            .try_start_active_build_with_wrapper(
                "retry-project".into(),
                worker.into(),
                "cargo build".into(),
                0,
                Some(wrapper.into()),
                2,
                BuildLocation::Remote,
            )
            .unwrap()
            .unwrap();
        history
            .complete_durable(
                attempt.id,
                worker,
                Some(wrapper),
                BuildCompletion {
                    exit_code: 137,
                    duration_ms: Some(17),
                    bytes_transferred: Some(23),
                    disk_peak_output_bytes: None,
                    disk_peak_growth_bytes: None,
                    disk_observation: None,
                    timing: None,
                    cancellation: None,
                },
            )
            .unwrap()
            .unwrap()
            .1
    }

    fn enqueue_retry_attempt(
        history: &BuildHistory,
    ) -> Result<(QueuedBuildState, QueuedWaiterClaim), QueueRefusal> {
        history.enqueue_selection_build(
            "retry-project".into(),
            "cargo build".into(),
            observable_test_process_id(),
            2,
            Some("retrying".into()),
            QueueSelectionContract {
                digest: [7; 32],
                timeout_secs: 45,
            },
            Duration::ZERO,
        )
    }

    #[tokio::test]
    async fn queued_retry_predecessor_survives_publication_restart_and_owned_admission() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let previous = complete_retry_attempt(&history, "worker", "retrying");
        let (queued, claim) = enqueue_retry_attempt(&history).unwrap();
        assert_eq!(queued.previous_attempt_id, Some(previous.id));
        assert!(
            matches!(
                enqueue_retry_attempt(&history),
                Err(QueueRefusal::InvalidOwner)
            ),
            "duplicate waiter rejected"
        );
        assert!(
            history
                .try_start_active_build_with_wrapper(
                    "retry-project".into(),
                    "worker".into(),
                    "cargo build".into(),
                    observable_test_process_id(),
                    Some("retrying".into()),
                    2,
                    BuildLocation::Remote,
                )
                .unwrap()
                .is_none(),
            "a new request cannot consume the queued retry"
        );
        assert!(
            history
                .complete_durable(
                    previous.id,
                    "worker",
                    Some("retrying"),
                    disk_budget_completion(0),
                )
                .unwrap()
                .is_none()
        );
        assert!(history.owns_queued_waiter(&claim));

        // A busy fleet can prune hundreds of ordinary receipts while a retry
        // waits. Neither that pruning nor unrelated ownership writes may erase
        // the predecessor required to recover this later queue safely.
        history
            .terminal
            .write()
            .unwrap()
            .get_mut(&previous.id)
            .unwrap()
            .record
            .completed_at = (Utc::now() - ChronoDuration::days(4)).to_rfc3339();
        complete_retry_attempt(&history, "other-worker", "other-wrapper");
        assert!(history.terminal_build(previous.id, "retrying").is_some());
        assert!(history.queued_build(queued.id).is_some());
        drop(history);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(restored.terminal_build(previous.id, "retrying").is_some());
        assert_eq!(
            restored
                .queued_build(queued.id)
                .unwrap()
                .previous_attempt_id,
            Some(previous.id)
        );
        let (_, resumed) = restored
            .resume_queued_build("retrying", observable_test_process_id(), &[7; 32])
            .unwrap();
        let current = restored
            .try_start_active_build_with_waiter(
                "retry-project".into(),
                "worker".into(),
                "cargo build".into(),
                observable_test_process_id(),
                Some("retrying".into()),
                2,
                BuildLocation::Remote,
                Some(&resumed),
                DiskHeadroomAdmission::default(),
                None,
            )
            .unwrap()
            .unwrap();
        assert_ne!(current.id, previous.id);
        assert_eq!(restored.queue_depth(), 0);
        assert!(
            restored
                .complete_durable(
                    previous.id,
                    "worker",
                    Some("retrying"),
                    disk_budget_completion(0),
                )
                .unwrap()
                .is_none()
        );
        assert!(restored.active_build(current.id).is_some());
        let restarted = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(restarted.active_build(current.id).is_some());
        assert!(restarted.queued_build(queued.id).is_none());
    }

    #[tokio::test]
    async fn queued_retry_predecessor_requires_exact_evidence_and_preserves_cancellation() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let previous = complete_retry_attempt(&history, "worker", "retrying");
        assert!(
            history
                .enqueue_build(
                    "retry-project".into(),
                    "cargo build".into(),
                    0,
                    2,
                    Some("retrying".into()),
                )
                .is_none(),
            "legacy queue rows cannot authorize a retry"
        );
        let (queued, _) = enqueue_retry_attempt(&history).unwrap();
        let original: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path.with_extension("ownership.json")).unwrap())
                .unwrap();
        for scenario in [
            "legacy",
            "wrong-id",
            "wrong-project",
            "wrong-command",
            "no-contract",
            "missing-receipt",
        ] {
            let mut invalid = original.clone();
            match scenario {
                "legacy" => {
                    invalid["queued"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("previous_attempt_id");
                }
                "wrong-id" => {
                    invalid["queued"][0]["previous_attempt_id"] = serde_json::json!(previous.id + 1)
                }
                "wrong-project" => {
                    invalid["queued"][0]["project_id"] = serde_json::json!("different")
                }
                "wrong-command" => {
                    invalid["queued"][0]["command"] = serde_json::json!("cargo test")
                }
                "no-contract" => {
                    invalid["queued"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("selection_contract");
                }
                "missing-receipt" => invalid["completed"] = serde_json::json!([]),
                _ => unreachable!(),
            }
            let invalid_path = root.path().join(format!("{scenario}.jsonl"));
            std::fs::write(
                invalid_path.with_extension("ownership.json"),
                serde_json::to_vec(&invalid).unwrap(),
            )
            .unwrap();
            assert!(
                BuildHistory::load_from_file(&invalid_path, 10).is_err(),
                "{scenario}"
            );
        }
        assert!(matches!(
            history.cancel_wrapper("retrying").unwrap(),
            WrapperCancellation::BeforeStart
        ));
        assert!(history.queued_build(queued.id).is_none());
        assert!(history.terminal_build(previous.id, "retrying").is_some());
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(restored.wrapper_cancelled("retrying"));
        assert!(restored.queued_build(queued.id).is_none());
        assert!(matches!(
            enqueue_retry_attempt(&restored),
            Err(QueueRefusal::Cancelled)
        ));
        assert!(
            restored
                .complete_durable(
                    previous.id,
                    "worker",
                    Some("retrying"),
                    disk_budget_completion(0),
                )
                .unwrap()
                .is_none()
        );
        assert!(restored.wrapper_cancelled("retrying"));
    }

    #[tokio::test]
    async fn retry_cancellation_fences_delayed_admission_without_releasing_other_ownership() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let first = complete_retry_attempt(&history, "worker-a", "retrying");
        let latest = complete_retry_attempt(&history, "worker-b", "retrying");
        let other = disk_budget_admit(&history, "other", "worker-b", 40, 100.0).unwrap();
        let queued = history
            .enqueue_build(
                "queued".into(),
                "build".into(),
                0,
                1,
                Some("queued-owner".into()),
            )
            .unwrap();
        let WrapperCancellation::Completed(cancelled) = history.cancel_wrapper("retrying").unwrap()
        else {
            panic!("a completed wrapper must retain its exact terminal receipt");
        };
        assert_eq!(
            serde_json::to_value(&*cancelled).unwrap(),
            serde_json::to_value(&latest).unwrap()
        );
        assert!(history.wrapper_cancelled("retrying"));
        assert_eq!(history.reserved_disk_headroom_gib("worker-b"), 40);
        assert_eq!(history.active_build(other.id).unwrap().slots, 1);
        assert_eq!(history.queued_builds()[0].id, queued.id);
        assert!(history.terminal_build(first.id, "retrying").is_some());
        let durable = std::fs::read(path.with_extension("ownership.json")).unwrap();
        assert!(
            matches!(history.cancel_wrapper("retrying").unwrap(), WrapperCancellation::Completed(record) if record.id == latest.id)
        );
        assert_eq!(
            std::fs::read(path.with_extension("ownership.json")).unwrap(),
            durable
        );
        // A duplicate release remains idempotent; cancellation cannot consume
        // someone else's slots or budget to satisfy the old completion again.
        assert!(
            history
                .complete_durable(
                    latest.id,
                    "worker-b",
                    Some("retrying"),
                    BuildCompletion {
                        exit_code: 0,
                        duration_ms: None,
                        bytes_transferred: None,
                        disk_peak_output_bytes: None,
                        disk_peak_growth_bytes: None,
                        disk_observation: None,
                        timing: None,
                        cancellation: None,
                    }
                )
                .unwrap()
                .is_none()
        );
        drop(history);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(restored.wrapper_cancelled("retrying"));
        assert!(
            restored
                .try_start_active_build_with_wrapper(
                    "retry-project".into(),
                    "worker-c".into(),
                    "cargo build".into(),
                    0,
                    Some("retrying".into()),
                    2,
                    BuildLocation::Remote,
                )
                .unwrap()
                .is_none(),
            "a request delivered after cancellation must not acquire ownership"
        );
        assert_eq!(restored.reserved_disk_headroom_gib("worker-b"), 40);
        assert_eq!(restored.active_build(other.id).unwrap().slots, 1);
        assert_eq!(restored.queued_builds()[0].id, queued.id);
        assert_eq!(
            serde_json::to_value(restored.terminal_build(latest.id, "retrying").unwrap()).unwrap(),
            serde_json::to_value(&latest).unwrap()
        );
        assert!(
            restored
                .try_start_active_build_with_wrapper(
                    "retry-project".into(),
                    "worker-c".into(),
                    "cargo build".into(),
                    0,
                    Some("unrelated".into()),
                    2,
                    BuildLocation::Remote,
                )
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn retry_cancellation_racing_admission_identifies_the_current_attempt() {
        use std::sync::{Arc, Barrier};
        for _ in 0..16 {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let history = Arc::new(BuildHistory::new(10).with_persistence(path.clone()));
            let completed = complete_retry_attempt(&history, "old-worker", "retrying");
            let barrier = Arc::new(Barrier::new(2));
            let admitting = Arc::clone(&history);
            let admission_barrier = Arc::clone(&barrier);
            let task = std::thread::spawn(move || {
                admission_barrier.wait();
                admitting
                    .try_start_active_build_with_wrapper(
                        "retry-project".into(),
                        "new-worker".into(),
                        "cargo build".into(),
                        0,
                        Some("retrying".into()),
                        2,
                        BuildLocation::Remote,
                    )
                    .unwrap()
            });
            barrier.wait();
            let cancellation = history.cancel_wrapper("retrying").unwrap();
            let admitted = task.join().unwrap();
            drop(history);
            let restored = BuildHistory::load_from_file(&path, 10).unwrap();
            match cancellation {
                WrapperCancellation::Completed(record) => {
                    assert_eq!(record.id, completed.id);
                    assert!(admitted.is_none());
                    assert!(restored.wrapper_cancelled("retrying"));
                    assert!(restored.active_builds().is_empty());
                }
                WrapperCancellation::Active(id) => {
                    assert_eq!(admitted.unwrap().id, id);
                    assert_ne!(id, completed.id);
                    assert!(!restored.wrapper_cancelled("retrying"));
                    assert_eq!(restored.active_build(id).unwrap().worker_id, "new-worker");
                    assert_eq!(restored.active_build(id).unwrap().slots, 2);
                }
                _ => panic!("cancellation must fence the retry or identify its active attempt"),
            }
            assert!(restored.terminal_build(completed.id, "retrying").is_some());
        }
    }

    #[tokio::test]
    async fn retry_cancellation_uncertain_persistence_never_acknowledges_completion() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let completed = complete_retry_attempt(&history, "worker", "retrying");
        history
            .fail_after_ownership_rename
            .store(true, Ordering::SeqCst);
        assert!(history.cancel_wrapper("retrying").is_err());
        assert!(history.ownership_failed());
        assert!(history.cancel_wrapper("retrying").is_err());
        assert!(
            history
                .try_start_active_build_with_wrapper(
                    "project".into(),
                    "worker".into(),
                    "build".into(),
                    0,
                    Some("unrelated".into()),
                    1,
                    BuildLocation::Remote,
                )
                .unwrap()
                .is_none()
        );
        drop(history);
        let restored = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(restored.wrapper_cancelled("retrying"));
        assert!(
            matches!(restored.cancel_wrapper("retrying").unwrap(), WrapperCancellation::Completed(record) if record.id == completed.id)
        );
    }

    #[tokio::test]
    async fn retry_cancellation_full_journal_cannot_claim_a_completed_wrapper_is_fenced() {
        let history = BuildHistory::new(10);
        let completed = complete_retry_attempt(&history, "worker", "retrying");
        *history.cancelled_wrappers.write().unwrap() = (0..MAX_CANCELLED_WRAPPERS)
            .map(|id| format!("cancelled-{id}"))
            .collect();
        assert!(history.cancel_wrapper("retrying").is_err());
        assert!(!history.wrapper_cancelled("retrying"));
        assert!(history.terminal_build(completed.id, "retrying").is_some());
        assert!(history.active_builds().is_empty());
        assert!(!history.ownership_failed());
        assert!(matches!(
            history.cancel_wrapper("unknown").unwrap(),
            WrapperCancellation::NotQueued
        ));
    }

    #[test]
    fn queued_cancellation_survives_restart_and_blocks_only_same_wrapper() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        history
            .enqueue_build(
                "project".into(),
                "cargo build".into(),
                0,
                2,
                Some("cancelled".into()),
            )
            .unwrap();
        history
            .enqueue_build(
                "other".into(),
                "cargo build".into(),
                0,
                2,
                Some("other".into()),
            )
            .unwrap();
        assert!(matches!(
            history.cancel_wrapper("cancelled").unwrap(),
            WrapperCancellation::BeforeStart
        ));
        assert_eq!(history.queue_depth(), 1);
        assert!(matches!(
            history.cancel_wrapper("cancelled").unwrap(),
            WrapperCancellation::BeforeStart
        ));
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(recovered.wrapper_cancelled("cancelled"));
        assert!(
            recovered
                .try_start_active_build_with_wrapper(
                    "project".into(),
                    "worker".into(),
                    "cargo build".into(),
                    0,
                    Some("cancelled".into()),
                    2,
                    BuildLocation::Remote
                )
                .unwrap()
                .is_none()
        );
        assert!(
            recovered
                .try_start_active_build_with_wrapper(
                    "project".into(),
                    "worker".into(),
                    "cargo build".into(),
                    0,
                    Some("other".into()),
                    2,
                    BuildLocation::Remote
                )
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn active_wrapper_admission_has_exactly_one_live_owner() {
        use std::sync::{Arc, Barrier};

        for _ in 0..32 {
            let history = Arc::new(BuildHistory::new(10));
            let barrier = Arc::new(Barrier::new(3));
            let mut tasks = Vec::new();

            for (project, worker) in [("project-a", "worker-a"), ("project-b", "worker-b")] {
                let history = history.clone();
                let barrier = barrier.clone();
                tasks.push(std::thread::spawn(move || {
                    barrier.wait();
                    history
                        .try_start_active_build_with_wrapper(
                            project.into(),
                            worker.into(),
                            "cargo build".into(),
                            0,
                            Some("single-live-owner".into()),
                            2,
                            BuildLocation::Remote,
                        )
                        .unwrap()
                }));
            }

            barrier.wait();
            let admitted = tasks
                .into_iter()
                .filter_map(|task| task.join().unwrap())
                .collect::<Vec<_>>();

            assert_eq!(admitted.len(), 1);
            assert_eq!(history.active_builds().len(), 1);
            assert_eq!(
                history.active_builds()[0].local_wrapper_id.as_deref(),
                Some("single-live-owner")
            );

            assert!(
                history
                    .try_start_active_build_with_wrapper(
                        "project-c".into(),
                        "worker-c".into(),
                        "cargo build".into(),
                        0,
                        Some("different-live-owner".into()),
                        2,
                        BuildLocation::Remote,
                    )
                    .unwrap()
                    .is_some(),
                "a distinct wrapper must remain independently admissible"
            );
        }
    }

    #[test]
    fn queued_cancellation_and_admission_have_exactly_one_winner() {
        use std::sync::{Arc, Barrier};
        for _ in 0..32 {
            let history = Arc::new(BuildHistory::new(10));
            history
                .enqueue_build(
                    "project".into(),
                    "cargo build".into(),
                    0,
                    2,
                    Some("racing".into()),
                )
                .unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let admission_history = history.clone();
            let admission_barrier = barrier.clone();
            let admission = std::thread::spawn(move || {
                admission_barrier.wait();
                admission_history
                    .try_start_active_build_with_wrapper(
                        "project".into(),
                        "worker".into(),
                        "cargo build".into(),
                        0,
                        Some("racing".into()),
                        2,
                        BuildLocation::Remote,
                    )
                    .unwrap()
            });
            barrier.wait();
            let cancellation = history.cancel_wrapper("racing").unwrap();
            let admitted = admission.join().unwrap();
            match cancellation {
                WrapperCancellation::BeforeStart => {
                    assert!(admitted.is_none());
                    assert!(history.active_builds().is_empty());
                    assert!(history.wrapper_cancelled("racing"));
                }
                WrapperCancellation::Active(build_id) => {
                    assert_eq!(admitted.unwrap().id, build_id);
                    assert!(!history.wrapper_cancelled("racing"));
                    assert_eq!(history.active_builds().len(), 1);
                }
                WrapperCancellation::Completed(_) => panic!("no command completed in this race"),
                WrapperCancellation::NotQueued => panic!("the queue entry was not removed"),
            }
        }
    }

    #[test]
    fn queued_departure_and_cancellation_cannot_both_authorize_their_outcome() {
        use std::sync::{Arc, Barrier};
        for _ in 0..32 {
            let history = Arc::new(BuildHistory::new(10));
            let queued = history
                .enqueue_build(
                    "project".into(),
                    "cargo build".into(),
                    0,
                    2,
                    Some("racing".into()),
                )
                .unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let leaving_history = history.clone();
            let leaving_barrier = barrier.clone();
            let departure = std::thread::spawn(move || {
                leaving_barrier.wait();
                leaving_history
                    .finish_queued_build(queued.id, Some("racing"))
                    .unwrap()
            });
            barrier.wait();
            let cancelled = history.cancel_wrapper("racing").unwrap();
            let must_stop = departure.join().unwrap();
            match cancelled {
                WrapperCancellation::BeforeStart => assert!(must_stop),
                WrapperCancellation::NotQueued => assert!(!must_stop),
                _ => panic!("no active or completed build in departure race"),
            }
            assert_eq!(history.queue_depth(), 0);
        }
    }

    #[test]
    fn queued_cancellation_persistence_failure_never_acknowledges_or_drops_queue() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        history
            .enqueue_build(
                "project".into(),
                "cargo build".into(),
                0,
                2,
                Some("cancelled".into()),
            )
            .unwrap();
        history
            .fail_after_ownership_rename
            .store(true, Ordering::SeqCst);
        assert!(history.cancel_wrapper("cancelled").is_err());
        assert!(history.ownership_failed());
        assert_eq!(history.queue_depth(), 1);
        assert!(
            history
                .try_start_active_build_with_wrapper(
                    "project".into(),
                    "worker".into(),
                    "cargo build".into(),
                    0,
                    Some("different".into()),
                    2,
                    BuildLocation::Remote
                )
                .unwrap()
                .is_none()
        );
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(recovered.wrapper_cancelled("cancelled"));
    }

    #[test]
    fn queued_cancellation_full_journal_retains_old_intents() {
        let history = BuildHistory::new(10);
        *history.cancelled_wrappers.write().unwrap() = (0..MAX_CANCELLED_WRAPPERS)
            .map(|i| format!("wrapper-{i}"))
            .collect();
        history
            .enqueue_build(
                "project".into(),
                "cargo build".into(),
                0,
                2,
                Some("new-wrapper".into()),
            )
            .unwrap();
        assert!(history.cancel_wrapper("new-wrapper").is_err());
        assert!(!history.wrapper_cancelled("new-wrapper"));
        assert!(matches!(
            history.cancel_wrapper("wrapper-0").unwrap(),
            WrapperCancellation::BeforeStart
        ));
        assert_eq!(
            history.cancelled_wrappers.read().unwrap().len(),
            MAX_CANCELLED_WRAPPERS
        );
    }

    /// bd-gyzcv: a worker takes a build with a known ID for a repeat of the
    /// first one, also when another dispatcher sent it.
    #[test]
    fn daemons_that_start_in_the_same_second_number_their_builds_differently() {
        let second = 1_798_094_967;
        let ids = [first_id(second), first_id(second)];
        assert_ne!(ids[0], ids[1]);
        for id in ids {
            assert_eq!(id >> 24, second);
            // A daemon that starts a second later stays above eight million builds.
            assert!(id + (1 << 23) < first_id(second + 1));
        }

        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let daemons = [
            BuildHistory::new(10),
            BuildHistory::new(10),
            BuildHistory::load_from_file(&path, 10).unwrap(),
            BuildHistory::load_from_file(&path, 10).unwrap(),
        ];
        let first: HashSet<u64> = daemons.iter().map(BuildHistory::next_id).collect();
        assert_eq!(first.len(), daemons.len());
    }

    #[test]
    fn queued_ids_survive_restart_and_clock_rollback_without_reuse() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        // Model a previous daemon that allocated beyond the current wall-clock
        // seed. Restart must honor the durable high-water, even after rollback.
        let future = history.next_queue_id.load(Ordering::SeqCst) + (7200 << 24);
        history.next_queue_id.store(future, Ordering::SeqCst);
        let old = history
            .enqueue_build(
                "old".into(),
                "cargo build".into(),
                0,
                2,
                Some("old-wrapper".into()),
            )
            .unwrap();
        assert_eq!(old.id, future);
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        let new = recovered
            .enqueue_build(
                "new".into(),
                "cargo build".into(),
                0,
                2,
                Some("new-wrapper".into()),
            )
            .unwrap();
        assert_eq!(new.id, old.id + 1);
        assert!(new.id >= QUEUE_ID_NAMESPACE);
        assert!(recovered.queued_build(old.id).unwrap().recovered);
        assert_eq!(
            recovered
                .queued_build(new.id)
                .unwrap()
                .local_wrapper_id
                .as_deref(),
            Some("new-wrapper")
        );
        assert_eq!(recovered.queue_depth(), 2);
        assert!(matches!(
            recovered.cancel_wrapper("old-wrapper").unwrap(),
            WrapperCancellation::BeforeStart
        ));
        assert_eq!(recovered.queue_depth(), 1);
        assert!(recovered.queued_build(new.id).is_some());
    }

    #[test]
    fn fresh_load_defers_ownership_write_but_existing_snapshot_is_rewritten() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let ownership = path.with_extension("ownership.json");

        // Fresh start: nothing recovered, so no durable write before serving.
        let fresh = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(!ownership.exists());
        assert!(!path.with_extension("tmp").exists());

        // The first ownership change still becomes durable immediately.
        fresh
            .try_start_active_build_with_wrapper(
                "active".into(),
                "worker".into(),
                "cargo build".into(),
                0,
                None,
                2,
                BuildLocation::Remote,
            )
            .unwrap()
            .unwrap();
        assert!(ownership.exists());

        // A restart that finds a snapshot re-persists it (queue epoch advance).
        std::fs::write(&ownership, br#"{"version":1,"active":[],"completed":[]}"#).unwrap();
        BuildHistory::load_from_file(&path, 10).unwrap();
        let rewritten = std::fs::read_to_string(&ownership).unwrap();
        assert!(rewritten.contains("next_queue_id"), "{rewritten}");
    }

    #[test]
    fn queued_ids_migrate_legacy_snapshot_into_separate_namespace() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        std::fs::write(
            path.with_extension("ownership.json"),
            br#"{"version":1,"active":[],"completed":[]}"#,
        )
        .unwrap();
        let history = BuildHistory::load_from_file(&path, 10).unwrap();
        let queued = history
            .enqueue_build("queued".into(), "cargo build".into(), 0, 2, None)
            .unwrap();
        let active = history
            .try_start_active_build_with_wrapper(
                "active".into(),
                "worker".into(),
                "cargo build".into(),
                0,
                None,
                2,
                BuildLocation::Remote,
            )
            .unwrap()
            .unwrap();
        assert!(queued.id >= QUEUE_ID_NAMESPACE);
        assert!(active.id < QUEUE_ID_NAMESPACE);
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(
            recovered
                .enqueue_build("next".into(), "cargo build".into(), 0, 2, None)
                .unwrap()
                .id
                > queued.id
        );
    }

    #[test]
    fn queued_id_allocation_failure_stays_invisible_and_exhaustion_never_wraps() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let skipped = history.next_queue_id.load(Ordering::SeqCst);
        history
            .fail_after_ownership_rename
            .store(true, Ordering::SeqCst);
        assert!(
            history
                .enqueue_build("failed".into(), "cargo build".into(), 0, 2, None)
                .is_none()
        );
        assert!(history.ownership_failed());
        assert_eq!(history.queue_depth(), 0);
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        // The injected error occurred after the atomic rename: the queue
        // intent exists on disk even though the enqueue was not acknowledged.
        assert!(recovered.queued_build(skipped).unwrap().recovered);
        let queued = recovered
            .enqueue_build("next".into(), "cargo build".into(), 0, 2, None)
            .unwrap();
        assert!(queued.id > skipped);
        recovered.next_queue_id.store(u64::MAX, Ordering::SeqCst);
        assert!(
            recovered
                .enqueue_build("overflow".into(), "cargo build".into(), 0, 2, None)
                .is_none()
        );
        assert_eq!(recovered.next_queue_id.load(Ordering::SeqCst), u64::MAX);
        assert_eq!(recovered.queue_depth(), 2);
    }

    #[test]
    fn durable_queue_restart_preserves_order_identity_and_capacity() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(1).with_persistence(path.clone());
        let expected: Vec<_> = (0..5)
            .map(|i| {
                history
                    .enqueue_build(
                        format!("project-{i}"),
                        format!("cargo test -p package-{i}"),
                        std::process::id(),
                        i + 1,
                        Some(format!("wrapper-{i}")),
                    )
                    .unwrap()
            })
            .collect();
        history.update_queue_estimates();
        drop(history);
        for _ in 0..3 {
            let recovered = BuildHistory::load_from_file(&path, 1)
                .unwrap()
                .with_max_queue_depth(2);
            assert_eq!(
                recovered.queue_depth(),
                5,
                "history/queue limits do not evict owners"
            );
            assert!(
                recovered.active_builds().is_empty(),
                "loading is not admission"
            );
            for (position, (before, after)) in
                expected.iter().zip(recovered.queued_builds()).enumerate()
            {
                assert_eq!(
                    serde_json::to_value(before).unwrap(),
                    serde_json::to_value(&after).unwrap()
                );
                assert_eq!(recovered.queue_position(after.id), Some(position + 1));
                assert!(after.recovered);
                assert!(after.estimated_start.is_none());
            }
            assert!(
                recovered
                    .enqueue_build("extra".into(), "build".into(), 0, 1, None)
                    .is_none()
            );
        }
    }

    #[test]
    fn durable_queue_departures_and_cancellation_do_not_resurrect() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let rows: Vec<_> = (0..5)
            .map(|i| {
                history
                    .enqueue_build(
                        format!("p-{i}"),
                        "build".into(),
                        100 + i,
                        1,
                        Some(format!("w-{i}")),
                    )
                    .unwrap()
            })
            .collect();
        assert_eq!(history.dequeue_build().unwrap().id, rows[0].id);
        assert_eq!(
            history.remove_queued_build(rows[2].id).unwrap().id,
            rows[2].id
        );
        assert_eq!(
            history.remove_queued_build_by_pid(103).unwrap().id,
            rows[3].id
        );
        assert!(
            !history
                .finish_queued_build(rows[1].id, Some("w-1"))
                .unwrap()
        );
        drop(history);
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(
            recovered
                .queued_builds()
                .iter()
                .map(|row| row.id)
                .collect::<Vec<_>>(),
            vec![rows[4].id]
        );
        assert!(matches!(
            recovered.cancel_wrapper("w-4").unwrap(),
            WrapperCancellation::BeforeStart
        ));
        drop(recovered);
        let reopened = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(reopened.queue_is_empty());
        assert!(reopened.wrapper_cancelled("w-4"));
        assert!(matches!(
            reopened.cancel_wrapper("w-1").unwrap(),
            WrapperCancellation::NotQueued
        ));
    }

    #[test]
    fn durable_queue_admission_retires_waiter_in_the_same_snapshot() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let queued = history
            .enqueue_build(
                "project".into(),
                "cargo build".into(),
                0,
                2,
                Some("owner".into()),
            )
            .unwrap();
        let active = history
            .try_start_active_build_with_wrapper(
                "project".into(),
                "worker".into(),
                "cargo build".into(),
                0,
                Some("owner".into()),
                2,
                BuildLocation::Remote,
            )
            .unwrap()
            .unwrap();
        // No explicit API queue removal: model a crash immediately after admission.
        assert!(history.queued_build(queued.id).is_none());
        drop(history);
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(recovered.queue_is_empty());
        assert_eq!(recovered.active_builds().len(), 1);
        assert_eq!(recovered.active_build(active.id).unwrap().slots, 2);
        assert!(matches!(
            recovered.cancel_wrapper("owner").unwrap(),
            WrapperCancellation::Active(id) if id == active.id
        ));
    }

    #[test]
    fn durable_queue_departure_failure_retains_visibility_until_restart() {
        for after_rename in [false, true] {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let mut history = BuildHistory::new(10).with_persistence(path.clone());
            let row = history
                .enqueue_build("project".into(), "build".into(), 0, 1, Some("owner".into()))
                .unwrap();
            if after_rename {
                history
                    .fail_after_ownership_rename
                    .store(true, Ordering::SeqCst);
            } else {
                let blocker = root.path().join("not-a-directory");
                std::fs::write(&blocker, b"retained").unwrap();
                history.persistence_path = Some(blocker.join("history.jsonl"));
            }
            assert!(history.finish_queued_build(row.id, Some("owner")).is_err());
            assert!(history.ownership_failed());
            assert!(history.queued_build(row.id).is_some());
            assert!(history.remove_queued_build(row.id).is_none());
            assert!(history.dequeue_build().is_none());
            drop(history);
            let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
            assert_eq!(recovered.queued_build(row.id).is_none(), after_rename);
        }
    }

    /// A cache cleaner removes the folder while its files are being written
    /// (bd-c4chd). Once is survived. A folder that keeps vanishing still closes
    /// admission, like every other failed ownership write.
    #[test]
    fn an_ownership_write_survives_the_removal_of_its_folder() {
        for (removals, survives) in [(1, true), (2, false)] {
            let root = TempDir::new().unwrap();
            let path = root.path().join("cache/history.jsonl");
            let history = BuildHistory::new(10).with_persistence(path.clone());
            let enqueue = |owner: &str| {
                history.enqueue_build("project".into(), "build".into(), 0, 1, Some(owner.into()))
            };
            let first = enqueue("first").unwrap();
            history
                .ownership_folder_vanishes
                .store(removals, Ordering::SeqCst);
            assert_eq!(enqueue("second").is_some(), survives, "{removals}");
            assert_eq!(history.ownership_failed(), !survives, "{removals}");
            assert_eq!(enqueue("third").is_some(), survives, "{removals}");
            drop(history);
            if survives {
                let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
                assert!(recovered.queued_build(first.id).is_some());
                assert_eq!(recovered.queued_builds().len(), 3);
            }
        }
    }

    #[tokio::test]
    async fn all_state_files_are_written_again_after_their_folder_was_removed() {
        let root = TempDir::new().unwrap();
        let folder = root.path().join("cache");
        let path = folder.join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let row = history
            .enqueue_build("project".into(), "build".into(), 0, 1, Some("owner".into()))
            .unwrap();
        let record = || {
            history
                .record(make_build_record(history.next_id()))
                .unwrap()
        };
        record().await.unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        // Ends before anyone has noticed, and starts a history file of its own.
        record().await.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);

        history.rewrite_files();

        assert!(!history.ownership_failed());
        for extension in [
            "jsonl",
            "ownership.json",
            "footprints.json",
            "live_checkouts.json",
        ] {
            assert!(path.with_extension(extension).is_file(), "{extension}");
        }
        drop(history);
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        assert!(recovered.queued_build(row.id).is_some());
        assert_eq!(recovered.recent(10).len(), 2);
    }

    #[test]
    fn durable_queue_wrong_departure_identity_changes_nothing() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let row = history
            .enqueue_build("project".into(), "build".into(), 0, 1, Some("owner".into()))
            .unwrap();
        let before = std::fs::read(path.with_extension("ownership.json")).unwrap();
        for wrong in [None, Some("different")] {
            assert_eq!(
                history
                    .finish_queued_build(row.id, wrong)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
            assert!(history.queued_build(row.id).is_some());
            assert!(!history.ownership_failed());
            assert_eq!(
                std::fs::read(path.with_extension("ownership.json")).unwrap(),
                before
            );
        }
    }

    #[test]
    fn durable_queue_reload_reconstructs_age_without_rebinding_pid() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let row = history
            .enqueue_build(
                "project".into(),
                "build".into(),
                std::process::id(),
                1,
                Some("owner".into()),
            )
            .unwrap();
        let ownership = path.with_extension("ownership.json");
        let mut snapshot: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ownership).unwrap()).unwrap();
        let old = (Utc::now() - ChronoDuration::seconds(120)).to_rfc3339();
        snapshot["queued"][0]["queued_at"] = serde_json::json!(old);
        // Model an old incarnation; this does not force real OS PID reuse.
        snapshot["queued"][0]["hook_process_identity"] =
            serde_json::json!("prior-process-incarnation");
        std::fs::write(&ownership, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        drop(history);
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        let restored = recovered.queued_build(row.id).unwrap();
        assert_eq!(restored.queued_at, old);
        assert!(restored.queued_at_mono.elapsed() >= Duration::from_secs(120));
        assert_eq!(
            restored.hook_process_identity.as_deref(),
            Some("prior-process-incarnation")
        );
        assert_eq!(restored.hook_pid, std::process::id());
        assert!(restored.recovered);
        assert!(
            recovered
                .remove_queued_build_by_pid(std::process::id())
                .is_none(),
            "a recycled PID cannot identify recovered queue ownership"
        );
        assert!(recovered.queued_build(row.id).is_some());
    }

    #[test]
    fn durable_queue_invalid_snapshot_is_rejected_without_rewriting_evidence() {
        for case in 0..10 {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let history = BuildHistory::new(10).with_persistence(path.clone());
            let row = history
                .enqueue_build("project".into(), "build".into(), 0, 1, Some("owner".into()))
                .unwrap();
            let ownership = path.with_extension("ownership.json");
            let mut snapshot: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&ownership).unwrap()).unwrap();
            match case {
                0 => snapshot["queued"][0]["id"] = serde_json::json!(1),
                1 => snapshot["next_queue_id"] = serde_json::json!(row.id),
                2 => snapshot["queued"][0]["queued_at"] = serde_json::json!("not-a-time"),
                3 => {
                    let duplicate = snapshot["queued"][0].clone();
                    snapshot["queued"].as_array_mut().unwrap().push(duplicate);
                }
                4 => snapshot["cancelled_wrappers"] = serde_json::json!(["owner"]),
                5 => {
                    snapshot.as_object_mut().unwrap().remove("queued");
                }
                6 => snapshot["version"] = serde_json::json!(1),
                7 => {
                    snapshot["queued"] = serde_json::json!([]);
                    snapshot.as_object_mut().unwrap().remove("next_queue_id");
                }
                8 => {
                    let mut duplicate = snapshot["queued"][0].clone();
                    duplicate["id"] = serde_json::json!(row.id + 1);
                    snapshot["next_queue_id"] = serde_json::json!(row.id + 2);
                    snapshot["queued"].as_array_mut().unwrap().push(duplicate);
                }
                _ => snapshot["queued"][0]["local_wrapper_id"] = serde_json::json!(""),
            }
            let bytes = serde_json::to_vec(&snapshot).unwrap();
            std::fs::write(&ownership, &bytes).unwrap();
            drop(history);
            assert!(
                BuildHistory::load_from_file(&path, 10).is_err(),
                "case {case}"
            );
            assert_eq!(std::fs::read(&ownership).unwrap(), bytes, "case {case}");
        }
    }

    #[tokio::test]
    async fn durable_queue_rejects_duplicate_and_existing_execution_owners() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let enqueue = |wrapper: &str| {
            history.enqueue_build(
                "project".into(),
                "build".into(),
                0,
                1,
                Some(wrapper.to_owned()),
            )
        };
        let queued = enqueue("queued-owner").unwrap();
        let before = std::fs::read(path.with_extension("ownership.json")).unwrap();
        let next = history.next_queue_id.load(Ordering::SeqCst);
        assert!(enqueue("queued-owner").is_none());
        assert!(enqueue("").is_none());
        assert_eq!(history.next_queue_id.load(Ordering::SeqCst), next);
        assert_eq!(
            std::fs::read(path.with_extension("ownership.json")).unwrap(),
            before
        );
        let active = history
            .try_start_active_build_with_wrapper(
                "active-project".into(),
                "worker".into(),
                "build".into(),
                0,
                Some("execution-owner".into()),
                2,
                BuildLocation::Remote,
            )
            .unwrap()
            .unwrap();
        assert!(enqueue("execution-owner").is_none());
        history
            .complete_durable(
                active.id,
                "worker",
                Some("execution-owner"),
                BuildCompletion {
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
        assert!(enqueue("execution-owner").is_none());
        assert!(!history.ownership_failed());
        let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
        assert_eq!(recovered.queue_depth(), 1);
        assert_eq!(recovered.queued_builds()[0].id, queued.id);
    }

    #[test]
    fn durable_queue_admission_cancellation_race_survives_restart() {
        use std::sync::{Arc, Barrier};

        for _ in 0..8 {
            let root = TempDir::new().unwrap();
            let path = root.path().join("history.jsonl");
            let history = Arc::new(BuildHistory::new(10).with_persistence(path.clone()));
            history
                .enqueue_build(
                    "project".into(),
                    "cargo build".into(),
                    0,
                    2,
                    Some("racing".into()),
                )
                .unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let admitting = history.clone();
            let admission_barrier = barrier.clone();
            let task = std::thread::spawn(move || {
                admission_barrier.wait();
                admitting
                    .try_start_active_build_with_wrapper(
                        "project".into(),
                        "worker".into(),
                        "cargo build".into(),
                        0,
                        Some("racing".into()),
                        2,
                        BuildLocation::Remote,
                    )
                    .unwrap()
            });
            barrier.wait();
            let cancellation = history.cancel_wrapper("racing").unwrap();
            let admitted = task.join().unwrap();
            drop(history);
            let recovered = BuildHistory::load_from_file(&path, 10).unwrap();
            assert!(recovered.queue_is_empty());
            match cancellation {
                WrapperCancellation::BeforeStart => {
                    assert!(admitted.is_none());
                    assert!(recovered.wrapper_cancelled("racing"));
                    assert!(recovered.active_builds().is_empty());
                }
                WrapperCancellation::Active(id) => {
                    assert_eq!(admitted.unwrap().id, id);
                    assert!(!recovered.wrapper_cancelled("racing"));
                    assert_eq!(recovered.active_builds().len(), 1);
                    assert_eq!(recovered.active_build(id).unwrap().slots, 2);
                }
                _ => panic!("race must resolve to admission or no-start cancellation"),
            }
        }
    }

    #[test]
    fn ownership_writer_coalesces_pending_admissions_and_wakes_only_covered_versions() {
        for fail_first in [false, true] {
            let dir = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let path = dir.path().join("history.jsonl");
            let history = Arc::new(BuildHistory::new(10).with_persistence(path.clone()));
            let writes = history.pause_ownership_writes();
            let start = |project: &'static str| {
                let history = Arc::clone(&history);
                std::thread::spawn(move || {
                    history.try_start_active_build_with_wrapper(
                        project.into(),
                        "worker".into(),
                        "cargo check".into(),
                        0,
                        Some(project.into()),
                        1,
                        BuildLocation::Remote,
                    )
                })
            };
            history
                .fail_after_ownership_rename
                .store(fail_first, Ordering::SeqCst);
            let first = start("first");
            let timeout = Duration::from_secs(5);
            let (covered, resume) = writes.recv_timeout(timeout).unwrap();
            assert_eq!(covered, 1..=1);
            let second = start("second");
            let third = start("third");
            let writer = &history.journal.writer;
            {
                let (progress, _) = writer
                    .changed
                    .wait_timeout_while(writer.progress.lock().unwrap(), timeout, |state| {
                        state.submitted < 3
                    })
                    .unwrap();
                assert_eq!(progress.submitted, 3);
                assert_eq!(progress.durable, 0);
                assert_eq!(progress.pending.as_ref().unwrap().snapshot.active.len(), 3);
            }
            assert!(!first.is_finished() && !second.is_finished() && !third.is_finished());
            resume.send(()).unwrap();
            if fail_first {
                for task in [first, second, third] {
                    assert!(task.join().unwrap().is_err());
                }
                assert!(history.ownership_failed());
                assert!(writes.try_recv().is_err());
                let restored = BuildHistory::load_from_file(&path, 10).unwrap();
                assert_eq!(restored.active_builds().len(), 1);
                assert_eq!(restored.active_builds()[0].project_id, "first");
            } else {
                let (covered, resume) = writes.recv_timeout(timeout).unwrap();
                assert_eq!(covered, 2..=3, "the middle snapshot was superseded");
                let owner = first.join().unwrap().unwrap().unwrap();
                assert!(!second.is_finished() && !third.is_finished());
                let disk: DurableOwnership = serde_json::from_slice(
                    &std::fs::read(path.with_extension("ownership.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(disk.active.len(), 1);
                assert_eq!(disk.active[0].id, owner.id);
                resume.send(()).unwrap();
                assert!(second.join().unwrap().unwrap().is_some());
                assert!(third.join().unwrap().unwrap().is_some());
                let restored = BuildHistory::load_from_file(&path, 10).unwrap();
                assert_eq!(restored.active_builds().len(), 3);
                assert!(restored.active_build(owner.id).is_some());
            }
        }
    }

    /// Kill the process using the real ownership writer without orderly
    /// shutdown. This is a storage crash test, not a client reconnect test.
    #[cfg(unix)]
    #[test]
    fn durable_queue_survives_process_kill_before_shutdown() {
        const ROOT: &str = "RCH_DURABLE_QUEUE_CRASH_TEST_ROOT";
        const TEST: &str = "history::tests::durable_queue_survives_process_kill_before_shutdown";
        if let Some(root) = std::env::var_os(ROOT) {
            let root = PathBuf::from(root);
            let history =
                Arc::new(BuildHistory::new(10).with_persistence(root.join("history.jsonl")));
            let ids: Vec<_> = (0..4)
                .map(|i| {
                    history
                        .enqueue_build(
                            format!("project-{i}"),
                            "cargo check".into(),
                            std::process::id(),
                            i + 1,
                            Some(format!("crash-wrapper-{i}")),
                        )
                        .unwrap()
                        .id
                })
                .collect();
            // Acknowledged ownership must survive a crash even if the writer
            // has already taken a newer snapshot. Keep the four queue rows
            // above intact and stop the fifth enqueue before its file write.
            let owner = history.start_active_build_with_wrapper(
                "finished".into(),
                "worker".into(),
                "cargo test".into(),
                0,
                Some("released".into()),
                1,
                BuildLocation::Remote,
            );
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let _entered = runtime.enter();
            finish_owned(&history, &owner, 0);
            let writes = history.pause_ownership_writes();
            let pending = Arc::clone(&history);
            let enqueue = std::thread::spawn(move || {
                pending.enqueue_build("unacknowledged".into(), "cargo test".into(), 0, 1, None)
            });
            let (_, _resume) = writes.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(!enqueue.is_finished());
            assert_eq!(history.queue_depth(), 4);
            std::fs::write(
                root.join("ready.pending"),
                serde_json::to_vec(&(ids, owner.id)).unwrap(),
            )
            .unwrap();
            std::fs::rename(root.join("ready.pending"), root.join("ready.json")).unwrap();
            loop {
                std::thread::park();
            }
        }

        struct OwnedChild(std::process::Child);
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let root = TempDir::new().unwrap();
        let mut child = OwnedChild(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(ROOT, root.path())
                .stdout(File::create(root.path().join("child.stdout")).unwrap())
                .stderr(File::create(root.path().join("child.stderr")).unwrap())
                .spawn()
                .unwrap(),
        );
        let started = Instant::now();
        while !root.path().join("ready.json").is_file() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "writer exited before enqueue"
            );
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "writer startup timed out"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let (ids, released): (Vec<u64>, u64) =
            serde_json::from_slice(&std::fs::read(root.path().join("ready.json")).unwrap())
                .unwrap();
        child.0.kill().unwrap();
        let status = child.0.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(9));
        let path = root.path().join("history.jsonl");
        let recovered = BuildHistory::load_from_file(&path, 1).unwrap();
        assert!(recovered.active_builds().is_empty());
        assert_eq!(
            recovered
                .terminal_build(released, "released")
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(
            recovered
                .queued_builds()
                .iter()
                .map(|row| row.id)
                .collect::<Vec<_>>(),
            ids
        );
        for (i, row) in recovered.queued_builds().iter().enumerate() {
            assert_eq!(row.project_id, format!("project-{i}"));
            assert_eq!(row.slots_needed, i as u32 + 1);
            assert_eq!(row.hook_pid, child.0.id());
            assert!(row.recovered);
            assert!(matches!(
                recovered
                    .cancel_wrapper(&format!("crash-wrapper-{i}"))
                    .unwrap(),
                WrapperCancellation::BeforeStart
            ));
        }
        drop(recovered);
        assert!(
            BuildHistory::load_from_file(&path, 1)
                .unwrap()
                .queue_is_empty()
        );
    }

    #[test]
    fn test_enqueue_dequeue_fifo() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        // Enqueue three builds
        let b1 = history
            .enqueue_build("proj-a".into(), "cargo build".into(), 1001, 4, None)
            .unwrap();
        let b2 = history
            .enqueue_build("proj-b".into(), "cargo test".into(), 1002, 8, None)
            .unwrap();
        let b3 = history
            .enqueue_build("proj-c".into(), "cargo check".into(), 1003, 2, None)
            .unwrap();

        assert_eq!(history.queue_depth(), 3);

        // Dequeue in FIFO order
        let d1 = history.dequeue_build().unwrap();
        assert_eq!(d1.id, b1.id);
        assert_eq!(d1.project_id, "proj-a");

        let d2 = history.dequeue_build().unwrap();
        assert_eq!(d2.id, b2.id);

        let d3 = history.dequeue_build().unwrap();
        assert_eq!(d3.id, b3.id);

        assert!(history.queue_is_empty());
        assert!(history.dequeue_build().is_none());
    }

    #[test]
    fn test_queue_depth_limit() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10).with_max_queue_depth(2);

        // First two should succeed
        assert!(
            history
                .enqueue_build("proj-a".into(), "build".into(), 1, 4, None)
                .is_some()
        );
        assert!(
            history
                .enqueue_build("proj-b".into(), "build".into(), 2, 4, None)
                .is_some()
        );

        // Third should fail
        assert_eq!(history.queue_depth(), 2);
        let refused = enqueue_retry_attempt(&history).unwrap_err();
        assert!(
            history
                .enqueue_build("proj-c".into(), "build".into(), 3, 4, None)
                .is_none()
        );

        // Dequeue one, then third should succeed
        history.dequeue_build().unwrap();
        // The API may format the refusal after this slot is already free.
        assert_eq!(history.queue_depth(), 1);
        assert!(matches!(refused, QueueRefusal::Full(2)));
        assert!(
            history
                .enqueue_build("proj-c".into(), "build".into(), 3, 4, None)
                .is_some()
        );
    }

    #[test]
    fn test_queue_position() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        let b1 = history
            .enqueue_build("proj-a".into(), "build".into(), 1, 4, None)
            .unwrap();
        let b2 = history
            .enqueue_build("proj-b".into(), "build".into(), 2, 4, None)
            .unwrap();
        let b3 = history
            .enqueue_build("proj-c".into(), "build".into(), 3, 4, None)
            .unwrap();

        // Positions are 1-indexed
        assert_eq!(history.queue_position(b1.id), Some(1));
        assert_eq!(history.queue_position(b2.id), Some(2));
        assert_eq!(history.queue_position(b3.id), Some(3));
        assert_eq!(history.queue_position(999), None);

        // The last build has waited longest: it asked again and got a new ID.
        history.queued.write().unwrap()[2].queued_at_mono =
            b1.queued_at_mono - Duration::from_secs(1);
        let by_age = [b3.id, b1.id, b2.id];
        assert_eq!(
            by_age.map(|id| history.queue_position(id).unwrap()),
            [1, 2, 3]
        );
        let stored = history.queued_builds();
        assert_eq!([0, 1, 2].map(|i| stored[i].id), [b1.id, b2.id, b3.id]);
    }

    #[test]
    fn test_remove_queued_build() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        let b1 = history
            .enqueue_build("proj-a".into(), "build".into(), 1001, 4, None)
            .unwrap();
        let b2 = history
            .enqueue_build("proj-b".into(), "build".into(), 1002, 4, None)
            .unwrap();
        let b3 = history
            .enqueue_build("proj-c".into(), "build".into(), 1003, 4, None)
            .unwrap();

        // Remove middle build by ID
        let removed = history.remove_queued_build(b2.id).unwrap();
        assert_eq!(removed.project_id, "proj-b");
        assert_eq!(history.queue_depth(), 2);

        // Remove by PID
        let removed = history.remove_queued_build_by_pid(1003).unwrap();
        assert_eq!(removed.id, b3.id);
        assert_eq!(history.queue_depth(), 1);

        // Only b1 remains
        let d = history.dequeue_build().unwrap();
        assert_eq!(d.id, b1.id);
    }

    #[test]
    fn test_queued_builds_list() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        history.enqueue_build("proj-a".into(), "build".into(), 1, 4, None);
        history.enqueue_build("proj-b".into(), "test".into(), 2, 8, None);

        let queued = history.queued_builds();
        assert_eq!(queued.len(), 2);
        assert_eq!(queued[0].project_id, "proj-a");
        assert_eq!(queued[1].project_id, "proj-b");
    }

    #[test]
    fn test_queued_build_lookup() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        let b = history
            .enqueue_build("proj-a".into(), "cargo build".into(), 1001, 4, None)
            .unwrap();

        let found = history.queued_build(b.id).unwrap();
        assert_eq!(found.command, "cargo build");
        assert_eq!(found.hook_pid, 1001);
        assert_eq!(found.slots_needed, 4);

        assert!(history.queued_build(999).is_none());
    }

    #[test]
    fn test_queue_unlimited_depth() {
        let _guard = test_guard!();
        // max_queue_depth = 0 means unlimited
        let history = BuildHistory::new(10).with_max_queue_depth(0);

        // Should be able to enqueue many
        for i in 0..1000 {
            assert!(
                history
                    .enqueue_build(format!("proj-{}", i), "build".into(), i, 4, None)
                    .is_some()
            );
        }

        assert_eq!(history.queue_depth(), 1000);
        assert!(enqueue_retry_attempt(&history).is_ok());
    }

    /// bd-spkom: one line per refusal reached 586 a minute on mac-studio and
    /// made up 41% of its log.
    #[test]
    fn a_full_queue_says_so_once_a_minute_with_the_count() {
        let _guard = test_guard!();
        let start = Instant::now();
        let mut warnings = QueueFullWarnings::default();
        assert_eq!(warnings.refuse(start), Some(1));
        for second in 1..60 {
            assert_eq!(warnings.refuse(start + Duration::from_secs(second)), None);
        }
        assert_eq!(warnings.refuse(start + Duration::from_secs(60)), Some(60));
        assert_eq!(warnings.refuse(start + Duration::from_secs(61)), None);

        let history = BuildHistory::new(10).with_max_queue_depth(1);
        assert!(
            history
                .enqueue_build("waiting".into(), "build".into(), 1, 2, None)
                .is_some()
        );
        for _ in 0..3 {
            assert!(
                history
                    .enqueue_build("late".into(), "build".into(), 2, 2, None)
                    .is_none()
            );
        }
        // The first refusal was written; the other two wait for the next line.
        assert_eq!(history.queue_full_warnings.lock().unwrap().refused, 2);
    }

    // =========================================================================
    // Saved Time Stats Tests
    // =========================================================================

    #[test]
    fn test_saved_time_stats_empty_history() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);
        let stats = history.saved_time_stats();

        assert_eq!(stats.builds_counted, 0);
        assert_eq!(stats.time_saved_ms, 0);
        assert_eq!(stats.total_remote_duration_ms, 0);
        assert_eq!(stats.estimated_local_duration_ms, 0);
    }

    #[test]
    fn test_saved_time_stats_only_local_builds() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        // Add local builds only
        for i in 1..=3 {
            let mut record = make_build_record(i);
            record.location = BuildLocation::Local;
            record.duration_ms = 1000;
            history.record(record);
        }

        let stats = history.saved_time_stats();
        assert_eq!(stats.builds_counted, 0);
        assert_eq!(stats.time_saved_ms, 0);
    }

    #[test]
    fn test_saved_time_stats_without_local_baseline_makes_no_up_estimate() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        // Remote builds only: there is no observed local baseline, so no local
        // estimate may be invented (the old code fabricated a 2.0x factor).
        for i in 1..=3 {
            let mut record = make_build_record(i);
            record.location = BuildLocation::Remote;
            record.worker_id = Some("worker-1".to_string());
            record.duration_ms = 1000;
            history.record(record);
        }

        let stats = history.saved_time_stats();
        assert_eq!(stats.builds_counted, 3);
        assert_eq!(stats.total_remote_duration_ms, 3000);
        assert_eq!(stats.estimate_basis, "none");
        assert_eq!(stats.local_baseline_builds, 0);
        assert_eq!(stats.estimated_local_duration_ms, 0);
        assert_eq!(stats.time_saved_ms, 0);
        assert_eq!(stats.today_saved_ms, 0);
        assert_eq!(stats.week_saved_ms, 0);
        assert_eq!(stats.avg_speedup, 0.0);
    }

    #[test]
    fn test_saved_time_stats_observed_local_mean_backs_estimate() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        for i in 1..=2 {
            let mut record = make_build_record(i);
            record.location = BuildLocation::Local;
            record.duration_ms = 2000;
            history.record(record);
        }
        let mut remote = make_build_record(3);
        remote.location = BuildLocation::Remote;
        remote.worker_id = Some("worker-1".to_string());
        remote.duration_ms = 1000;
        history.record(remote);

        let stats = history.saved_time_stats();
        assert_eq!(stats.builds_counted, 1);
        assert_eq!(stats.estimate_basis, "observed_local_mean");
        assert_eq!(stats.local_baseline_builds, 2);
        assert_eq!(stats.estimated_local_duration_ms, 2000);
        assert_eq!(stats.time_saved_ms, 1000);
        assert!((stats.avg_speedup - 2.0).abs() < 0.01);
    }

    #[test]
    fn test_saved_time_stats_mixed_builds() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        // Add local builds
        for i in 1..=2 {
            let mut record = make_build_record(i);
            record.location = BuildLocation::Local;
            record.duration_ms = 2000; // Local takes 2s
            history.record(record);
        }

        // Add remote builds
        for i in 3..=4 {
            let mut record = make_build_record(i);
            record.location = BuildLocation::Remote;
            record.worker_id = Some("worker-1".to_string());
            record.duration_ms = 1000; // Remote takes 1s
            history.record(record);
        }

        let stats = history.saved_time_stats();
        assert_eq!(stats.builds_counted, 2);
        assert_eq!(stats.total_remote_duration_ms, 2000);
        // With avg local duration 2000ms: estimated local = 2 * 2000 = 4000
        assert_eq!(stats.estimated_local_duration_ms, 4000);
        assert_eq!(stats.time_saved_ms, 2000);
        assert!((stats.avg_speedup - 2.0).abs() < 0.01);
    }

    #[test]
    fn test_saved_time_stats_failed_builds_excluded() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        // Add successful remote build
        let mut record1 = make_build_record(1);
        record1.location = BuildLocation::Remote;
        record1.worker_id = Some("worker-1".to_string());
        record1.duration_ms = 1000;
        record1.exit_code = 0;
        history.record(record1);

        // Add failed remote build
        let mut record2 = make_build_record(2);
        record2.location = BuildLocation::Remote;
        record2.worker_id = Some("worker-1".to_string());
        record2.duration_ms = 5000;
        record2.exit_code = 1;
        history.record(record2);

        let stats = history.saved_time_stats();
        // Only successful remote builds are counted
        assert_eq!(stats.builds_counted, 1);
        assert_eq!(stats.total_remote_duration_ms, 1000);
    }

    #[test]
    fn test_saved_time_stats_no_negative_savings() {
        let _guard = test_guard!();
        let history = BuildHistory::new(10);

        // Add fast local builds (500ms)
        for i in 1..=2 {
            let mut record = make_build_record(i);
            record.location = BuildLocation::Local;
            record.duration_ms = 500;
            history.record(record);
        }

        // Add slow remote builds (1000ms - slower than local!)
        for i in 3..=4 {
            let mut record = make_build_record(i);
            record.location = BuildLocation::Remote;
            record.worker_id = Some("worker-1".to_string());
            record.duration_ms = 1000;
            history.record(record);
        }

        let stats = history.saved_time_stats();
        // estimated_local = 500ms * 2 = 1000ms
        // time_saved = max(0, 1000 - 2000) = 0 (no negative savings)
        assert_eq!(stats.time_saved_ms, 0);
    }
}
