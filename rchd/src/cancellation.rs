//! Build cancellation orchestrator with deterministic state machine (bd-1yt6).
//!
//! Provides bounded escalation (SIGTERM → remote kill → SIGKILL),
//! deterministic cleanup (slots, history, events), and per-worker
//! cancellation debt for reliability integration.

mod batch;
mod forget;

pub use forget::ForgetOrigin;
pub(crate) use forget::is_orphaned_build;

use crate::DaemonContext;
use crate::api::{CancelAllBuildsResponse, CancelBuildResponse, CancelledBuildInfo};
use crate::events::EventBus;
use crate::workers::WorkerEndpointSnapshot;
use rch_common::timing::{scale_duration, shell_prefix};
use rch_common::{
    BuildCancellationMetadata, BuildCancellationWorkerHealth, WorkerId, WorkerStatus,
};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::time::Instant as TokioInstant;
use tracing::{debug, warn};

fn duration_millis_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// An expired timer wins over an operation that became ready while queued.
/// The postcheck also rejects synchronous work that finishes across the boundary.
async fn before_cancellation_deadline<F: std::future::Future>(
    deadline: TokioInstant,
    operation: F,
) -> Option<F::Output> {
    if TokioInstant::now() >= deadline {
        return None;
    }
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(deadline) => None,
        result = operation => (TokioInstant::now() < deadline).then_some(result),
    }
}

// ── Cancel Reason ────────────────────────────────────────────────────────

/// Why a build cancellation was initiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    /// Explicit user/agent request.
    User,
    /// Build exceeded its timeout.
    Timeout,
    /// Stuck detector determined build is stuck.
    StuckDetector,
    /// Build was evicted from the queue.
    QueueEviction,
}

impl std::fmt::Display for CancelReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User => write!(f, "user"),
            Self::Timeout => write!(f, "timeout"),
            Self::StuckDetector => write!(f, "stuck_detector"),
            Self::QueueEviction => write!(f, "queue_eviction"),
        }
    }
}

// ── Cancellation State ───────────────────────────────────────────────────

/// State machine for an individual build cancellation lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CancellationState {
    /// Cancel has been requested but not yet acted on.
    Requested,
    /// SIGTERM sent to local hook process, waiting for grace period.
    TermSent,
    /// SSH kill sent to remote worker process.
    RemoteKillSent,
    /// Escalated to SIGKILL locally after remote kill failed.
    Escalated,
    /// Cancellation completed: slots released, history updated, event emitted.
    Completed,
    /// Termination was not confirmed; active history and reservations are retained.
    Failed,
}

impl std::fmt::Display for CancellationState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Requested => write!(f, "requested"),
            Self::TermSent => write!(f, "term_sent"),
            Self::RemoteKillSent => write!(f, "remote_kill_sent"),
            Self::Escalated => write!(f, "escalated"),
            Self::Completed => write!(f, "completed"),
            Self::Failed => write!(f, "failed"),
        }
    }
}

// ── Cancellation Record ──────────────────────────────────────────────────

/// Tracks the lifecycle of a single build cancellation.
#[derive(Debug, Clone, Serialize)]
pub struct CancellationRecord {
    pub build_id: u64,
    pub worker_id: String,
    /// Immutable admitted coordinates; current inventory is not execution ownership.
    #[serde(skip)]
    worker_endpoint: Option<WorkerEndpointSnapshot>,
    pub state: CancellationState,
    pub reason: CancelReason,
    #[serde(skip)]
    pub requested_at: Instant,
    #[serde(skip)]
    pub completed_at: Option<Instant>,
    pub escalation_count: u32,
    pub remote_kill_attempted: bool,
    /// An authenticated remote receipt, independent of local wrapper cleanup.
    /// A local failure after this proof must not quarantine a healthy worker.
    pub remote_kill_confirmed: bool,
    /// The worker answered that it holds no process record for the build.
    /// Not proof of death on its own, but an answering worker is observable:
    /// it must not enter a process-observation bypass.
    #[serde(skip)]
    pub remote_record_absent: bool,
    pub cleanup_ok: bool,
    /// Slots originally held by the build (captured at cancel time).
    pub slots: u32,
    pub slots_released: u32,
    pub hook_pid: u32,
    /// Boot+start evidence binding the recorded PID to its owning wrapper.
    #[serde(skip)]
    pub hook_process_identity: Option<String>,
    /// Observed before the first signal. A process killed by this cancellation
    /// is not an abandoned wrapper, even though both are gone at cleanup.
    #[serde(skip)]
    wrapper_already_exited: bool,
    pub remote_pgid_file: Option<String>,
    /// The reservation was abandoned by exact pre-source evidence or the silence
    /// policy (see [`provably_unlaunched_before_source`] and
    /// [`provably_abandoned_unlaunched`]). Without a record path it needs no
    /// remote kill; with one, the original worker must confirm record absence.
    #[serde(skip)]
    pub abandoned_unlaunched: bool,
}

/// Silence far past every remote lifetime cap: the in-session watchdog (30
/// min default) and the worker orphan reaper (240 min).
const ABANDONED_UNLAUNCHED_AFTER: Duration = Duration::from_secs(6 * 3600);

/// The conservative silence bound for a build that never reported starting
/// its remote command. Exact pre-source Unix ownership can be retired sooner;
/// unverified, Windows, and source-owning jobs keep this policy.
const ABANDONED_BEFORE_REMOTE_AFTER: Duration = Duration::from_secs(15 * 60);

/// Windows workers execute commands directly without POSIX process groups or
/// `.pgid` files (`TransferPipeline::execute_remote_command`). Legacy clients
/// still sent a `.pgid` path in heartbeats for Windows builds; ignore that
/// phantom path so Linux `cancellation_remote.sh` is never treated as a
/// confirmable remote proof for a Windows worker (bd-0grcc).
fn has_confirmable_remote_pgid_file(record: &CancellationRecord) -> bool {
    let is_windows = record.worker_endpoint.as_ref().is_some_and(|endpoint| {
        rch_common::declared_os(&endpoint.config.tags)
            .is_some_and(|os| os.eq_ignore_ascii_case("windows"))
    });
    record.remote_pgid_file.is_some() && !is_windows
}

/// Surface when a worker's latest capability telemetry reports zero free bytes
/// on its build, tightest, staging, or `/tmp` filesystem (bd-fwc2h).
pub(crate) async fn worker_zero_bytes_free(
    pool: &crate::workers::WorkerPool,
    worker_id: &str,
) -> bool {
    let Some(worker) = pool.get(&rch_common::WorkerId::new(worker_id)).await else {
        return false;
    };
    let caps = worker.capabilities().await;
    let is_zero = |gb: Option<f64>| gb.is_some_and(|free| free.is_finite() && free <= 0.0);
    is_zero(caps.disk_free_gb)
        || is_zero(caps.build_disk_free_gb)
        || is_zero(caps.tmp_disk_free_gb)
        || is_zero(caps.staging_disk.as_ref().and_then(|probe| probe.free_gb))
}

fn remote_cancellation_required(record: &CancellationRecord) -> bool {
    has_confirmable_remote_pgid_file(record) || (!record.abandoned_unlaunched && record.slots > 0)
}

/// A dead Unix wrapper can relinquish admission immediately before it owns
/// remote source. Every real Unix execution route persists a nonempty
/// source-recovery intent before transfer or launch; Windows does not, and
/// heartbeats alone are best effort. The process-record path is reported at
/// `sync_start`, before that intent: a path still requires the original worker
/// to confirm absence or termination, but does not require a silence period.
/// Bind the original Unix endpoint and the existing client journal to this
/// exact native process and wrapper. Admission may still be awaiting the
/// client's durable acknowledgement, in which case no process-record path may
/// have been reported; otherwise the journal must name this exact build and
/// worker. Missing, mismatched, malformed, or source-owning evidence is not proof.
///
/// A request can also reach the daemon after its client has died, and then
/// admission finds no process whose identity it could record. That is no proof
/// of death by itself: a client in a PID namespace of its own looks the same.
/// But such a client acknowledges its admission within moments, so a journal
/// that has not done so after the silence that the stuck detector asks for
/// belongs to a client that never got the reply.
fn provably_unlaunched_before_source(
    build: &crate::history::ActiveBuildState,
    lease_dir: &std::path::Path,
) -> bool {
    use rch_common::job_identity::{DurableJobLease, JobLifecycleState};
    use rch_common::process_identity::ProcessIdentity;

    if build.location != rch_common::BuildLocation::Remote
        || build.heartbeat_phase != rch_common::BuildHeartbeatPhase::SyncUp
        || build.hook_pid <= 1
    {
        return false;
    }
    let Some(endpoint) = build.worker_endpoint.as_ref() else {
        return false;
    };
    if endpoint.config.id.as_str() != build.worker_id.as_str()
        || rch_common::declared_os(&endpoint.config.tags).as_deref() == Some("windows")
    {
        return false;
    }
    let Some(wrapper) = build
        .local_wrapper_id
        .as_deref()
        .filter(|id| !id.is_empty())
    else {
        return false;
    };
    let recorded = build.hook_process_identity.as_deref();
    let identity = recorded.and_then(ProcessIdentity::from_record);
    if recorded.is_some() && identity.is_none() {
        return false;
    }
    // `rch cancel` can name a build that was admitted this very moment.
    let silent = Duration::from_secs(crate::cleanup::HEARTBEAT_STALE_SECS);
    if recorded.is_none() && build.heartbeat_age() < silent {
        return false;
    }
    // Before the journal is read: a client that is gone no longer changes it.
    // Without a recorded identity only a PID that names no process is exit.
    if wrapper_process_state(build.hook_pid, recorded) != WrapperProcessState::Exited {
        return false;
    }
    let Ok(Some(bytes)) = read_client_lease_journal(lease_dir, wrapper) else {
        return false;
    };
    let Ok(lease) = serde_json::from_slice::<DurableJobLease>(&bytes) else {
        return false;
    };
    // The daemon persists admission before the client can acknowledge its
    // build/worker pair. A wrapper that dies in that handoff still has its
    // pre-admission journal. Retries publish these no-id states only after
    // the previous reservation and source ownership have been released.
    let admission_matches = match (lease.identity.remote_build_id, lease.worker_id.as_deref()) {
        (Some(build_id), Some(worker_id)) => {
            identity.is_some()
                && build_id == build.id
                && worker_id == build.worker_id.as_str()
                && lease.state == JobLifecycleState::Running
                && lease.phase == "sync_up"
        }
        (None, None) => {
            build.remote_pgid_file.is_none()
                && lease.state == JobLifecycleState::Queued
                && matches!(
                    lease.phase.as_str(),
                    "admission" | "selection_pending" | "selection_unconfirmed"
                )
        }
        _ => false,
    };
    lease.has_supported_schema()
        && lease.identity.local_wrapper_id == wrapper
        && lease.wrapper_pid == build.hook_pid
        && lease
            .owner_identity()
            .is_some_and(|owner| identity.is_none_or(|identity| identity == owner))
        && admission_matches
        && !lease.terminal_acknowledged
        && lease.exit_code.is_none()
        && lease.recovery.is_none()
}

/// A reservation whose wrapper is gone (or was never recorded) and that has
/// been silent far past every remote lifetime cap is abandoned. With no
/// process record path it can never have launched anything; with one (the
/// hook reports the path before launch), a record the worker no longer has
/// proves nothing runs under it. Demanding a confirmed remote kill for these
/// held their slots forever: 15 such ghosts held ~40 slots on one dispatcher
/// and survived restarts because ownership is durable. A lease that still
/// owns worker source keeps it: its source claim fences the worker until
/// `rch jobs recover` retires it.
fn provably_abandoned_unlaunched(
    build: &crate::history::ActiveBuildState,
    now: Instant,
    lease_owns_source: impl FnOnce(&str) -> bool,
) -> bool {
    let silence = if build.remote_command_started() {
        ABANDONED_UNLAUNCHED_AFTER
    } else {
        ABANDONED_BEFORE_REMOTE_AFTER
    };
    build.started_age_at(now) >= silence
        && build.heartbeat_age_at(now) >= silence
        && wrapper_process_state(build.hook_pid, build.hook_process_identity.as_deref())
            == WrapperProcessState::Exited
        && !build
            .local_wrapper_id
            .as_deref()
            .is_some_and(lease_owns_source)
}

/// Whether this dispatcher's client lease for `wrapper` still owns worker
/// source. An unreadable lease fails closed (treated as owning).
pub(crate) fn client_lease_owns_source(lease_dir: &std::path::Path, wrapper: &str) -> bool {
    match read_client_lease_journal(lease_dir, wrapper) {
        Ok(None) => false,
        Err(_) => true,
        Ok(Some(bytes)) => {
            serde_json::from_slice::<rch_common::job_identity::DurableJobLease>(&bytes)
                .map_or(true, |lease| {
                    crate::api::lease_owns_unretired_source(&lease)
                })
        }
    }
}

/// Bound cancellation's observations just like admission and recovery. A
/// missing child is conclusive only while its held directory is still current;
/// disappearance or replacement of that directory must retain source custody.
fn read_client_lease_journal(
    lease_dir: &std::path::Path,
    wrapper: &str,
) -> anyhow::Result<Option<Vec<u8>>> {
    use rch_common::job_identity::journal::JobLeaseDirectory;

    let Some(directory) = JobLeaseDirectory::open_if_exists(lease_dir)? else {
        return Ok(None);
    };
    let name = std::ffi::OsString::from(format!("{wrapper}.json"));
    let bytes = directory.read_lease_bytes(&name);
    directory.verify()?;
    match bytes {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// A recycled PID proves that the original process has exited; it never
/// authorizes signalling the current occupant. Missing observation is distinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WrapperProcessState {
    Running,
    Exited,
    Unverified,
}

/// Only precise native identities are authoritative. Old Darwin ps display
/// strings cannot distinguish same-second PID reuse and remain unverified.
#[cfg(test)]
fn well_formed_process_identity(identity: &str) -> bool {
    rch_common::process_identity::ProcessIdentity::from_record(identity).is_some()
}

fn wrapper_process_state(pid: u32, expected: Option<&str>) -> WrapperProcessState {
    if pid == 0 {
        return WrapperProcessState::Exited;
    }
    if pid <= 1 || i32::try_from(pid).is_err() {
        return WrapperProcessState::Unverified;
    }
    use rch_common::process_identity::{OwnerPresence, ProcessIdentity, owner_presence};
    let expected = expected.and_then(ProcessIdentity::from_record);
    match owner_presence(pid, expected.as_ref()) {
        OwnerPresence::Live => WrapperProcessState::Running,
        OwnerPresence::Absent => WrapperProcessState::Exited,
        OwnerPresence::Unknown => WrapperProcessState::Unverified,
    }
}

#[derive(Debug, Clone, Serialize)]
struct CancellationWorkerHealthSnapshot {
    status: String,
    speed_score: f64,
    used_slots: u32,
    available_slots: u32,
    pressure_state: String,
    pressure_reason_code: String,
}

fn cancellation_operation_id(build_id: u64) -> String {
    format!("cancel-{build_id}")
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

fn worker_health_for_history(
    snapshot: &CancellationWorkerHealthSnapshot,
) -> BuildCancellationWorkerHealth {
    BuildCancellationWorkerHealth {
        status: snapshot.status.clone(),
        speed_score: snapshot.speed_score,
        used_slots: snapshot.used_slots,
        available_slots: snapshot.available_slots,
        pressure_state: snapshot.pressure_state.clone(),
        pressure_reason_code: snapshot.pressure_reason_code.clone(),
    }
}

fn push_decision_stage(path: &mut Vec<&'static str>, stage: &'static str) {
    if path.last().copied() != Some(stage) {
        path.push(stage);
    }
}

fn cancellation_decision_path(record: &CancellationRecord) -> Vec<&'static str> {
    let mut path = vec!["requested"];

    let force_path = record.remote_kill_attempted
        && record.escalation_count == 0
        && matches!(
            record.state,
            CancellationState::Completed | CancellationState::Failed | CancellationState::Escalated
        );

    if force_path {
        push_decision_stage(&mut path, "escalated");
        push_decision_stage(&mut path, "remote_kill_sent");
    } else {
        push_decision_stage(&mut path, "term_sent");
        if record.remote_kill_attempted {
            push_decision_stage(&mut path, "remote_kill_sent");
        }
        if record.escalation_count > 1 || matches!(record.state, CancellationState::Escalated) {
            push_decision_stage(&mut path, "escalated");
        }
    }

    let terminal = match record.state {
        CancellationState::Completed => "completed",
        CancellationState::Failed => "failed",
        CancellationState::Requested => "requested",
        CancellationState::TermSent => "term_sent",
        CancellationState::RemoteKillSent => "remote_kill_sent",
        CancellationState::Escalated => "escalated",
    };
    push_decision_stage(&mut path, terminal);

    path
}

fn cancellation_escalation_stage(record: &CancellationRecord) -> &'static str {
    if record.escalation_count > 1 || matches!(record.state, CancellationState::Escalated) {
        "sigkill"
    } else if record.remote_kill_attempted {
        "remote_kill"
    } else {
        "term"
    }
}

/// Sending a signal is not evidence that both sides of a remote build stopped.
fn cancellation_terminal_state(local_stopped: bool, remote_stopped: bool) -> CancellationState {
    if local_stopped && remote_stopped {
        CancellationState::Completed
    } else {
        CancellationState::Failed
    }
}

// ── Configuration ────────────────────────────────────────────────────────

/// Policy knobs for the cancellation orchestrator.
#[derive(Debug, Clone)]
pub struct CancellationConfig {
    /// How long to wait after SIGTERM before escalating.
    pub grace_period: Duration,
    /// How long to wait for SIGKILL to take effect.
    pub kill_timeout: Duration,
    /// Timeout for SSH kill command to remote worker.
    pub remote_kill_timeout: Duration,
    /// Maximum number of non-forced escalation stages attempted.
    pub max_escalations: u32,
    /// Overall timeout for termination stages, including forced cancellation.
    /// Accounting and failure reporting follow without freeing unconfirmed work.
    pub cleanup_timeout: Duration,
}

impl Default for CancellationConfig {
    fn default() -> Self {
        Self {
            grace_period: Duration::from_secs(5),
            kill_timeout: Duration::from_secs(3),
            // Remote observation/cleanup owns one 30-second monotonic budget.
            // Match the fresh-channel recovery budget in the transfer path.
            // Leave room for SSH setup and draining the authenticated receipt:
            // the old 10s cap retained reservations after valid busy-worker
            // cleanup because it cut off the completion proof.
            remote_kill_timeout: Duration::from_secs(45),
            max_escalations: 3,
            // Include local TERM grace, the complete remote attempt, and local
            // KILL settlement. The overall deadline still bounds every stage.
            cleanup_timeout: Duration::from_secs(60),
        }
    }
}

// ── Per-Worker Debt Tracker ──────────────────────────────────────────────

/// Tracks cancellation frequency per worker for reliability integration.
/// All counters use timestamped vectors pruned to the DEBT_WINDOW so stale
/// events do not permanently inflate a worker's cancellation debt.
#[derive(Debug, Clone, Default)]
struct WorkerCancelStats {
    /// One admitted build is one incident, even when its cleanup needs retries.
    /// The admission timestamp distinguishes reused IDs in imported history.
    incidents: HashMap<(u64, String), CancellationIncident>,
    /// Recent cancellation timestamps (within window).
    recent_cancellations: Vec<Instant>,
    /// Recent escalation timestamps (within window).
    recent_escalations: Vec<Instant>,
    /// Recent cleanup failure timestamps (within window).
    recent_cleanup_failures: Vec<Instant>,
    /// Total builds observed (for rate computation).
    total_builds: u64,
}

#[derive(Debug, Clone)]
struct CancellationIncident {
    last_evidence_at: Instant,
    escalation_count: u32,
    cleanup_failed: bool,
}

const DEBT_WINDOW: Duration = Duration::from_secs(300); // 5 minutes

impl WorkerCancelStats {
    fn prune_events(&mut self, now: Instant) {
        for events in [
            &mut self.recent_cancellations,
            &mut self.recent_escalations,
            &mut self.recent_cleanup_failures,
        ] {
            events.retain(|at| now.saturating_duration_since(*at) < DEBT_WINDOW);
        }
    }

    fn record(
        &mut self,
        history: &crate::history::BuildHistory,
        record: &CancellationRecord,
        started_at: &str,
        now: Instant,
    ) {
        self.prune_events(now);
        // Keep an expired incident while the same build still owns capacity.
        // Otherwise a retry after a quiet five-minute window would revive old
        // debt. Finished incidents expire on the next record, bounding this
        // map by live ownership plus recent evidence, even without a selector.
        self.incidents.retain(|(id, started), incident| {
            // Finalization may just have removed this build from history.
            // Its successful last retry must not recreate an expired event.
            (*id == record.build_id && started == started_at)
                || now.saturating_duration_since(incident.last_evidence_at) < DEBT_WINDOW
                || history.active_build(*id).is_some_and(|build| {
                    build.worker_id == record.worker_id && build.started_at == *started
                })
        });
        let incident = self
            .incidents
            .entry((record.build_id, started_at.to_owned()))
            .or_insert_with(|| {
                self.recent_cancellations.push(now);
                CancellationIncident {
                    last_evidence_at: now,
                    escalation_count: 0,
                    cleanup_failed: false,
                }
            });

        // A stronger escalation or the first cleanup failure remains new
        // evidence. Repeating the same failed attempt neither multiplies the
        // evidence nor refreshes its original debt window.
        if record.escalation_count > incident.escalation_count {
            for _ in incident.escalation_count..record.escalation_count {
                self.recent_escalations.push(now);
            }
            incident.escalation_count = record.escalation_count;
            incident.last_evidence_at = now;
        }
        if !record.cleanup_ok && !incident.cleanup_failed {
            self.recent_cleanup_failures.push(now);
            incident.cleanup_failed = true;
            incident.last_evidence_at = now;
        }
    }

    fn debt(&mut self, now: Instant) -> f64 {
        self.prune_events(now);

        // Rate component: distinct cancellations per 5-minute window.
        // 5+ cancellations in 5 minutes → full rate debt.
        let rate_debt = (self.recent_cancellations.len() as f64 / 5.0).min(1.0);

        // Escalation component: 0.2 per newly observed escalation.
        let escalation_debt = (self.recent_escalations.len() as f64 * 0.2).min(0.6);

        // Cleanup failure component: 0.3 per incident's first failed cleanup.
        let cleanup_debt = (self.recent_cleanup_failures.len() as f64 * 0.3).min(0.6);

        // Weighted combination, capped at 1.0.
        (rate_debt * 0.4 + escalation_debt * 0.3 + cleanup_debt * 0.3).clamp(0.0, 1.0)
    }
}

// ── Orchestrator ─────────────────────────────────────────────────────────

/// Drives build cancellations through a deterministic state machine with
/// bounded escalation and cleanup guarantees. Clones share admission and debt.
#[derive(Clone)]
pub struct CancellationOrchestrator {
    config: CancellationConfig,
    /// Short, synchronous map operations only; never held across an await.
    /// A synchronous lock lets an attempt release its claim in Drop.
    active: Arc<Mutex<HashMap<u64, CancellationRecord>>>,
    /// Per-worker cancellation debt tracking.
    worker_stats: Arc<RwLock<HashMap<String, WorkerCancelStats>>>,
    /// Bound bulk work across concurrent requests and orchestrator clones.
    bulk_permits: Arc<tokio::sync::Semaphore>,
    /// Event bus for structured event emission.
    events: EventBus,
}

/// Owns only the in-flight claim, never the build reservation. Dropping an
/// interrupted operation must permit a retry, not certify remote termination.
struct CancellationAttempt {
    build_id: u64,
    active: Arc<Mutex<HashMap<u64, CancellationRecord>>>,
}

impl Drop for CancellationAttempt {
    fn drop(&mut self) {
        self.active
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.build_id);
    }
}

impl CancellationOrchestrator {
    /// Create a new orchestrator with the given config and event bus.
    pub fn new(config: CancellationConfig, events: EventBus) -> Self {
        Self {
            config,
            active: Arc::new(Mutex::new(HashMap::new())),
            worker_stats: Arc::new(RwLock::new(HashMap::new())),
            bulk_permits: Arc::new(tokio::sync::Semaphore::new(batch::MAX_BULK_CANCELLATIONS)),
            events,
        }
    }

    /// Admit one cancellation and await its result. Once admitted, the daemon
    /// task owns termination AND finalization; cancelling this wait must not
    /// abandon remote cleanup or interrupt a claimed history record's release.
    /// This survives caller cancellation, not shutdown of the daemon runtime.
    pub async fn cancel_build(
        &self,
        ctx: &DaemonContext,
        build_id: u64,
        reason: CancelReason,
        force: bool,
    ) -> CancelBuildResponse {
        let (mut record, project_id, attempt) = {
            let mut active = self
                .active
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(existing) = active.get(&build_id) {
                return CancelBuildResponse {
                    status: "cancelling".to_string(),
                    build_id,
                    worker_id: Some(existing.worker_id.clone()),
                    project_id: ctx
                        .history
                        .active_build(build_id)
                        .map(|build| build.project_id),
                    message: Some(format!(
                        "Cancellation already in progress (state: {})",
                        existing.state
                    )),
                    slots_released: existing.slots_released,
                };
            }
            // Resolve history after acquiring admission, not before an async
            // lock wait during which a prior cancellation may have finalized it.
            let Some(build) = ctx.history.active_build(build_id) else {
                return CancelBuildResponse {
                    status: "error".to_string(),
                    build_id,
                    worker_id: None,
                    project_id: None,
                    message: Some("Build not found or already completed".to_string()),
                    slots_released: 0,
                };
            };
            let abandoned_unlaunched =
                provably_unlaunched_before_source(&build, &ctx.client_lease_dir)
                    || provably_abandoned_unlaunched(&build, Instant::now(), |wrapper| {
                        client_lease_owns_source(&ctx.client_lease_dir, wrapper)
                    });
            let record = CancellationRecord {
                build_id,
                worker_id: build.worker_id,
                worker_endpoint: build.worker_endpoint,
                state: CancellationState::Requested,
                reason,
                requested_at: Instant::now(),
                completed_at: None,
                escalation_count: 0,
                remote_kill_attempted: false,
                remote_kill_confirmed: false,
                remote_record_absent: false,
                cleanup_ok: true,
                slots: build.slots,
                slots_released: 0,
                hook_pid: build.hook_pid,
                hook_process_identity: build.hook_process_identity.clone(),
                wrapper_already_exited: false,
                abandoned_unlaunched,
                remote_pgid_file: build.remote_pgid_file,
            };
            active.insert(build_id, record.clone());
            (
                record,
                build.project_id,
                CancellationAttempt {
                    build_id,
                    active: Arc::clone(&self.active),
                },
            )
        };

        let owner = self.clone();
        let context = ctx.clone();
        let failed_worker = record.worker_id.clone();
        let failed_project = project_id.clone();
        // There is no await between admission and transferring the guard into
        // the owned task. Dropping a JoinHandle detaches, rather than aborts,
        // the operation. Duplicate requests still share the same admission map.
        let operation = tokio::spawn(async move {
            let _attempt = attempt;
            // A normal completion may have won before this task was scheduled.
            // Do not signal the stale hook from the admission-time snapshot.
            let Some(current) = context.history.active_build(build_id) else {
                return CancelBuildResponse {
                    status: "error".to_string(),
                    build_id,
                    worker_id: Some(record.worker_id),
                    project_id: Some(project_id),
                    message: Some("Build completed before cancellation started".to_string()),
                    slots_released: 0,
                };
            };
            // Proven exit of the original wrapper permits remote recovery.
            // A reused PID is never adopted or signalled; uncertainty still
            // retains ownership rather than treating a failed probe as exit.
            let wrapper =
                wrapper_process_state(current.hook_pid, current.hook_process_identity.as_deref());
            if wrapper == WrapperProcessState::Unverified {
                return CancelBuildResponse {
                    status: "failed".into(),
                    build_id,
                    worker_id: Some(record.worker_id),
                    project_id: Some(project_id),
                    message: Some(
                        "Wrapper process identity unverified; reservation retained".into(),
                    ),
                    slots_released: 0,
                };
            }
            // Admission was only a snapshot. Recheck both current build and
            // client custody before the daemon-owned task acts on that proof.
            record.abandoned_unlaunched =
                provably_unlaunched_before_source(&current, &context.client_lease_dir)
                    || provably_abandoned_unlaunched(&current, Instant::now(), |wrapper| {
                        client_lease_owns_source(&context.client_lease_dir, wrapper)
                    });
            record.hook_pid = current.hook_pid;
            record.wrapper_already_exited = wrapper == WrapperProcessState::Exited;
            record.worker_endpoint = current.worker_endpoint;
            record.remote_pgid_file = current.remote_pgid_file;
            record.hook_process_identity = current.hook_process_identity.clone();
            record.slots = current.slots;

            owner.events.emit(
                "cancellation_requested",
                &serde_json::json!({
                    "build_id": build_id,
                    "worker_id": record.worker_id,
                    "project_id": project_id,
                    "reason": reason,
                    "force": force,
                }),
            );
            if !owner
                .execute_cancellation_with_recovery_admission(&context, &mut record, force)
                .await
            {
                // Administrative intent and transport recovery suspend this
                // automatic work, not the build's ownership. Do not finalize
                // history, release slots, or charge extra worker failure/debt.
                owner.events.emit(
                    "cancellation_deferred",
                    &serde_json::json!({
                        "build_id": build_id,
                        "worker_id": record.worker_id,
                        "reason": reason,
                        "active_build_retained": true,
                    }),
                );
                return CancelBuildResponse {
                    status: "deferred".into(),
                    build_id,
                    worker_id: Some(record.worker_id),
                    project_id: Some(project_id),
                    message: Some(
                        "Automatic cancellation deferred while worker recovery is suspended; \
                         active build and reservations retained"
                            .into(),
                    ),
                    slots_released: 0,
                };
            }
            // Keep finalization in this same task. Caller cancellation after
            // confirmation must not lose its slot-release/history owner.
            owner.run_cleanup(&context, &mut record).await;
            owner
                .record_cancellation_stats(&context.history, &record, &current.started_at)
                .await;
            let missing_endpoint = remote_cancellation_required(&record)
                && cancellation_transport_endpoint(&record).is_none();
            let zero_bytes_free = record.state != CancellationState::Completed
                && !missing_endpoint
                && worker_zero_bytes_free(&context.pool, &record.worker_id).await;

            CancelBuildResponse {
                status: if record.state == CancellationState::Completed {
                    "cancelled"
                } else {
                    "failed"
                }
                .to_string(),
                build_id,
                worker_id: Some(record.worker_id),
                project_id: Some(project_id),
                message: Some(match (record.state, force) {
                    (CancellationState::Completed, true) => {
                        "Build forcefully terminated".to_string()
                    }
                    (CancellationState::Completed, false) => {
                        "Build cancellation completed".to_string()
                    }
                    _ if missing_endpoint => {
                        "Original worker endpoint is unavailable; current inventory cannot prove \
                         historical process absence. Active build and reservations retained"
                            .to_string()
                    }
                    _ if zero_bytes_free => {
                        "Cancellation unconfirmed (cancel blocked: worker 0 bytes free); \
                         active build and reservations retained for retry"
                            .to_string()
                    }
                    _ => {
                        "Cancellation unconfirmed; active build and reservations retained for retry"
                            .to_string()
                    }
                }),
                slots_released: record.slots_released,
            }
        });
        match operation.await {
            Ok(response) => response,
            Err(error) => {
                warn!(build_id, %error, "Cancellation task ended unexpectedly");
                CancelBuildResponse {
                    status: "failed".to_string(),
                    build_id,
                    worker_id: Some(failed_worker),
                    project_id: Some(failed_project),
                    message: Some(
                        "Cancellation task ended unexpectedly; check active history before retrying"
                            .to_string(),
                    ),
                    slots_released: 0,
                }
            }
        }
    }

    /// Cancel the current snapshot with bounded, daemon-owned concurrency.
    /// Caller interruption does not abandon later builds in the snapshot.
    pub async fn cancel_all_builds(
        &self,
        ctx: &DaemonContext,
        force: bool,
    ) -> CancelAllBuildsResponse {
        batch::cancel_all_builds(self, ctx, force).await
    }

    /// Administrative disable stops automatic recovery dials, including work
    /// already admitted on an old or absent endpoint. It never invalidates
    /// that build's ownership. Explicit cancellation remains a bounded user
    /// override, and local-only abandoned reservations need no SSH permission.
    async fn execute_cancellation_with_recovery_admission(
        &self,
        ctx: &DaemonContext,
        record: &mut CancellationRecord,
        force: bool,
    ) -> bool {
        let Some(deadline) = self.cancellation_deadline() else {
            record.state = CancellationState::Failed;
            record.cleanup_ok = false;
            return true;
        };
        let mut started = false;
        // The fenced admission chain is deep: keep its state machine on the
        // heap so it is not inlined into every enclosing future's layout or
        // a caller's stack (a #[tokio::test] stack overflowed on it).
        let admitted = before_cancellation_deadline(
            deadline,
            Box::pin(self.execute_cancellation_admitted(
                ctx,
                record,
                force,
                deadline,
                &mut started,
            )),
        )
        .await;
        match admitted {
            Some(admitted) => admitted,
            None if !started => {
                // Local admission contention is not a failed worker attempt.
                // Retain ownership and permit a later automatic retry.
                false
            }
            None => {
                Self::finish_cancellation_attempt(record, deadline, true);
                true
            }
        }
    }

    async fn execute_cancellation_admitted(
        &self,
        ctx: &DaemonContext,
        record: &mut CancellationRecord,
        force: bool,
        deadline: TokioInstant,
        started: &mut bool,
    ) -> bool {
        if TokioInstant::now() >= deadline {
            return false;
        }
        if record.reason == CancelReason::User || !remote_cancellation_required(record) {
            *started = true;
            self.execute_cancellation_until(record, force, deadline)
                .await;
            return true;
        }
        if let Some(store) = &ctx.admin_disable_store {
            let mut store = store.lock().await;
            if TokioInstant::now() >= deadline {
                return false;
            }
            let Some(mut permit) = store.automatic_network_permit(&record.worker_id) else {
                return false;
            };
            drop(store);
            if TokioInstant::now() >= deadline {
                return false;
            }
            // No store lock spans signals or SSH. A disable revokes the ID's
            // permit even when inventory was removed/re-added or persistence
            // failed; dropping the operation terminates its owned transport.
            return permit
                .run(self.execute_automatic_cancellation(ctx, record, force, deadline, started))
                .await
                .unwrap_or(false);
        }

        self.execute_automatic_cancellation(ctx, record, force, deadline, started)
            .await
    }

    async fn execute_automatic_cancellation(
        &self,
        ctx: &DaemonContext,
        record: &mut CancellationRecord,
        force: bool,
        deadline: TokioInstant,
        started: &mut bool,
    ) -> bool {
        if TokioInstant::now() >= deadline {
            return false;
        }
        // Nonpersistent embedded/test contexts still honor live disablement.
        // Do not use background_network_allowed: health readiness and today's
        // endpoint are not authority over a historical build's process group.
        if ctx.admin_disable_store.is_none() {
            let worker = ctx.pool.get(&WorkerId::new(&record.worker_id)).await;
            if TokioInstant::now() >= deadline {
                return false;
            }
            if let Some(worker) = worker {
                let disabled = worker.is_disabled().await;
                if TokioInstant::now() >= deadline || disabled {
                    return false;
                }
            }
        }
        // Without a process record no SSH answer can confirm termination.
        // Keep that existing no-network failure path; a connectivity probe
        // cannot create the missing ownership evidence either.
        if remote_answer_can_confirm(record)
            && let Some(owned) = cancellation_transport_endpoint(record)
        {
            let permit = ctx.pool.owned_recovery_admission(owned).await;
            if TokioInstant::now() >= deadline {
                return false;
            }
            let Some(mut permit) = permit else {
                return false;
            };
            // The same endpoint gate covers current health, historical
            // cancellation and lease recovery. A different build cannot
            // bypass its outage deadline after inventory removal/retarget.
            return permit
                .run_until(
                    async {
                        if TokioInstant::now() >= deadline {
                            return false;
                        }
                        *started = true;
                        self.execute_cancellation_until(record, force, deadline)
                            .await;
                        true
                    },
                    deadline,
                )
                .await
                .unwrap_or(false);
        }
        if TokioInstant::now() >= deadline {
            return false;
        }
        *started = true;
        self.execute_cancellation_until(record, force, deadline)
            .await;
        true
    }

    fn cancellation_deadline(&self) -> Option<TokioInstant> {
        let cleanup_timeout = scale_duration(self.config.cleanup_timeout);
        if cleanup_timeout.is_zero() {
            return None;
        }
        TokioInstant::now().checked_add(cleanup_timeout)
    }

    #[cfg(test)]
    async fn execute_cancellation(&self, record: &mut CancellationRecord, force: bool) {
        let Some(deadline) = self.cancellation_deadline() else {
            record.state = CancellationState::Failed;
            record.cleanup_ok = false;
            return;
        };
        self.execute_cancellation_until(record, force, deadline)
            .await;
    }

    /// Admission, termination and observation consume one original budget.
    async fn execute_cancellation_until(
        &self,
        record: &mut CancellationRecord,
        force: bool,
        deadline: TokioInstant,
    ) {
        let timed_out = before_cancellation_deadline(
            deadline,
            self.execute_cancellation_stages(record, force, deadline),
        )
        .await
        .is_none();
        Self::finish_cancellation_attempt(record, deadline, timed_out);
    }

    fn finish_cancellation_attempt(
        record: &mut CancellationRecord,
        deadline: TokioInstant,
        timed_out: bool,
    ) {
        let timed_out = timed_out || TokioInstant::now() >= deadline;
        if timed_out || record.state != CancellationState::Completed {
            record.state = CancellationState::Failed;
            record.cleanup_ok = false;
            // Preserve any earlier timely remote receipt. A later local
            // settlement timeout must not manufacture remote failure evidence.
            warn!(
                "Cancellation of build {} unconfirmed (timed_out={}); retaining active state",
                record.build_id, timed_out
            );
        }
    }

    /// Open the stable kernel handle before validating the recorded identity.
    /// Exit/PID reuse after validation cannot redirect pidfd_send_signal.
    #[cfg(target_os = "linux")]
    fn verified_hook_handle(record: &CancellationRecord) -> Option<std::os::fd::OwnedFd> {
        use rustix::process::{Pid, PidfdFlags, pidfd_open};

        let pid = i32::try_from(record.hook_pid).ok().filter(|pid| *pid > 1)?;
        let expected = record.hook_process_identity.as_deref()?;
        let handle = pidfd_open(Pid::from_raw(pid)?, PidfdFlags::empty()).ok()?;
        if crate::history::process_identity(record.hook_pid).as_deref() != Some(expected) {
            return None;
        }
        Some(handle)
    }

    async fn send_verified_signal(
        &self,
        record: &CancellationRecord,
        force: bool,
        deadline: TokioInstant,
    ) -> bool {
        if TokioInstant::now() >= deadline {
            return false;
        }
        if wrapper_process_state(record.hook_pid, record.hook_process_identity.as_deref())
            == WrapperProcessState::Exited
        {
            return TokioInstant::now() < deadline;
        }
        #[cfg(target_os = "linux")]
        if let Some(handle) = Self::verified_hook_handle(record) {
            let signal = if force {
                rustix::process::Signal::KILL
            } else {
                rustix::process::Signal::TERM
            };
            // Opening the pidfd and reading identity can themselves stall.
            // Revalidate time immediately before the irreversible signal.
            if TokioInstant::now() >= deadline {
                return false;
            }
            return rustix::process::pidfd_send_signal(&handle, signal).is_ok();
        }
        #[cfg(not(target_os = "linux"))]
        let _ = force;
        warn!(
            "Skipping unverified local signal for build {}",
            record.build_id
        );
        false
    }

    async fn execute_cancellation_stages(
        &self,
        record: &mut CancellationRecord,
        force: bool,
        deadline: TokioInstant,
    ) {
        if TokioInstant::now() >= deadline {
            return;
        }
        // Losing the hook does not prove that its remote process group exited.
        // Only builds with no reservation AND no remote identity may skip SSH,
        // or an abandoned reservation that never reported a record path. An
        // abandoned build WITH a path still asks the worker, where a record
        // that is gone counts as proof of death (see `try_remote_kill`).
        let remote_required = remote_cancellation_required(record);
        if record.abandoned_unlaunched {
            warn!(
                build_id = record.build_id,
                worker_id = %record.worker_id,
                slots = record.slots,
                "Releasing abandoned reservation that never launched remote work"
            );
            self.events.emit(
                "cancellation_abandoned_reservation_released",
                &serde_json::json!({
                    "build_id": record.build_id,
                    "worker_id": record.worker_id,
                    "slots": record.slots,
                    "hook_pid": record.hook_pid,
                }),
            );
        }

        // Force skips grace, not confirmation or the overall termination budget.
        if force {
            record.state = CancellationState::Escalated;
            if record.hook_pid > 0 {
                self.send_verified_signal(record, true, deadline).await;
            }
            if TokioInstant::now() >= deadline {
                return;
            }
            let remote_stopped = !remote_required || self.try_remote_kill(record, deadline).await;
            let local_stopped =
                wait_for_wrapper_exit(record, self.config.kill_timeout, deadline).await;
            record.state = cancellation_terminal_state(
                local_stopped && TokioInstant::now() < deadline,
                remote_stopped,
            );
            return;
        }

        // Step 1: Send SIGTERM.
        record.state = CancellationState::TermSent;
        if record.hook_pid > 0 {
            self.send_verified_signal(record, false, deadline).await;
        }

        let local_stopped = wait_for_wrapper_exit(record, self.config.grace_period, deadline).await;
        if TokioInstant::now() >= deadline {
            return;
        }
        if local_stopped {
            let remote_stopped =
                !remote_required || self.attempt_remote_kill_stage(record, deadline).await;
            record.state =
                cancellation_terminal_state(TokioInstant::now() < deadline, remote_stopped);
            return;
        }

        // Step 2: Terminate remote work, preserving its result through SIGKILL.
        let remote_stopped =
            !remote_required || self.attempt_remote_kill_stage(record, deadline).await;
        if remote_stopped
            && wait_for_wrapper_exit(record, Duration::from_millis(500), deadline).await
            && TokioInstant::now() < deadline
        {
            record.state = CancellationState::Completed;
            return;
        }

        if TokioInstant::now() >= deadline || record.escalation_count >= self.config.max_escalations
        {
            record.state = CancellationState::Failed;
            return;
        }

        // Step 3: Escalate locally, but never turn a failed SSH kill into success.
        record.escalation_count += 1;
        self.events.emit(
            "cancellation_escalated",
            &serde_json::json!({
                "build_id": record.build_id,
                "worker_id": record.worker_id,
                "stage": "sigkill",
                "escalation_count": record.escalation_count,
            }),
        );

        record.state = CancellationState::Escalated;
        if record.hook_pid > 0 {
            self.send_verified_signal(record, true, deadline).await;
        }
        let local_stopped = wait_for_wrapper_exit(record, self.config.kill_timeout, deadline).await;
        record.state = cancellation_terminal_state(
            local_stopped && TokioInstant::now() < deadline,
            remote_stopped,
        );
    }

    async fn attempt_remote_kill_stage(
        &self,
        record: &mut CancellationRecord,
        deadline: TokioInstant,
    ) -> bool {
        if TokioInstant::now() >= deadline || record.escalation_count >= self.config.max_escalations
        {
            return false;
        }
        record.escalation_count += 1;
        self.events.emit(
            "cancellation_escalated",
            &serde_json::json!({
                "build_id": record.build_id,
                "worker_id": record.worker_id,
                "stage": "remote_kill",
                "escalation_count": record.escalation_count,
            }),
        );

        record.state = CancellationState::RemoteKillSent;
        self.try_remote_kill(record, deadline).await
    }

    /// Attempt to kill the remote process on the worker via SSH.
    async fn try_remote_kill(
        &self,
        record: &mut CancellationRecord,
        caller_deadline: TokioInstant,
    ) -> bool {
        let remote_kill_timeout = scale_duration(self.config.remote_kill_timeout);
        let Some(deadline) = TokioInstant::now().checked_add(remote_kill_timeout) else {
            return false;
        };
        let deadline = deadline.min(caller_deadline);
        if TokioInstant::now() >= deadline {
            return false;
        }
        record.remote_kill_attempted = true;
        record.remote_kill_confirmed = false;
        record.remote_record_absent = false;

        // The answer is known without asking: see `remote_answer_can_confirm`.
        // A build fenced by a lease that still owns worker source is
        // re-cancelled every stuck-detector tick, and on css on 2026-10-13
        // each tick spent an SSH round trip per such build just to run
        // `exit 42` on the worker (~1,400 an hour to one production worker).
        if !remote_answer_can_confirm(record) {
            debug!(
                build_id = record.build_id,
                worker_id = %record.worker_id,
                "No remote process-group record; skipping an SSH that cannot confirm (reservation retained)"
            );
            return false;
        }

        if cancellation_transport_endpoint(record).is_none() {
            warn!(
                build_id = record.build_id,
                worker_id = %record.worker_id,
                "Remote cancellation has no admitted endpoint; reservation retained"
            );
            return false;
        }
        let observed_record = &*record;
        let ssh_result = remote_cancellation_attempt_before(
            deadline,
            rch_common::ssh::ssh_can_disable_background(
                std::path::Path::new("ssh"),
                deadline.saturating_duration_since(TokioInstant::now()),
            ),
            move |foreground| async move {
                let mut ssh = build_remote_kill_command(observed_record, foreground)
                    .ok_or_else(|| anyhow::anyhow!("Remote cancellation lost endpoint evidence"))?;
                Ok::<_, anyhow::Error>(remote_cancellation_output(&mut ssh, deadline).await?)
            },
        )
        .await;

        match ssh_result {
            Some(Ok(output)) => {
                let success = confirm_remote_cancellation_before(record, &output, deadline);
                debug!(
                    "Remote kill for build {} on {}: success={}",
                    record.build_id, record.worker_id, success
                );
                success
            }
            Some(Err(e)) => {
                warn!(
                    "Remote kill SSH command failed for build {}: {}",
                    record.build_id, e
                );
                false
            }
            None => {
                warn!(
                    "Remote kill timed out for build {} on {}",
                    record.build_id, record.worker_id
                );
                false
            }
        }
    }

    async fn capture_worker_health_snapshot(
        &self,
        ctx: &DaemonContext,
        worker_id: &str,
    ) -> Option<CancellationWorkerHealthSnapshot> {
        let worker = ctx.pool.get(&WorkerId::new(worker_id)).await?;
        let status = worker.status().await;
        let pressure = worker.pressure_assessment().await;

        Some(CancellationWorkerHealthSnapshot {
            status: worker_status_label(status).to_string(),
            speed_score: worker.get_speed_score(),
            used_slots: worker.used_slots(),
            available_slots: worker.available_slots().await,
            pressure_state: pressure.state.to_string(),
            pressure_reason_code: pressure.reason_code,
        })
    }

    /// Finalize confirmed cancellations; report failures without losing ownership.
    /// Failed attempts must leave the active build available to cleanup/retry.
    async fn run_cleanup(&self, ctx: &DaemonContext, record: &mut CancellationRecord) {
        let worker_id = &record.worker_id;

        // A failed attempt is not a terminal build. Taking it out of history
        // would both release unconfirmed capacity and prevent a later retry.
        let claimed_active = if record.state == CancellationState::Completed {
            ctx.history.active_build(record.build_id)
        } else {
            record.state = CancellationState::Failed;
            record.cleanup_ok = false;
            record.slots_released = 0;
            None
        };
        self.record_unconfirmed_remote_health(ctx, record).await;
        let mut history_ok = false;

        // 3. Build cancellation metadata and write finalized cancelled record.
        let elapsed = record.requested_at.elapsed();
        record.completed_at = Some(Instant::now());

        let decision_path = cancellation_decision_path(record);
        let escalation_stage = cancellation_escalation_stage(record);
        let operation_id = cancellation_operation_id(record.build_id);
        let cancel_origin = record.reason.to_string();
        let worker_health = self.capture_worker_health_snapshot(ctx, worker_id).await;

        if let Some(state) = claimed_active {
            // #134: the wrapper can die after persisting a confirmed failure
            // but before releasing the slot (e.g. the source barrier changed).
            // Only change what history reports. Cancellation, cache feedback
            // and source retirement retain their own independent evidence.
            let exit_code = if record.reason == CancelReason::StuckDetector
                && record.wrapper_already_exited
                && !record.abandoned_unlaunched
            {
                crate::lease_recovery::abandoned_remote_failure(
                    &state,
                    &ctx.client_lease_dir,
                    std::path::Path::new(&ctx.socket_path),
                )
                .await
                .unwrap_or(130)
            } else {
                130
            };
            let cancellation = BuildCancellationMetadata {
                operation_id: operation_id.clone(),
                origin: cancel_origin.clone(),
                reason_code: record.reason.to_string(),
                decision_path: decision_path
                    .iter()
                    .map(|stage| (*stage).to_string())
                    .collect(),
                escalation_stage: escalation_stage.to_string(),
                escalation_count: record.escalation_count,
                remote_kill_attempted: record.remote_kill_attempted,
                cleanup_ok: record.cleanup_ok,
                history_cancelled: true,
                final_state: record.state.to_string(),
                worker_health: worker_health.as_ref().map(worker_health_for_history),
            };
            match ctx.history.complete_durable(
                state.id,
                &state.worker_id,
                state.local_wrapper_id.as_deref(),
                crate::history::BuildCompletion {
                    exit_code,
                    duration_ms: None,
                    bytes_transferred: None,
                    disk_peak_output_bytes: None,
                    disk_peak_growth_bytes: None,
                    disk_observation: None,
                    timing: None,
                    cancellation: Some(cancellation),
                },
            ) {
                Ok(Some((state, _))) => {
                    history_ok = true;
                    ctx.pool
                        .release_slots(&WorkerId::new(&state.worker_id), state.slots)
                        .await;
                    record.slots_released = state.slots;
                    if let Some(endpoint) = state.worker_endpoint.as_ref()
                        && let Some(worker) = ctx.pool.get(&endpoint.config.id).await
                    {
                        // A client that died before it launched anything says
                        // nothing about the worker.
                        if matches!(
                            record.reason,
                            CancelReason::Timeout | CancelReason::StuckDetector
                        ) && !record.abandoned_unlaunched
                            && let Some(_endpoint_guard) =
                                worker.lock_current_endpoint(endpoint).await
                        {
                            worker
                                .record_failure(Some(format!(
                                    "build cancelled by {}",
                                    record.reason
                                )))
                                .await;
                        }
                        // A cancelled build's partial cache belongs to the
                        // endpoint that ran it, including across an A -> B -> A
                        // retarget. The selector takes its cache lock first.
                        ctx.worker_selector
                            .record_bound_remote_completion(
                                &worker,
                                endpoint,
                                &state.project_id,
                                &state.command,
                                130,
                                state.remote_command_started(),
                            )
                            .await;
                        if state.has_disk_budget_reservation() {
                            crate::health::spawn_background_disk_capacity_refresh(
                                worker,
                                ctx.worker_selector.ssh_pool.clone(),
                            );
                        }
                    }
                    if let Some(endpoint) = state.worker_endpoint.as_ref() {
                        crate::bypass_recovery_service::request_recovery_after_settlement(
                            &ctx.pool,
                            ctx.bypass_store.as_deref(),
                            endpoint,
                        )
                        .await;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    warn!(
                        "Unable to persist cancellation for {}: {error}",
                        record.build_id
                    );
                    record.state = CancellationState::Failed;
                    record.cleanup_ok = false;
                }
            }
            if !cfg!(test) {
                crate::metrics::dec_active_builds("remote");
                crate::metrics::inc_build_total("cancelled", "remote");
            }
        }

        // 4. Emit completion or failure event.
        let event_name = match record.state {
            CancellationState::Completed => "cancellation_completed",
            _ => "cancellation_failed",
        };

        self.events.emit(
            event_name,
            &serde_json::json!({
                "operation_id": operation_id,
                "build_id": record.build_id,
                "worker_id": record.worker_id,
                "reason": record.reason,
                "cancel_origin": cancel_origin,
                "state": record.state,
                "decision_path": decision_path,
                "escalation_stage": escalation_stage,
                "escalation_count": record.escalation_count,
                "remote_kill_attempted": record.remote_kill_attempted,
                "remote_kill_confirmed": record.remote_kill_confirmed,
                "slots_released": record.slots_released,
                "elapsed_ms": duration_millis_u64(elapsed),
                "cleanup_ok": record.cleanup_ok,
                "history_cancelled": history_ok,
                "active_build_retained": ctx.history.active_build(record.build_id).is_some(),
                "worker_health": worker_health,
            }),
        );

        if !history_ok && record.state == CancellationState::Completed {
            // Build was already gone from active — not necessarily an error
            // if another codepath cleaned it up.
            debug!(
                "Build {} was not in active history during cleanup (may have already completed)",
                record.build_id
            );
        }
    }

    /// A failed remote observation excludes new work without claiming that the
    /// old job stopped. Missing admission evidence and purely local failures
    /// cannot accuse today's worker, even when they retain the same build.
    async fn record_unconfirmed_remote_health(
        &self,
        ctx: &DaemonContext,
        record: &CancellationRecord,
    ) {
        // A worker that answered "no such record" observed its process
        // table correctly; only the daemon lacks proof the build is old
        // enough. One such answer bypassed a healthy worker for ~50 min.
        if record.state != CancellationState::Failed
            || !record.remote_kill_attempted
            || record.remote_kill_confirmed
            || record.remote_record_absent
            || !remote_answer_can_confirm(record)
        {
            return;
        }
        let _release = ctx.history.lock_releases().await;
        let Some(owner) = ctx.history.active_build(record.build_id) else {
            return;
        };
        if owner.cancel_incident_retired
            || owner.worker_id != record.worker_id
            || owner.location != rch_common::BuildLocation::Remote
            || owner.remote_pgid_file != record.remote_pgid_file
        {
            return;
        }
        let (Some(endpoint), Some(owned_endpoint)) = (
            record.worker_endpoint.as_ref(),
            owner.worker_endpoint.as_ref(),
        ) else {
            return;
        };
        if endpoint.generation != owned_endpoint.generation
            || !crate::workers::WorkerEndpointIdentity::from_config(&endpoint.config)
                .matches_config(&owned_endpoint.config)
            || rch_common::declared_os(&endpoint.config.tags)
                .is_some_and(|os| os.eq_ignore_ascii_case("windows"))
        {
            return;
        }
        let Some(worker) = ctx.pool.get(&WorkerId::new(&record.worker_id)).await else {
            return;
        };
        let Some(store) = &ctx.bypass_store else {
            if let Some(_endpoint) = worker.lock_current_endpoint(endpoint).await {
                worker
                    .enter_bypass(rch_common::BypassFailureClass::ProcessObservation)
                    .await;
                warn!(
                    build_id = record.build_id,
                    "Remote cancellation unconfirmed; worker excluded but durable bypass storage unavailable"
                );
            }
            return;
        };
        if let Err(error) = crate::bypass_recovery_service::record_cancellation_observation_failure(
            store,
            &worker,
            endpoint,
            &ctx.history,
            owner.id,
            u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0),
        )
        .await
        {
            warn!(
                build_id = record.build_id,
                %error,
                "Unable to persist remote cancellation process-observation failure"
            );
        }
    }

    /// Record cancellation stats for a worker (for debt computation).
    async fn record_cancellation_stats(
        &self,
        history: &crate::history::BuildHistory,
        record: &CancellationRecord,
        started_at: &str,
    ) {
        let mut stats = self.worker_stats.write().await;
        let entry = stats.entry(record.worker_id.clone()).or_default();
        entry.record(history, record, started_at, Instant::now());
    }

    /// Compute cancellation debt for a worker (0.0 = clean, 1.0 = saturated).
    ///
    /// Used by the reliability model as a 5th signal.
    pub async fn cancellation_debt(&self, worker_id: &str) -> f64 {
        let mut stats = self.worker_stats.write().await;
        let Some(entry) = stats.get_mut(worker_id) else {
            return 0.0; // No cancellation history → no debt.
        };

        entry.debt(Instant::now())
    }

    /// Get active (in-flight) cancellation records.
    pub async fn active_cancellations(&self) -> Vec<CancellationRecord> {
        self.active
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Increment the total builds counter for a worker (for rate computation).
    pub async fn record_build(&self, worker_id: &str) {
        let mut stats = self.worker_stats.write().await;
        let entry = stats.entry(worker_id.to_string()).or_default();
        entry.total_builds += 1;
    }
}

// ── Process signal helpers ───────────────────────────────────────────────

// Keep the executable protocol as a shell source so tests run the exact bytes
// sent to workers, including the process-table verification after signalling.
const REMOTE_CANCELLATION_SCRIPT: &str = include_str!("cancellation_remote.sh");

/// Build a cancellation transport only from immutable admission evidence.
/// Today's worker ID may name a replacement. Even a read-only absence probe
/// against that replacement cannot settle the historical build's reservation.
/// Persisted admission coordinates remain usable after restart; missing legacy
/// coordinates stay unknown instead of inheriting current inventory authority.
fn cancellation_transport_endpoint(
    record: &CancellationRecord,
) -> Option<&rch_common::WorkerConfig> {
    let config = &record.worker_endpoint.as_ref()?.config;
    (config.id.as_str() == record.worker_id).then_some(config)
}

fn build_remote_kill_command(
    record: &CancellationRecord,
    can_disable_background: bool,
) -> Option<tokio::process::Command> {
    let config = cancellation_transport_endpoint(record)?;
    let mut ssh = tokio::process::Command::new("ssh");
    rch_common::ssh::configure_oneshot_ssh(&mut ssh, can_disable_background);
    let connect_timeout = rch_common::timing::ceil_seconds(scale_duration(Duration::from_secs(5)));
    ssh.args([
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        &format!("ConnectTimeout={connect_timeout}"),
        "-o",
        "BatchMode=yes",
        "-i",
        &config.identity_file,
    ]);
    if let Some(options) = rch_common::ssh::identities_only_args(&config.identity_file) {
        ssh.args(options);
    }
    let script = build_remote_kill_script(record.remote_pgid_file.as_deref(), record.build_id);
    ssh.arg(format!("{}@{}", config.user, config.host))
        .arg(script)
        // The timeout owns this local SSH process even if the caller exits.
        .kill_on_drop(true);
    Some(ssh)
}

/// The foreground-client inspection and remote spawn share the caller's
/// remaining allowance. No ready inspection can start SSH after expiry.
async fn remote_cancellation_attempt_before<I, E, F>(
    deadline: TokioInstant,
    inspection: I,
    execute: E,
) -> Option<anyhow::Result<std::process::Output>>
where
    I: std::future::Future<Output = anyhow::Result<bool>>,
    E: FnOnce(bool) -> F,
    F: std::future::Future<Output = anyhow::Result<std::process::Output>>,
{
    before_cancellation_deadline(deadline, async {
        let foreground = inspection.await?;
        if TokioInstant::now() >= deadline {
            anyhow::bail!("Remote cancellation deadline exceeded during SSH inspection");
        }
        execute(foreground).await
    })
    .await
}

// Cancellation stdout is one short receipt; stderr may contain SSH/control
// diagnostics. Both streams together retain at most 68 KiB plus two overflow
// probe bytes, even if a worker or ProxyCommand writes continuously.
const REMOTE_CANCELLATION_STDOUT_LIMIT: usize = 4 * 1024;
const REMOTE_CANCELLATION_STDERR_LIMIT: usize = 64 * 1024;

/// Own the cancellation transport and its ProxyCommand descendants together.
/// A stream error, overflow, or the caller's deadline drops this owner and
/// stops the group, without treating local termination as remote completion.
async fn remote_cancellation_output(
    command: &mut tokio::process::Command,
    deadline: TokioInstant,
) -> std::io::Result<std::process::Output> {
    rch_common::ssh::capture_control_output(
        command,
        None,
        REMOTE_CANCELLATION_STDOUT_LIMIT,
        REMOTE_CANCELLATION_STDERR_LIMIT,
        deadline,
    )
    .await
}

fn build_remote_kill_script(remote_pgid_file: Option<&str>, build_id: u64) -> String {
    let Some(remote_pgid_file) = remote_pgid_file else {
        // Matching command text cannot prove that a build's descendants exited.
        // Retain the reservation when no process-group identity was recorded.
        return "exit 42".to_owned();
    };
    let protocol = format!(
        "{}{}\n{}",
        shell_prefix(),
        rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT,
        REMOTE_CANCELLATION_SCRIPT
    );
    format!(
        "sh -c {} sh {} {build_id}",
        shell_escape::escape(std::borrow::Cow::Borrowed(protocol.as_str())),
        shell_escape::escape(std::borrow::Cow::Borrowed(remote_pgid_file)),
    )
}

/// Without a recorded process-group file on a POSIX worker, no SSH answer can
/// confirm a kill ([`remote_kill_confirmed`]) or prove the record absent
/// ([`remote_record_absent`]), so the reservation is retained either way.
fn remote_answer_can_confirm(record: &CancellationRecord) -> bool {
    has_confirmable_remote_pgid_file(record)
}

/// The worker no longer holds the build's process record (see
/// `cancellation_remote.sh`). Proof of death only for an abandoned build.
fn remote_record_absent(output: &std::process::Output, build_id: u64) -> bool {
    output.status.code() == Some(42)
        && output.stdout.as_slice()
            == format!("RCH_REMOTE_RECORD_ABSENT_V1:{build_id}\n").as_bytes()
}

fn remote_kill_confirmed(output: &std::process::Output, build_id: u64) -> bool {
    // Neither SSH exit zero nor partial/stale output is a termination receipt.
    output.status.success()
        && output.stdout.as_slice() == format!("RCH_REMOTE_CANCELLED_V1:{build_id}\n").as_bytes()
}

fn confirm_remote_cancellation_before(
    record: &mut CancellationRecord,
    output: &std::process::Output,
    deadline: TokioInstant,
) -> bool {
    if TokioInstant::now() >= deadline {
        return false;
    }
    let absent = remote_record_absent(output, record.build_id);
    let success =
        remote_kill_confirmed(output, record.build_id) || (record.abandoned_unlaunched && absent);
    if TokioInstant::now() >= deadline {
        return false;
    }
    record.remote_record_absent = absent;
    record.remote_kill_confirmed = success;
    success
}

/// Use the existing safe syscall wrapper: spawning /bin/kill can block the
/// runtime before an async deadline can be polled, especially under fork load.
#[cfg(test)]
fn send_signal_to_process(pid: u32, force: bool) -> bool {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    // Never reinterpret an invalid hook PID as a process-group/broadcast signal.
    if pid <= 1 {
        return false;
    }
    let signal = if force {
        Signal::SIGKILL
    } else {
        Signal::SIGTERM
    };
    match kill(Pid::from_raw(pid), signal) {
        Ok(()) => true,
        Err(error) => {
            debug!("Failed to send {signal} to process {pid}: {error}");
            false
        }
    }
}

// Only `wait_for_process_exit` (itself `#[cfg(test)]`) calls this; ungated it
// was dead code in the daemon binary and failed `clippy -D warnings`.
#[cfg(test)]
fn is_process_alive(pid: u32) -> bool {
    use nix::errno::Errno;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;

    if pid == 0 {
        return false;
    }
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some((_, fields)) = stat.rsplit_once(") ")
        && matches!(fields.split_whitespace().next(), Some("Z" | "X"))
    {
        // A zombie has already exited; its parent may not have reaped it yet.
        return false;
    }
    // Permission and other probe errors are not evidence of process absence.
    !matches!(kill(Pid::from_raw(raw_pid), None), Err(Errno::ESRCH))
}

async fn wait_for_wrapper_exit(
    record: &CancellationRecord,
    budget: Duration,
    caller_deadline: TokioInstant,
) -> bool {
    let started = TokioInstant::now();
    if started >= caller_deadline {
        return false;
    }
    let observe =
        || wrapper_process_state(record.hook_pid, record.hook_process_identity.as_deref());
    match observe() {
        WrapperProcessState::Exited => return TokioInstant::now() < caller_deadline,
        WrapperProcessState::Unverified => return false,
        WrapperProcessState::Running => {}
    }
    if budget.is_zero() {
        return false;
    }
    let Some(deadline) = started.checked_add(budget) else {
        return false;
    };
    let deadline = deadline.min(caller_deadline);
    before_cancellation_deadline(deadline, async {
        loop {
            if TokioInstant::now() >= deadline {
                return false;
            }
            match observe() {
                WrapperProcessState::Exited => return TokioInstant::now() < deadline,
                WrapperProcessState::Unverified => return false,
                WrapperProcessState::Running => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
async fn wait_for_process_exit(pid: u32, budget: Duration) -> bool {
    if !is_process_alive(pid) {
        return true;
    }
    if budget.is_zero() {
        return false;
    }
    tokio::time::timeout(budget, async {
        while is_process_alive(pid) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .is_ok()
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(all(test, target_os = "linux"))]
pub(crate) async fn run_automatic_cancellation_fixture(test_name: &str) {
    tests::run_admin_cancel_fixture(test_name).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::benchmark_queue::BenchmarkQueue;
    use crate::benchmark_scheduler::{BenchmarkScheduler, SchedulerConfig};
    use crate::events::EventBus;
    use crate::history::BuildHistory;
    use crate::selection::WorkerSelector;
    use crate::self_test::{
        DEFAULT_RESULT_CAPACITY, DEFAULT_RUN_CAPACITY, SelfTestHistory, SelfTestService,
    };
    use crate::workers::WorkerPool;
    use chrono::Duration as ChronoDuration;
    use rch_common::SelfTestConfig;
    use std::sync::Arc;
    use std::time::Instant;

    #[test]
    fn test_duration_millis_u64_saturates() {
        assert_eq!(duration_millis_u64(Duration::from_secs(u64::MAX)), u64::MAX);
    }

    pub(super) fn test_events() -> EventBus {
        EventBus::new(64)
    }

    pub(super) fn test_config() -> CancellationConfig {
        CancellationConfig {
            grace_period: Duration::from_millis(100),
            kill_timeout: Duration::from_millis(50),
            remote_kill_timeout: Duration::from_secs(1),
            max_escalations: 3,
            cleanup_timeout: Duration::from_secs(5),
        }
    }

    #[tokio::test]
    async fn remote_cancellation_capture_preserves_exact_limits_and_complete_receipts() {
        for mode in ["both-limits", "receipt"] {
            let mut command = tokio::process::Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    r#"set -eu
if [ "$1" = receipt ]; then
    printf 'RCH_REMOTE_CANCELLED_V1:42\n'
else
    dd if=/dev/zero bs="$2" count=1 2>/dev/null
fi
dd if=/dev/zero bs="$3" count=1 >&2 2>/dev/null
"#,
                    "cancellation-capture-limits",
                    mode,
                ])
                .arg(REMOTE_CANCELLATION_STDOUT_LIMIT.to_string())
                .arg(REMOTE_CANCELLATION_STDERR_LIMIT.to_string());
            let deadline = TokioInstant::now() + Duration::from_secs(5);
            let output = tokio::time::timeout_at(
                deadline,
                remote_cancellation_output(&mut command, deadline),
            )
            .await
            .expect("bounded capture must drain both streams concurrently")
            .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stderr, vec![0; REMOTE_CANCELLATION_STDERR_LIMIT]);
            if mode == "both-limits" {
                assert_eq!(output.stdout, vec![0; REMOTE_CANCELLATION_STDOUT_LIMIT]);
                assert!(!remote_kill_confirmed(&output, 42));
            } else {
                assert_eq!(output.stdout, b"RCH_REMOTE_CANCELLED_V1:42\n");
                assert!(remote_kill_confirmed(&output, 42));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn remote_cancellation_capture_owns_proxy_on_overflow_timeout_abort_and_exit() {
        struct ProxyGuard {
            pid: u32,
            identity: String,
        }
        impl Drop for ProxyGuard {
            fn drop(&mut self) {
                // Clean up the failed pre-fix test as well, without signalling
                // a PID that has since been reused by another process.
                if crate::history::process_identity(self.pid).as_ref() == Some(&self.identity) {
                    let _ = send_signal_to_process(self.pid, true);
                }
            }
        }

        for termination in [
            "timeout",
            "abort",
            "exit",
            "stdout-overflow",
            "stderr-overflow",
            "pipe-holder",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let mut unrelated = tokio::process::Command::new("sleep")
                .arg("30")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut command = tokio::process::Command::new("sh");
            command
                .args([
                    "-c",
                    r#"printf '%s\n' "$$" > "$1/leader"
case "$2" in
  stdout-overflow|stderr-overflow|pipe-holder) sleep 30 </dev/null &;;
  *) sleep 30 </dev/null >/dev/null 2>&1 &;;
esac
printf '%s\n' "$!" > "$1/proxy"
if [ "$2" != timeout ] && [ "$2" != abort ]; then
    while [ ! -e "$1/release" ]; do sleep 0.01; done
    printf '%s\n' 'RCH_REMOTE_CANCELLED_V1:42'
    case "$2" in
      stdout-overflow) dd if=/dev/zero bs="$3" count=1 2>/dev/null;;
      stderr-overflow) dd if=/dev/zero bs="$4" count=1 >&2 2>/dev/null;;
    esac
    exit 0
fi
wait
"#,
                    "cancellation-proxy-fixture",
                ])
                .arg(directory.path())
                .arg(termination)
                .arg((REMOTE_CANCELLATION_STDOUT_LIMIT + 1).to_string())
                .arg((REMOTE_CANCELLATION_STDERR_LIMIT + 1).to_string());
            let budget = match termination {
                "timeout" | "pipe-holder" => Duration::from_secs(3),
                "stdout-overflow" | "stderr-overflow" => Duration::from_secs(5),
                _ => Duration::from_secs(30),
            };
            let task = tokio::spawn(async move {
                tokio::time::timeout(
                    budget,
                    remote_cancellation_output(&mut command, TokioInstant::now() + budget),
                )
                .await
            });
            let (leader, proxy) = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let read_pid = |name| {
                        std::fs::read_to_string(directory.path().join(name))
                            .ok()?
                            .trim()
                            .parse::<u32>()
                            .ok()
                    };
                    if let (Some(leader), Some(pid)) = (read_pid("leader"), read_pid("proxy"))
                        && let Some(identity) = crate::history::process_identity(pid)
                    {
                        break (leader, ProxyGuard { pid, identity });
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("transport fixture must start before cancellation");
            assert!(is_process_alive(proxy.pid));
            match termination {
                "abort" => {
                    task.abort();
                    assert!(task.await.unwrap_err().is_cancelled());
                }
                "timeout" | "pipe-holder" => {
                    if termination == "pipe-holder" {
                        std::fs::write(directory.path().join("release"), b"exit").unwrap();
                        // A receipt and an exited leader do not complete capture
                        // while a descendant keeps either pipe open. The outer
                        // deadline must kill that group while its leader is pinned.
                        assert!(
                            wait_for_process_exit(leader, Duration::from_secs(1)).await,
                            "transport leader must exit before the pipe-holder timeout"
                        );
                        assert!(!task.is_finished(), "open pipes must keep capture pending");
                    }
                    match task.await.unwrap() {
                        Err(_) => {}
                        Ok(Err(error)) => {
                            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
                        }
                        Ok(Ok(_)) => panic!("{termination}: capture must not confirm cancellation"),
                    }
                }
                "exit" => {
                    std::fs::write(directory.path().join("release"), b"exit").unwrap();
                    let output = task.await.unwrap().unwrap().unwrap();
                    assert!(remote_kill_confirmed(&output, 42));
                }
                "stdout-overflow" | "stderr-overflow" => {
                    std::fs::write(directory.path().join("release"), b"overflow").unwrap();
                    let error = task
                        .await
                        .unwrap()
                        .expect("overflow must fail before the transport deadline")
                        .expect_err("overflow must not return truncated transport output");
                    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
                    assert!(
                        error
                            .to_string()
                            .contains(termination.strip_suffix("-overflow").unwrap())
                    );
                }
                _ => unreachable!(),
            }
            assert!(
                wait_for_process_exit(proxy.pid, Duration::from_secs(3)).await,
                "{termination}: cancellation left an SSH proxy alive"
            );
            tokio::time::timeout(Duration::from_secs(3), async {
                while std::path::Path::new(&format!("/proc/{leader}")).exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("transport leader must be reaped");
            assert!(
                unrelated.try_wait().unwrap().is_none(),
                "owned transport cleanup must preserve unrelated processes"
            );
            unrelated.kill().await.unwrap();
            unrelated.wait().await.unwrap();
        }
    }

    fn make_test_self_test(pool: WorkerPool) -> Arc<SelfTestService> {
        let history = Arc::new(SelfTestHistory::new(
            DEFAULT_RUN_CAPACITY,
            DEFAULT_RESULT_CAPACITY,
        ));
        Arc::new(SelfTestService::new(
            pool,
            SelfTestConfig::default(),
            history,
        ))
    }

    fn make_test_alert_manager() -> Arc<crate::alerts::AlertManager> {
        Arc::new(crate::alerts::AlertManager::new(
            crate::alerts::AlertConfig::default(),
        ))
    }

    fn make_test_benchmark_trigger(
        pool: WorkerPool,
    ) -> crate::benchmark_scheduler::BenchmarkTriggerHandle {
        let telemetry = Arc::new(crate::telemetry::TelemetryStore::new(
            Duration::from_secs(300),
            None,
        ));
        let (scheduler, trigger) =
            BenchmarkScheduler::new(SchedulerConfig::default(), pool, telemetry, test_events());
        let scheduler = Arc::new(scheduler);
        tokio::spawn(scheduler.run());
        trigger
    }

    pub(super) fn make_test_context(pool: WorkerPool, history: Arc<BuildHistory>) -> DaemonContext {
        let events = test_events();
        DaemonContext {
            pool: pool.clone(),
            worker_selector: Arc::new(WorkerSelector::new()),
            history,
            telemetry: Arc::new(crate::telemetry::TelemetryStore::new(
                Duration::from_secs(300),
                None,
            )),
            benchmark_queue: Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5))),
            benchmark_trigger: make_test_benchmark_trigger(pool.clone()),
            events: events.clone(),
            self_test: make_test_self_test(pool.clone()),
            alert_manager: make_test_alert_manager(),
            repo_convergence: Arc::new(crate::repo_convergence::RepoConvergenceService::new(
                events.clone(),
            )),
            cancellation: Arc::new(CancellationOrchestrator::new(
                CancellationConfig::default(),
                events.clone(),
            )),
            started_at: Instant::now(),
            socket_path: "/tmp/test-cancel.sock".to_string(),
            version: "0.0.0-test",
            pid: std::process::id(),
            queue_timeout_secs: 300,
            bypass_store: None,
            admin_disable_store: None,
            workers_config_path: None,
            client_lease_dir: crate::test_client_lease_directory(),
            client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
            client_lease_census: Default::default(),
            admission_barrier: Arc::new(tokio::sync::RwLock::new(
                crate::restart_admission::RestartAdmissionState::default(),
            )),
        }
    }

    fn test_record(
        state: CancellationState,
        escalation_count: u32,
        remote_kill_attempted: bool,
    ) -> CancellationRecord {
        CancellationRecord {
            build_id: 42,
            worker_id: "w1".to_string(),
            worker_endpoint: None,
            state,
            reason: CancelReason::User,
            requested_at: Instant::now(),
            completed_at: None,
            escalation_count,
            remote_kill_attempted,
            remote_kill_confirmed: false,
            remote_record_absent: false,
            cleanup_ok: true,
            slots: 1,
            slots_released: 1,
            hook_pid: 12345,
            hook_process_identity: None,
            remote_pgid_file: None,
            wrapper_already_exited: false,
            abandoned_unlaunched: false,
        }
    }

    async fn assert_cancellation_pending<F: std::future::Future>(
        mut operation: std::pin::Pin<&mut F>,
    ) {
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(operation.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    fn cancellation_receipt_fixture(build_id: u64) -> std::process::Output {
        use std::os::unix::process::ExitStatusExt;

        std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: format!("RCH_REMOTE_CANCELLED_V1:{build_id}\n").into_bytes(),
            stderr: Vec::new(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_deadline_wins_over_a_ready_pending_operation() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let allowance = Duration::from_secs(2);
        for elapsed in [
            allowance - Duration::from_millis(1),
            allowance,
            allowance + Duration::from_millis(1),
        ] {
            let (release, pending) = tokio::sync::oneshot::channel::<()>();
            let executed = AtomicBool::new(false);
            let operation = before_cancellation_deadline(TokioInstant::now() + allowance, async {
                pending.await.unwrap();
                executed.store(true, Ordering::SeqCst);
                7
            });
            tokio::pin!(operation);
            assert_cancellation_pending(operation.as_mut()).await;
            tokio::time::advance(elapsed).await;
            release.send(()).unwrap();
            assert_eq!(operation.await, (elapsed < allowance).then_some(7));
            assert_eq!(executed.load(Ordering::SeqCst), elapsed < allowance);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_admission_expiry_defers_without_starting_termination() {
        use rch_common::bypass_record::AdminDisableStore;

        for force in [false, true] {
            for lateness in [Duration::ZERO, Duration::from_millis(1)] {
                let directory = tempfile::tempdir().unwrap();
                let store = Arc::new(tokio::sync::Mutex::new(AdminDisableStore::with_path(
                    directory.path().join("admin.json"),
                )));
                let mut ctx = make_test_context(WorkerPool::new(), Arc::new(BuildHistory::new(10)));
                ctx.admin_disable_store = Some(store.clone());
                let owner = CancellationOrchestrator::new(
                    CancellationConfig {
                        cleanup_timeout: Duration::from_secs(2),
                        ..test_config()
                    },
                    test_events(),
                );
                let mut record = test_record(CancellationState::Requested, 0, false);
                record.reason = CancelReason::Timeout;
                record.hook_pid = 0;
                record.slots_released = 0;
                let blocked = store.lock().await;
                {
                    let operation = owner.execute_cancellation_with_recovery_admission(
                        &ctx,
                        &mut record,
                        force,
                    );
                    tokio::pin!(operation);
                    assert_cancellation_pending(operation.as_mut()).await;
                    tokio::time::advance(scale_duration(owner.config.cleanup_timeout) + lateness)
                        .await;
                    drop(blocked);
                    assert!(!operation.await);
                }
                assert_eq!(record.state, CancellationState::Requested);
                assert!(!record.remote_kill_attempted);
                assert_eq!(record.escalation_count, 0);
                assert!(record.cleanup_ok);
                assert_eq!(owner.cancellation_debt(&record.worker_id).await, 0.0);

                // A later admitted attempt is allowed, but missing remote
                // identity still cannot authorize a release or an SSH dial.
                assert!(
                    owner
                        .execute_cancellation_with_recovery_admission(&ctx, &mut record, force)
                        .await
                );
                assert_eq!(record.state, CancellationState::Failed);
                assert!(record.remote_kill_attempted);
                assert!(!record.remote_kill_confirmed);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_inspection_cannot_start_remote_execution_at_expiry() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let allowance = Duration::from_secs(2);
        for elapsed in [
            allowance - Duration::from_millis(1),
            allowance,
            allowance + Duration::from_millis(1),
        ] {
            let (release, pending) = tokio::sync::oneshot::channel::<()>();
            let executed = AtomicBool::new(false);
            let operation = remote_cancellation_attempt_before(
                TokioInstant::now() + allowance,
                async {
                    pending.await.unwrap();
                    Ok(true)
                },
                |_| async {
                    executed.store(true, Ordering::SeqCst);
                    Ok(cancellation_receipt_fixture(42))
                },
            );
            tokio::pin!(operation);
            assert_cancellation_pending(operation.as_mut()).await;
            tokio::time::advance(elapsed).await;
            release.send(()).unwrap();
            let result = operation.await;
            if elapsed < allowance {
                assert!(remote_kill_confirmed(&result.unwrap().unwrap(), 42));
            } else {
                assert!(result.is_none());
            }
            assert_eq!(executed.load(Ordering::SeqCst), elapsed < allowance);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_receipts_require_time_before_the_deadline() {
        let allowance = Duration::from_secs(2);
        for elapsed in [
            allowance - Duration::from_millis(1),
            allowance,
            allowance + Duration::from_millis(1),
        ] {
            let mut record = test_record(CancellationState::RemoteKillSent, 1, true);
            let output = cancellation_receipt_fixture(record.build_id);
            let deadline = TokioInstant::now() + allowance;
            tokio::time::advance(elapsed).await;
            assert_eq!(
                confirm_remote_cancellation_before(&mut record, &output, deadline),
                elapsed < allowance,
            );
            assert_eq!(record.remote_kill_confirmed, elapsed < allowance);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_late_settlement_keeps_earlier_remote_confirmation_and_ownership() {
        for lateness in [Duration::ZERO, Duration::from_millis(1)] {
            let pool = WorkerPool::new();
            let config = rch_common::WorkerConfig::default();
            let id = config.id.clone();
            pool.add_worker(config).await;
            let worker = pool.get(&id).await.unwrap();
            assert!(worker.reserve_slots(3).await);
            let history = Arc::new(BuildHistory::new(10));
            let active = history.start_active_build(
                "late-local-settlement".into(),
                id.to_string(),
                "cargo test".into(),
                0,
                1,
                rch_common::BuildLocation::Remote,
            );
            let ctx = make_test_context(pool, history.clone());
            let owner = CancellationOrchestrator::new(test_config(), test_events());
            let mut record = test_record(CancellationState::RemoteKillSent, 1, true);
            record.build_id = active.id;
            record.worker_id = id.to_string();
            record.slots_released = 0;
            let deadline = TokioInstant::now() + Duration::from_secs(2);
            let output = cancellation_receipt_fixture(record.build_id);
            assert!(confirm_remote_cancellation_before(
                &mut record,
                &output,
                deadline,
            ));
            record.state = CancellationState::Completed;
            tokio::time::advance(Duration::from_secs(2) + lateness).await;
            CancellationOrchestrator::finish_cancellation_attempt(&mut record, deadline, false);
            assert_eq!(record.state, CancellationState::Failed);
            assert!(record.remote_kill_confirmed);
            assert!(!record.cleanup_ok);
            owner.run_cleanup(&ctx, &mut record).await;
            assert_eq!(record.slots_released, 0);
            assert_eq!(worker.used_slots(), 3);
            assert!(history.active_build(active.id).is_some());
            assert!(history.recent(10).is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cancellation_expired_deadline_never_signals_or_spawns() {
        let mut child = CancellationOwnedChild(
            std::process::Command::new("/bin/sleep")
                .arg("60")
                .spawn()
                .unwrap(),
        );
        let owner = CancellationOrchestrator::new(test_config(), test_events());
        for force in [false, true] {
            let mut record = test_record(CancellationState::Requested, 0, false);
            record.hook_pid = child.0.id();
            record.hook_process_identity =
                Some(crate::history::process_identity(record.hook_pid).unwrap());
            record.slots = 0;
            let deadline = TokioInstant::now();
            assert!(!owner.send_verified_signal(&record, force, deadline).await);
            owner
                .execute_cancellation_until(&mut record, force, deadline)
                .await;
            assert_eq!(record.state, CancellationState::Failed);
            assert!(!record.remote_kill_attempted);
            assert!(child.0.try_wait().unwrap().is_none());
        }

        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("spawned");
        let mut command = tokio::process::Command::new("/bin/sh");
        command
            .args(["-c", "printf spawned > \"$1\"", "expired-cancellation"])
            .arg(&marker);
        let error = remote_cancellation_output(&mut command, TokioInstant::now())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(!marker.exists());
    }

    #[test]
    fn a_record_without_a_pgid_file_can_never_confirm_remotely() {
        use std::os::unix::process::ExitStatusExt;

        let mut record = test_record(CancellationState::TermSent, 0, false);
        record.remote_pgid_file = None;
        assert!(!remote_answer_can_confirm(&record));
        // The worker script degrades to `exit 42`, which prints no receipt,
        // so skipping the SSH cannot change the outcome.
        assert_eq!(build_remote_kill_script(None, 42), "exit 42");
        let output = std::process::Output {
            status: std::process::ExitStatus::from_raw(42 << 8),
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        assert!(!remote_kill_confirmed(&output, 42));
        assert!(!remote_record_absent(&output, 42));

        record.remote_pgid_file = Some("/tmp/rch/project/.rch-run/42.pgid".to_string());
        assert!(remote_answer_can_confirm(&record));
    }

    #[test]
    fn test_build_remote_kill_script_prefers_recorded_pgid_file() {
        let script = build_remote_kill_script(Some("/tmp/rch/project/.rch-run/42.pgid"), 42);
        assert!(script.contains("rch_remote_cancel"));
        assert!(script.contains("RCH_REMOTE_PROCESS_V1"));
        // Group-kill must use `-PGID` (no `--`): dash's kill builtin mishandles
        // `kill -TERM -- -PGID`, silently failing to signal the group. The
        // diskless bootstrap carries the protocol as an escaped literal.
        assert!(script.contains("kill -\\\"\\$1\\\" -\\\"\\$rch_pgid\\\""));
        assert!(!script.contains("kill -TERM -- -"));
        assert!(script.contains("/tmp/rch/project/.rch-run/42.pgid"));
        assert!(!script.contains("RCH_BUILD_ID=42;"));
    }

    #[test]
    fn test_build_remote_kill_script_handles_shell_special_pgid_file_path() {
        let script =
            build_remote_kill_script(Some("/tmp/rch/project dir/agent's/.rch-run/42.pgid"), 42);
        assert!(script.contains("rch_remote_cancel \"$1\" \"$2\" term"));
        assert!(script.contains("/tmp/rch/project"));
        assert!(!script.contains("pgid_file='/tmp"));

        let status = std::process::Command::new("sh")
            .arg("-n")
            .arg("-c")
            .arg(&script)
            .status()
            .expect("shell syntax check should run");
        assert!(
            status.success(),
            "remote kill script must be shell-parseable: {script}"
        );
    }

    // 1. Cancel of non-existent build → error response
    #[tokio::test]
    async fn test_cancel_nonexistent_build_returns_error() {
        let pool = WorkerPool::new();
        let history = Arc::new(BuildHistory::new(100));
        let ctx = make_test_context(pool, history);
        let orch = CancellationOrchestrator::new(test_config(), test_events());

        let resp = orch
            .cancel_build(&ctx, 999, CancelReason::User, false)
            .await;
        assert_eq!(resp.status, "error");
        assert_eq!(resp.slots_released, 0);
    }

    #[test]
    fn only_a_silent_unlaunched_reservation_with_a_gone_wrapper_is_abandoned() {
        let history = BuildHistory::new(10);
        let mut build = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo build".to_string(),
            0,
            2,
            rch_common::BuildLocation::Remote,
        );
        let now = Instant::now() + ABANDONED_UNLAUNCHED_AFTER + Duration::from_secs(60);
        let no_lease = |_: &str| false;
        assert!(
            provably_abandoned_unlaunched(&build, now, no_lease),
            "pid 0, silent, never launched"
        );

        let mut launched = build.clone();
        launched.remote_pgid_file = Some("/tmp/rch-run/p/1.pgid".to_owned());
        // The hook reports the record path before launch; the worker decides.
        assert!(
            provably_abandoned_unlaunched(&launched, now, no_lease),
            "a reported record path alone does not disqualify"
        );

        assert!(
            !provably_abandoned_unlaunched(&build, Instant::now(), no_lease),
            "not silent long enough"
        );

        let mut live_hook = build.clone();
        live_hook.hook_pid = std::process::id();
        assert!(
            !provably_abandoned_unlaunched(&live_hook, now, no_lease),
            "a live (unverifiable) wrapper keeps it"
        );

        build.local_wrapper_id = Some("rchw-owner".to_owned());
        assert!(
            !provably_abandoned_unlaunched(&build, now, |wrapper| wrapper == "rchw-owner"),
            "a lease still owning worker source keeps it"
        );
        assert!(provably_abandoned_unlaunched(&build, now, no_lease));
    }

    #[cfg(unix)]
    #[test]
    fn client_lease_journal_reads_bound_evidence_without_releasing_source() {
        use rch_common::job_identity::{DurableJobLease, JobIdentity, MAX_JOB_LEASE_JOURNAL_BYTES};
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let directory = root.path().join("journals");
        let lease = DurableJobLease::new(
            JobIdentity::new_local(),
            0,
            None,
            None,
            1,
            true,
            false,
            "blake3:source-fence-fixture".into(),
        );
        let wrapper = &lease.identity.local_wrapper_id;
        assert!(
            read_client_lease_journal(&directory, wrapper)
                .unwrap()
                .is_none()
        );
        assert!(!client_lease_owns_source(&directory, wrapper));
        std::fs::create_dir(&directory).unwrap();
        assert!(
            read_client_lease_journal(&directory, wrapper)
                .unwrap()
                .is_none()
        );
        assert!(!client_lease_owns_source(&directory, wrapper));

        let path = directory.join(format!("{wrapper}.json"));
        let bytes = serde_json::to_vec(&lease).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            read_client_lease_journal(&directory, wrapper).unwrap(),
            Some(bytes.clone())
        );
        assert!(!client_lease_owns_source(&directory, wrapper));
        let oversized = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        oversized.set_len(MAX_JOB_LEASE_JOURNAL_BYTES + 1).unwrap();
        let inode = oversized.metadata().unwrap().ino();

        let error = read_client_lease_journal(&directory, wrapper).unwrap_err();
        assert!(error.to_string().contains("exceeding"), "{error:#}");
        assert!(client_lease_owns_source(&directory, wrapper));
        let after = std::fs::metadata(&path).unwrap();
        assert_eq!(after.ino(), inode);
        assert_eq!(after.len(), MAX_JOB_LEASE_JOURNAL_BYTES + 1);
        let mut prefix = vec![0; bytes.len()];
        std::fs::File::open(&path)
            .unwrap()
            .read_exact(&mut prefix)
            .unwrap();
        assert_eq!(prefix, bytes);
        assert!(!path.with_extension("recovery.lock").exists());
    }

    #[cfg(unix)]
    #[test]
    fn client_lease_journal_reads_retain_unsafe_and_malformed_evidence() {
        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let directory = root.path().join("journals");
        std::fs::create_dir(&directory).unwrap();
        let outside = root.path().join("outside.json");
        std::fs::write(&outside, b"outside evidence").unwrap();
        std::os::unix::fs::symlink(&outside, directory.join("alias.json")).unwrap();
        std::os::unix::fs::symlink(
            root.path().join("absent.json"),
            directory.join("dangling.json"),
        )
        .unwrap();
        std::fs::create_dir(directory.join("directory.json")).unwrap();
        let fifo = directory.join("fifo.json");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        for wrapper in ["../outside", "alias", "dangling", "directory", "fifo"] {
            assert!(
                read_client_lease_journal(&directory, wrapper).is_err(),
                "{wrapper}"
            );
            assert!(client_lease_owns_source(&directory, wrapper), "{wrapper}");
        }
        let redirected = root.path().join("redirected");
        std::os::unix::fs::symlink(&directory, &redirected).unwrap();
        assert!(read_client_lease_journal(&redirected, "missing").is_err());
        assert!(client_lease_owns_source(&redirected, "missing"));

        let malformed = directory.join("malformed.json");
        std::fs::write(&malformed, b"malformed evidence").unwrap();
        assert!(client_lease_owns_source(&directory, "malformed"));
        assert_eq!(std::fs::read(&malformed).unwrap(), b"malformed evidence");
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside evidence");
        assert!(
            std::fs::symlink_metadata(directory.join("alias.json"))
                .unwrap()
                .is_symlink()
        );
        assert!(
            std::fs::symlink_metadata(directory.join("dangling.json"))
                .unwrap()
                .is_symlink()
        );
        assert!(directory.join("directory.json").is_dir());
        assert!(std::fs::symlink_metadata(fifo).is_ok());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn pre_source_immediate_release_requires_verified_exit_and_no_remote_ownership() {
        use rch_common::job_identity::{DurableJobLease, JobIdentity};

        let journals = tempfile::Builder::new()
            .prefix("pre-sync-journals-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let identity = JobIdentity::new_local();
        let history = BuildHistory::new(10);
        let worker = crate::workers::WorkerState::new(rch_common::WorkerConfig {
            id: WorkerId::new("worker-a"),
            ..Default::default()
        });
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let build = history
            .try_start_active_build_with_waiter(
                "pre-sync".into(),
                "worker-a".into(),
                "sh -c 'sleep 30'".into(),
                child.id(),
                Some(identity.local_wrapper_id.clone()),
                2,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        let mut lease = DurableJobLease::new(
            identity.clone(),
            child.id(),
            None,
            None,
            1,
            true,
            false,
            "blake3:pre-sync-fixture".into(),
        );
        lease.admit(build.id, build.worker_id.clone(), 1);
        lease.process_birth = build
            .hook_process_identity
            .as_deref()
            .and_then(rch_common::process_identity::ProcessIdentity::from_record);
        let path = journals
            .path()
            .join(format!("{}.json", identity.local_wrapper_id));
        let bytes = serde_json::to_vec(&lease).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let eligible = |build: &crate::history::ActiveBuildState| {
            provably_unlaunched_before_source(build, journals.path())
        };
        let live_rejected = !eligible(&build);
        // Reap before asserting so an unsupported inspection environment cannot
        // leave the fixture running. Birth/exit are observed by production code.
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(live_rejected, "a live wrapper still owns its reservation");
        assert!(build.hook_process_identity.is_some());
        assert!(
            eligible(&build),
            "a verified dead wrapper with no process record or source needs no silence period"
        );
        let empty_journals = tempfile::Builder::new()
            .prefix("pre-sync-missing-journals-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        assert!(
            !provably_unlaunched_before_source(&build, empty_journals.path()),
            "missing custody is not proof that source was never claimed"
        );

        for identity in [None, Some("unverified legacy birth".into())] {
            let mut unknown = build.clone();
            unknown.hook_process_identity = identity;
            assert!(
                !eligible(&unknown),
                "legacy or missing birth evidence keeps the existing silence policy"
            );
        }
        for wrapper in [None, Some(String::new())] {
            let mut no_wrapper = build.clone();
            no_wrapper.local_wrapper_id = wrapper;
            assert!(!eligible(&no_wrapper));
        }
        let mut unknown_endpoint = build.clone();
        unknown_endpoint.worker_endpoint = None;
        assert!(!eligible(&unknown_endpoint));
        let mut different_endpoint = build.clone();
        different_endpoint
            .worker_endpoint
            .as_mut()
            .unwrap()
            .config
            .id = WorkerId::new("other-worker");
        assert!(!eligible(&different_endpoint));
        let mut windows = build.clone();
        windows
            .worker_endpoint
            .as_mut()
            .unwrap()
            .config
            .tags
            .push("os:windows".into());
        assert!(
            !eligible(&windows),
            "Windows launch does not require durable Unix source ownership"
        );
        let mut local = build.clone();
        local.location = rch_common::BuildLocation::Local;
        assert!(!eligible(&local));
        let mut no_pid = build.clone();
        no_pid.hook_pid = 0;
        assert!(!eligible(&no_pid));
        let mut record_reported = build.clone();
        record_reported.remote_pgid_file = Some("/worker/.rch-run/1.pgid".into());
        assert!(
            eligible(&record_reported),
            "sync_start reports the path before source custody or execution"
        );
        let mut pending = lease.clone();
        pending.identity.remote_build_id = None;
        pending.worker_id = None;
        pending.state = rch_common::job_identity::JobLifecycleState::Queued;
        pending.phase = "selection_pending".into();
        std::fs::write(&path, serde_json::to_vec(&pending).unwrap()).unwrap();
        assert!(
            eligible(&build),
            "pending admission without a path remains safe"
        );
        assert!(
            !eligible(&record_reported),
            "a journal without admission IDs cannot claim a reported process-record path"
        );
        // The daemon saw the request only after the client's death.
        let mut unseen = build.clone();
        unseen.hook_process_identity = None;
        assert!(
            !eligible(&unseen),
            "a client in a PID namespace of its own may be about to acknowledge"
        );
        unseen.recovered_heartbeat_age_floor =
            Duration::from_secs(crate::cleanup::HEARTBEAT_STALE_SECS);
        assert!(
            eligible(&unseen),
            "a client that is gone and never acknowledged its admission launched nothing"
        );
        unseen.remote_pgid_file = record_reported.remote_pgid_file.clone();
        assert!(
            !eligible(&unseen),
            "a heartbeat with a path came from a client that had the reply"
        );
        unseen.remote_pgid_file = None;
        let mut no_birth = pending.clone();
        no_birth.process_birth = None;
        let mut another_pid = pending.clone();
        another_pid.wrapper_pid += 1;
        let mut reused_pid = pending.clone();
        reused_pid.wrapper_pid = crate::history::observable_test_process_id();
        for (why, hook_pid, journal) in [
            ("no birth in the journal", build.hook_pid, no_birth),
            ("the journal of another PID", build.hook_pid, another_pid),
            ("a PID in use again", reused_pid.wrapper_pid, reused_pid),
        ] {
            unseen.hook_pid = hook_pid;
            std::fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
            assert!(!eligible(&unseen), "{why}");
        }
        std::fs::write(&path, &bytes).unwrap();
        let mut record = test_record(CancellationState::Requested, 0, false);
        record.abandoned_unlaunched = eligible(&record_reported);
        record.remote_pgid_file = record_reported.remote_pgid_file;
        assert!(
            remote_cancellation_required(&record),
            "a reported path still requires original-worker settlement"
        );
        for phase in [
            rch_common::BuildHeartbeatPhase::Execute,
            rch_common::BuildHeartbeatPhase::SyncDown,
            rch_common::BuildHeartbeatPhase::Finalize,
        ] {
            let mut started = build.clone();
            started.heartbeat_phase = phase;
            assert!(
                !eligible(&started),
                "missing process evidence after execution is not proof of no work"
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let oversized = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let oversized_len = rch_common::job_identity::MAX_JOB_LEASE_JOURNAL_BYTES + 1;
        oversized.set_len(oversized_len).unwrap();
        assert!(
            !eligible(&build),
            "oversized journals cannot prove that source was never claimed"
        );
        assert!(client_lease_owns_source(
            journals.path(),
            &identity.local_wrapper_id
        ));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), oversized_len);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn abandoned_wrapper_failure_survives_cleanup_and_daemon_restart() {
        use rch_common::job_identity::{
            DURABLE_JOB_LEASE_SCHEMA_VERSION, DurableJobLease, JobIdentity,
        };
        use rch_common::process_identity::ProcessIdentity;
        use std::process::Stdio;

        for (case, expected) in [
            ("source barrier", 101),
            ("receipt on the worker's base", 101),
            ("receipt an older client left on the global base", 101),
            ("other failure", 17),
            ("receipt on another base", 130),
            ("user", 130),
            ("timeout", 130),
            ("live before cancellation", 130),
            ("undelivered success", 130),
            ("different attempt", 130),
            ("different endpoint", 130),
            ("different build", 130),
            ("different daemon", 130),
            ("daemon record absent", 130),
            ("legacy lease", 130),
            ("different process", 130),
            ("prelaunch", 130),
            ("malformed exit", 130),
            ("conflicting delivery", 130),
        ] {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let path = directory.path().join("history.jsonl");
            let history = Arc::new(BuildHistory::new(10).with_persistence(path.clone()));
            let pool = WorkerPool::new();
            let config = rch_common::WorkerConfig {
                id: WorkerId::new("source-barrier"),
                host: "worker.example".into(),
                total_slots: 4,
                ..Default::default()
            };
            pool.add_worker(config.clone()).await;
            let worker = pool.get(&config.id).await.unwrap();
            assert!(worker.reserve_slots(3).await);
            let ctx = make_test_context(pool, Arc::clone(&history));
            let mut child = std::process::Command::new("/bin/cat")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let identity = JobIdentity::new_local();
            let wrapper = identity.local_wrapper_id.clone();
            let active = history
                .try_start_active_build_with_waiter(
                    "lost-release".into(),
                    config.id.to_string(),
                    "cargo test".into(),
                    child.id(),
                    Some(wrapper.clone()),
                    2,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            let build = history
                .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                    build_id: active.id,
                    worker_id: config.id.clone(),
                    hook_pid: Some(child.id()),
                    local_wrapper_id: Some(wrapper.clone()),
                    remote_pgid_file: None,
                    room_held: false,
                    phase: rch_common::BuildHeartbeatPhase::Execute,
                    detail: Some("remote_exec_start".into()),
                    progress_counter: None,
                    progress_percent: None,
                })
                .unwrap();
            let wrapper_state =
                || wrapper_process_state(build.hook_pid, build.hook_process_identity.as_deref());
            let live = wrapper_state();
            assert_eq!(live, WrapperProcessState::Running);
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
            assert_eq!(wrapper_state(), WrapperProcessState::Exited);
            let mut lease = DurableJobLease::new(
                identity,
                child.id(),
                None,
                None,
                1,
                true,
                false,
                "blake3:barrier".into(),
            );
            lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
            lease.daemon_socket_path = Some(ctx.socket_path.clone().into());
            lease.process_birth = build
                .hook_process_identity
                .as_deref()
                .and_then(ProcessIdentity::from_record);
            assert!(lease.process_birth.is_some());
            lease.admit(build.id, build.worker_id.clone(), 2);
            lease.heartbeat("finalize", 3);
            let attempt = "0123456789abcdef0123456789abcdef";
            let mut recipe = serde_json::json!({
                "version": 2, "wrapper_id": wrapper, "worker": config, "build_id": build.id,
                "identity": attempt, "transfer": {"remote_base": "/work/"},
                "completion": format!("/work/recovery-{}-{attempt}.done", build.id),
                "prepared": true, "execution_started": true, "preparation_cancelled": false,
                "source_roots": ["/work/repo"], "retired": false, "exit_code": 101,
                "returned": null
            });
            let mut record = test_record(CancellationState::Completed, 0, true);
            record.build_id = build.id;
            record.worker_id = build.worker_id.clone();
            record.worker_endpoint = build.worker_endpoint.clone();
            record.hook_pid = build.hook_pid;
            record.hook_process_identity = build.hook_process_identity.clone();
            record.wrapper_already_exited = wrapper_state() == WrapperProcessState::Exited;
            record.reason = CancelReason::StuckDetector;
            record.remote_kill_confirmed = true;
            record.slots_released = 0;
            match case {
                "user" => record.reason = CancelReason::User,
                "timeout" => record.reason = CancelReason::Timeout,
                "live before cancellation" => {
                    record.wrapper_already_exited = live == WrapperProcessState::Exited;
                }
                "receipt an older client left on the global base" => {
                    recipe["worker"]["remote_base"] = "/Volumes/store/rch/".into();
                }
                "receipt on the worker's base" | "receipt on another base" => {
                    recipe["worker"]["remote_base"] = "/Volumes/store/rch/".into();
                    let base = if case == "receipt on another base" {
                        "/elsewhere"
                    } else {
                        "/Volumes/store/rch"
                    };
                    recipe["completion"] =
                        format!("{base}/recovery-{}-{attempt}.done", build.id).into();
                }
                "other failure" => recipe["exit_code"] = 17.into(),
                "undelivered success" => recipe["exit_code"] = 0.into(),
                "different attempt" => recipe["identity"] = "a".repeat(32).into(),
                "different endpoint" => recipe["worker"]["host"] = "elsewhere.example".into(),
                "different build" => recipe["build_id"] = (build.id + 1).into(),
                "different daemon" => lease.daemon_socket_path = Some(path.clone()),
                "daemon record absent" => recipe["daemon_record_absent"] = true.into(),
                "legacy lease" => lease.schema_version = 1,
                "different process" => lease.wrapper_pid = std::process::id(),
                "prelaunch" => recipe["execution_started"] = false.into(),
                "malformed exit" => recipe["exit_code"] = 256.into(),
                "conflicting delivery" => recipe["returned"] = 102.into(),
                "source barrier" => {}
                _ => unreachable!(),
            }
            lease.recovery = Some(recipe);
            let journal = ctx.client_lease_dir.join(format!("{wrapper}.json"));
            let original = serde_json::to_vec(&lease).unwrap();
            std::fs::write(&journal, &original).unwrap();

            let owner = CancellationOrchestrator::new(test_config(), test_events());
            owner.run_cleanup(&ctx, &mut record).await;
            assert_eq!(record.slots_released, 2, "{case}");
            assert_eq!(worker.used_slots(), 1, "{case}");
            assert_eq!(std::fs::read(&journal).unwrap(), original, "{case}");
            assert!(client_lease_owns_source(&ctx.client_lease_dir, &wrapper));
            let restored = BuildHistory::load_from_file(&path, 10).unwrap();
            for h in [history.as_ref(), &restored] {
                let fences = h.source_fence_owners("lost-release", |id| {
                    client_lease_owns_source(&ctx.client_lease_dir, id)
                });
                assert_eq!(fences.get(&build.worker_id), Some(&wrapper), "{case}");
                let (receipt, preparation_only) = h.terminal_operation(build.id, &wrapper).unwrap();
                assert!(!preparation_only, "{case}");
                assert_eq!(receipt.exit_code, expected, "{case}");
                assert!(receipt.cancellation.unwrap().history_cancelled, "{case}");
                assert!(h.active_build(build.id).is_none());
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn pre_sync_dead_wrapper_releases_reserved_slots_without_silence() {
        use rch_common::job_identity::{DurableJobLease, JobIdentity};

        for reason in [CancelReason::User, CancelReason::StuckDetector] {
            for (phase, force) in [
                ("sync_up", false),
                ("sync_up", true),
                ("admission", false),
                ("admission", true),
                ("selection_pending", false),
                ("selection_pending", true),
                ("selection_unconfirmed", false),
                ("selection_unconfirmed", true),
            ] {
                let pool = WorkerPool::new();
                let config = rch_common::WorkerConfig {
                    id: WorkerId::new("pre-sync-worker"),
                    total_slots: 4,
                    ..Default::default()
                };
                pool.add_worker(config.clone()).await;
                let worker = pool.get(&config.id).await.unwrap();
                assert!(worker.reserve_slots(3).await);
                let history = Arc::new(BuildHistory::new(100));
                let ctx = make_test_context(pool, history.clone());
                let mut wrapper = std::process::Command::new("/bin/sleep")
                    .arg("30")
                    .spawn()
                    .unwrap();
                let identity = JobIdentity::new_local();
                let mut lease = DurableJobLease::new(
                    identity.clone(),
                    wrapper.id(),
                    None,
                    None,
                    1,
                    true,
                    false,
                    "blake3:pre-sync-fixture".into(),
                );
                let active = history
                    .try_start_active_build_with_waiter(
                        "pre-sync".into(),
                        config.id.to_string(),
                        "sh -c 'sleep 30'".into(),
                        wrapper.id(),
                        Some(identity.local_wrapper_id.clone()),
                        2,
                        rch_common::BuildLocation::Remote,
                        None,
                        crate::disk_pressure::DiskHeadroomAdmission::default(),
                        Some(worker.endpoint_snapshot().await),
                    )
                    .unwrap()
                    .unwrap();
                if phase == "sync_up" {
                    lease.admit(active.id, config.id.to_string(), 1);
                } else {
                    // The server committed admission, but the client died
                    // before writing the selected build/worker to its journal.
                    lease.phase = phase.to_string();
                }
                lease.process_birth = active
                    .hook_process_identity
                    .as_deref()
                    .and_then(rch_common::process_identity::ProcessIdentity::from_record);
                let heartbeat_accepted = if phase == "sync_up" {
                    history
                        .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                            build_id: active.id,
                            worker_id: config.id.clone(),
                            hook_pid: Some(wrapper.id()),
                            local_wrapper_id: Some(identity.local_wrapper_id.clone()),
                            remote_pgid_file: None,
                            room_held: false,
                            phase: rch_common::BuildHeartbeatPhase::SyncUp,
                            detail: Some("source_validation".into()),
                            progress_counter: None,
                            progress_percent: None,
                        })
                        .is_some()
                } else {
                    true
                };
                wrapper.kill().unwrap();
                wrapper.wait().unwrap();
                assert!(heartbeat_accepted, "the requested heartbeat was accepted");
                assert_eq!(
                    history.active_build(active.id).unwrap().heartbeat_count,
                    if phase == "sync_up" { 1 } else { 0 },
                    "unacknowledged admission must be tested before its first heartbeat"
                );
                assert!(
                    lease.process_birth.is_some(),
                    "native wrapper birth recorded"
                );
                let lease_path = ctx
                    .client_lease_dir
                    .join(format!("{}.json", identity.local_wrapper_id));
                std::fs::write(&lease_path, serde_json::to_vec(&lease).unwrap()).unwrap();

                let owner = CancellationOrchestrator::new(test_config(), test_events());
                let mut source_owner = lease.clone();
                source_owner.recovery = Some(serde_json::json!({
                    "version": 2,
                    "source_roots": [{"remote_root": "/worker/owned-source"}],
                    "retired": false,
                }));
                let mut uncertain_journals = vec![
                    ("source owner", serde_json::to_vec(&source_owner).unwrap()),
                    ("unreadable", b"unreadable journal evidence".to_vec()),
                ];
                for mismatch in [
                    "wrapper",
                    "build",
                    "worker",
                    "partial build",
                    "partial worker",
                    "state",
                    "restart wait",
                    "pid",
                    "birth",
                    "schema",
                    "phase",
                    "terminal",
                    "result",
                    "empty recovery",
                ] {
                    let mut replaced = lease.clone();
                    match mismatch {
                        "wrapper" => {
                            replaced.identity.local_wrapper_id =
                                JobIdentity::new_local().local_wrapper_id;
                        }
                        "build" => replaced.identity.remote_build_id = Some(active.id + 1),
                        "worker" => replaced.worker_id = Some("other-worker".into()),
                        "partial build" => {
                            replaced.identity.remote_build_id = Some(active.id);
                            replaced.worker_id = None;
                        }
                        "partial worker" => {
                            replaced.identity.remote_build_id = None;
                            replaced.worker_id = Some(config.id.to_string());
                        }
                        "state" => {
                            replaced.state = if phase == "sync_up" {
                                rch_common::job_identity::JobLifecycleState::Queued
                            } else {
                                rch_common::job_identity::JobLifecycleState::Running
                            };
                        }
                        "restart wait" => replaced.phase = "restart_admission_wait".into(),
                        "pid" => replaced.wrapper_pid = std::process::id(),
                        "birth" => {
                            replaced.process_birth.as_mut().unwrap().boot_id =
                                uuid::Uuid::new_v4().to_string();
                        }
                        "schema" => replaced.schema_version += 1,
                        "phase" => replaced.phase = "execute".into(),
                        "terminal" => replaced.acknowledge_terminal(2),
                        "result" => replaced.exit_code = Some(0),
                        "empty recovery" => replaced.recovery = Some(serde_json::json!({})),
                        _ => unreachable!(),
                    }
                    uncertain_journals.push((mismatch, serde_json::to_vec(&replaced).unwrap()));
                }
                for (evidence, uncertain) in uncertain_journals {
                    std::fs::write(&lease_path, serde_json::to_vec(&lease).unwrap()).unwrap();
                    let cancellation = owner.cancel_build(&ctx, active.id, reason, force);
                    tokio::pin!(cancellation);
                    // Admit cancellation, then change the source evidence before
                    // its daemon-owned task runs. It must reload that evidence.
                    assert_cancellation_pending(cancellation.as_mut()).await;
                    std::fs::write(&lease_path, &uncertain).unwrap();
                    let retained = cancellation.await;
                    assert_eq!(retained.status, "failed", "{evidence}: {retained:?}");
                    assert_eq!(retained.slots_released, 0);
                    assert_eq!(worker.used_slots(), 3);
                    assert!(history.active_build(active.id).is_some());
                    assert!(history.recent(10).is_empty());
                    assert_eq!(std::fs::read(&lease_path).unwrap(), uncertain);
                }
                std::fs::write(&lease_path, serde_json::to_vec(&lease).unwrap()).unwrap();
                let response = owner.cancel_build(&ctx, active.id, reason, force).await;
                assert_eq!(response.status, "cancelled", "{phase}: {response:?}");
                assert_eq!(response.slots_released, 2);
                assert_eq!(worker.used_slots(), 1, "unrelated capacity stays reserved");
                assert!(history.active_build(active.id).is_none());
                let terminal = history.recent(10);
                assert_eq!(terminal.len(), 1);
                assert_eq!(terminal[0].exit_code, 130);
                let metadata = terminal[0].cancellation.as_ref().unwrap();
                assert_eq!(metadata.origin, reason.to_string());
                assert!(!metadata.remote_kill_attempted);
                assert!(metadata.cleanup_ok);
                assert_eq!(metadata.final_state, "completed");
                let repeated = owner.cancel_build(&ctx, active.id, reason, force).await;
                assert_eq!(repeated.slots_released, 0);
                assert_eq!(worker.used_slots(), 1);
                assert_eq!(history.recent(10).len(), 1);
                assert_eq!(
                    serde_json::from_slice::<DurableJobLease>(&std::fs::read(&lease_path).unwrap())
                        .unwrap(),
                    lease,
                    "the daemon leaves the original client journal for normal recovery"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sync_start_dead_wrapper_releases_only_after_original_worker_record_absence() {
        use rch_common::job_identity::{DurableJobLease, JobIdentity};

        if let Some(root) =
            std::env::var_os("RCH_ADMIN_CANCEL_TEST_ROOT").map(std::path::PathBuf::from)
        {
            for reason in [CancelReason::User, CancelReason::StuckDetector] {
                for force in [false, true] {
                    let case = root.join(format!("{reason}-{force}"));
                    std::fs::create_dir_all(case.join("original")).unwrap();
                    std::fs::write(root.join("case-root"), case.to_str().unwrap()).unwrap();
                    std::fs::write(root.join("mode"), "worker-root").unwrap();
                    let pool = WorkerPool::new();
                    let config = rch_common::WorkerConfig {
                        id: WorkerId::new("sync-start-worker"),
                        host: "original.example".into(),
                        user: "original-user".into(),
                        identity_file: "/original/key".into(),
                        total_slots: 4,
                        ..Default::default()
                    };
                    pool.add_worker(config.clone()).await;
                    let worker = pool.get(&config.id).await.unwrap();
                    assert!(worker.reserve_slots(3).await);
                    let history = Arc::new(BuildHistory::new(100));
                    let ctx = make_test_context(pool, history.clone());
                    let mut wrapper = CancellationOwnedChild(
                        std::process::Command::new("/bin/sleep")
                            .arg("30")
                            .spawn()
                            .unwrap(),
                    );
                    let identity = JobIdentity::new_local();
                    let active = history
                        .try_start_active_build_with_waiter(
                            "sync-start".into(),
                            config.id.to_string(),
                            "sh -c 'sleep 30'".into(),
                            wrapper.0.id(),
                            Some(identity.local_wrapper_id.clone()),
                            2,
                            rch_common::BuildLocation::Remote,
                            None,
                            crate::disk_pressure::DiskHeadroomAdmission::default(),
                            Some(worker.endpoint_snapshot().await),
                        )
                        .unwrap()
                        .unwrap();
                    let mut lease = DurableJobLease::new(
                        identity.clone(),
                        wrapper.0.id(),
                        None,
                        None,
                        1,
                        true,
                        false,
                        "blake3:sync-start-fixture".into(),
                    );
                    lease.admit(active.id, config.id.to_string(), 1);
                    lease.process_birth = active
                        .hook_process_identity
                        .as_deref()
                        .and_then(rch_common::process_identity::ProcessIdentity::from_record);
                    assert!(lease.process_birth.is_some());
                    history
                        .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                            build_id: active.id,
                            worker_id: config.id.clone(),
                            hook_pid: Some(wrapper.0.id()),
                            local_wrapper_id: Some(identity.local_wrapper_id.clone()),
                            // Absolute, through the dialed worker's alias.
                            remote_pgid_file: Some(
                                root.join("worker/owned-build.pgid")
                                    .to_str()
                                    .unwrap()
                                    .into(),
                            ),
                            room_held: false,
                            phase: rch_common::BuildHeartbeatPhase::SyncUp,
                            detail: Some("sync_start".into()),
                            progress_counter: None,
                            progress_percent: None,
                        })
                        .unwrap();
                    wrapper.0.kill().unwrap();
                    wrapper.0.wait().unwrap();
                    std::fs::write(root.join("build-id"), active.id.to_string()).unwrap();
                    let lease_path = ctx
                        .client_lease_dir
                        .join(format!("{}.json", identity.local_wrapper_id));
                    let owner = CancellationOrchestrator::new(test_config(), test_events());

                    // The worker runs the production cancellation script against
                    // a genuinely absent record. Source custody still prevents
                    // that answer from settling a recent build.
                    let mut source_owner = lease.clone();
                    source_owner.recovery = Some(serde_json::json!({
                        "version": 2,
                        "source_roots": ["/worker/owned-source"],
                        "retired": false,
                    }));
                    let source_bytes = serde_json::to_vec(&source_owner).unwrap();
                    std::fs::write(&lease_path, &source_bytes).unwrap();
                    let retained = owner.cancel_build(&ctx, active.id, reason, force).await;
                    assert_eq!(retained.status, "failed", "{retained:?}");
                    assert_eq!(retained.slots_released, 0);
                    assert_eq!(worker.used_slots(), 3);
                    assert!(history.active_build(active.id).is_some());
                    assert!(history.recent(10).is_empty());
                    assert_eq!(std::fs::read(&lease_path).unwrap(), source_bytes);

                    let bytes = serde_json::to_vec(&lease).unwrap();
                    std::fs::write(&lease_path, &bytes).unwrap();
                    let released = owner.cancel_build(&ctx, active.id, reason, force).await;
                    assert_eq!(released.status, "cancelled", "{released:?}");
                    assert!(active.started_at_mono.elapsed() < ABANDONED_BEFORE_REMOTE_AFTER);
                    assert_eq!(released.slots_released, 2);
                    assert_eq!(worker.used_slots(), 1, "unrelated capacity stays reserved");
                    assert!(history.active_build(active.id).is_none());
                    let terminal = history.recent(10);
                    assert_eq!(terminal.len(), 1);
                    assert_eq!(terminal[0].exit_code, 130);
                    let metadata = terminal[0].cancellation.as_ref().unwrap();
                    assert_eq!(metadata.origin, reason.to_string());
                    assert!(metadata.remote_kill_attempted);
                    assert!(metadata.cleanup_ok);
                    assert_eq!(metadata.final_state, "completed");
                    let argv = std::fs::read_to_string(root.join("ssh-argv")).unwrap();
                    assert!(
                        argv.lines()
                            .any(|arg| arg == "original-user@original.example")
                    );
                    assert!(argv.lines().any(|arg| arg == "/original/key"));
                    assert_eq!(std::fs::read(&lease_path).unwrap(), bytes);
                    let repeated = owner.cancel_build(&ctx, active.id, reason, force).await;
                    assert_eq!(repeated.slots_released, 0);
                    assert_eq!(worker.used_slots(), 1);
                    assert_eq!(history.recent(10).len(), 1);
                }
            }
            std::fs::write(root.join("child-completed"), "ok").unwrap();
            return;
        }

        run_admin_cancel_fixture(
            "cancellation::tests::sync_start_dead_wrapper_releases_only_after_original_worker_record_absence",
        )
        .await;
    }

    /// A replacement may have no record while the original worker still does.
    /// Age and a reusable worker ID cannot turn that absence into evidence
    /// about the historical process, even for bd-ilds6 legacy ownership rows.
    #[test]
    fn abandoned_legacy_build_never_builds_transport_without_admitted_endpoint() {
        let mut record = test_record(CancellationState::Requested, 0, false);
        record.remote_pgid_file = Some("/tmp/rch-run/p/42.pgid".into());
        for abandoned in [false, true] {
            record.abandoned_unlaunched = abandoned;
            assert!(cancellation_transport_endpoint(&record).is_none());
            assert!(build_remote_kill_command(&record, false).is_none());
            assert!(build_remote_kill_command(&record, true).is_none());
        }
    }

    #[tokio::test]
    async fn admitted_record_script_proves_absence_and_preserves_unverified_record() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("group with 'quote $dollar;`tick`.pgid");
        let probe = |path: std::path::PathBuf| async move {
            // The worker's login shell runs the probe exactly as SSH passes it.
            tokio::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(build_remote_kill_script(path.to_str(), 42))
                .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
                .env("TMPDIR", "/dev/null/no-control-storage")
                .stdin(std::process::Stdio::null())
                .output()
                .await
                .unwrap()
        };
        for missing in [path.clone(), root.path().join("not-created/yet/group.pgid")] {
            let absent = probe(missing).await;
            assert!(remote_record_absent(&absent, 42), "{absent:?}");
            assert!(!remote_record_absent(&absent, 41));
        }

        let unverified_record = format!("unverified legacy pid {}\n", std::process::id());
        std::fs::write(&path, &unverified_record).unwrap();
        let present = probe(path.clone()).await;
        assert_eq!(present.status.code(), Some(42), "{present:?}");
        assert!(present.stdout.is_empty());
        assert!(!remote_record_absent(&present, 42));
        assert!(!remote_kill_confirmed(&present, 42));

        let dangling = root.path().join("dangling");
        std::os::unix::fs::symlink(root.path().join("missing-target"), &dangling).unwrap();
        for unknown in [
            path.join("child.pgid"),
            dangling.join("child.pgid"),
            root.path().join("x".repeat(256)),
        ] {
            let output = probe(unknown).await;
            assert_eq!(output.status.code(), Some(44), "{output:?}");
            assert!(output.stdout.is_empty(), "{output:?}");
            assert!(!remote_record_absent(&output, 42));
            assert!(!remote_kill_confirmed(&output, 42));
        }
        let output = probe(dangling.clone()).await;
        assert_eq!(output.status.code(), Some(42), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(!remote_record_absent(&output, 42));
        assert_eq!(
            std::fs::read_link(&dangling).unwrap(),
            root.path().join("missing-target")
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), unverified_record);
    }

    #[test]
    fn process_identities_from_both_platforms_are_well_formed() {
        let boot = "3f1c2a9e-5b7d-4e2a-9c1f-0a1b2c3d4e5f";
        assert!(well_formed_process_identity(&format!("{boot}:123456789")));
        assert!(
            well_formed_process_identity(&format!("{boot}:darwin:1791280000:123456")),
            "macOS kernel birth retains microseconds"
        );
        assert!(!well_formed_process_identity(&format!(
            "{boot}:Mon Sep 28 10:48:17 2026"
        )));
        assert!(!well_formed_process_identity(&format!(
            "{boot}:darwin:1791280000:1000000"
        )));
        assert!(!well_formed_process_identity("not-a-uuid:123"));
        assert!(!well_formed_process_identity(&format!("{boot}:")));
        assert!(!well_formed_process_identity(&format!("{boot}:   ")));
        assert!(!well_formed_process_identity(boot));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn native_absence_releases_legacy_owners_but_a_live_legacy_pid_is_unverified() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        // Reap before assertions so an unsupported test environment cannot leak
        // the fixture. Both observations still exercise production inspection.
        let current = crate::history::process_identity(pid);
        let legacy = "3f1c2a9e-5b7d-4e2a-9c1f-0a1b2c3d4e5f:Mon Sep 28 10:48:17 2026";
        let live_unknown = wrapper_process_state(pid, None);
        let live_legacy = wrapper_process_state(pid, Some(legacy));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            current.is_some(),
            "native birth requires a coherent process inspection namespace"
        );
        assert_eq!(live_unknown, WrapperProcessState::Unverified);
        assert_eq!(live_legacy, WrapperProcessState::Unverified);
        assert_eq!(
            wrapper_process_state(pid, None),
            WrapperProcessState::Exited
        );
        assert_eq!(
            wrapper_process_state(pid, Some(legacy)),
            WrapperProcessState::Exited
        );
    }

    /// bd-axhoi: a wrapper that died in sync_up never started anything remote,
    /// so its reservation is abandoned after the short bound, not after 6h.
    /// Once the remote command has started, the long bound still applies.
    #[test]
    fn a_build_that_never_left_sync_up_is_abandoned_after_the_short_bound() {
        let history = BuildHistory::new(10);
        let build = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo test".to_string(),
            0,
            4,
            rch_common::BuildLocation::Remote,
        );
        assert_eq!(
            build.heartbeat_phase,
            rch_common::BuildHeartbeatPhase::SyncUp
        );
        let no_lease = |_: &str| false;
        let past_short = Instant::now() + ABANDONED_BEFORE_REMOTE_AFTER + Duration::from_secs(60);
        assert!(
            provably_abandoned_unlaunched(&build, past_short, no_lease),
            "dead in sync_up: released after the short bound"
        );
        assert!(
            !provably_abandoned_unlaunched(&build, Instant::now(), no_lease),
            "not silent long enough yet"
        );

        let mut executing = build.clone();
        executing.heartbeat_phase = rch_common::BuildHeartbeatPhase::Execute;
        assert!(
            !provably_abandoned_unlaunched(&executing, past_short, no_lease),
            "a started remote command keeps the long bound"
        );
        let past_long = Instant::now() + ABANDONED_UNLAUNCHED_AFTER + Duration::from_secs(60);
        assert!(provably_abandoned_unlaunched(
            &executing, past_long, no_lease
        ));
    }

    #[tokio::test]
    async fn abandoned_windows_ghost_build_clears_even_with_legacy_remote_pgid_file() {
        for reason in [CancelReason::User, CancelReason::StuckDetector] {
            let directory = tempfile::tempdir().unwrap();
            let history_path = directory.path().join("history.jsonl");
            let pool = WorkerPool::new();
            let config = rch_common::WorkerConfig {
                id: WorkerId::new("wsurf"),
                total_slots: 4,
                tags: vec!["rust".to_string(), "os:windows".to_string()],
                ..Default::default()
            };
            pool.add_worker(config.clone()).await;
            let worker = pool.get(&config.id).await.unwrap();
            let initial_history = BuildHistory::new(100).with_persistence(history_path.clone());
            let ghost = initial_history
                .try_start_active_build_with_waiter(
                    "flywheel_connectors".into(),
                    config.id.to_string(),
                    "cargo test --target x86_64-pc-windows-msvc".into(),
                    0,
                    Some("rchw-75533d35-0d11-4de6-9df2-68abb3c4399d".into()),
                    2,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            // Simulate a legacy client (<= v2.1.43) that reported a phantom
            // `.pgid` path for a Windows build and died in `phase=finalize`.
            initial_history
                .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                    build_id: ghost.id,
                    worker_id: config.id.clone(),
                    hook_pid: None,
                    local_wrapper_id: ghost.local_wrapper_id.clone(),
                    remote_pgid_file: Some(format!("/tmp/rch-run/win-{}.pgid", ghost.id)),
                    room_held: false,
                    phase: rch_common::BuildHeartbeatPhase::Finalize,
                    detail: Some("retrieving_artifacts".into()),
                    progress_counter: Some(3),
                    progress_percent: None,
                })
                .unwrap();
            assert!(worker.reserve_slots(3).await);

            // Live/recent Windows build must remain fail-closed (no premature
            // slot release and no wasted Linux SSH cancellation).
            let mut recent_record = test_record(CancellationState::Requested, 0, false);
            recent_record.build_id = ghost.id;
            recent_record.worker_id = config.id.to_string();
            recent_record.worker_endpoint = Some(worker.endpoint_snapshot().await);
            recent_record.remote_pgid_file = Some(format!("/tmp/rch-run/win-{}.pgid", ghost.id));
            recent_record.slots = 2;
            assert!(
                !remote_answer_can_confirm(&recent_record),
                "Windows endpoint has no confirmable POSIX pgid record"
            );
            assert!(
                remote_cancellation_required(&recent_record),
                "recent Windows build with reserved slots must stay fail-closed"
            );
            let live_ctx = make_test_context(pool.clone(), Arc::new(initial_history));
            let orch = CancellationOrchestrator::new(test_config(), test_events());
            let live_refused = orch.cancel_build(&live_ctx, ghost.id, reason, false).await;
            assert_eq!(live_refused.status, "failed", "{live_refused:?}");
            assert_eq!(live_refused.slots_released, 0);
            assert!(live_ctx.history.active_build(ghost.id).is_some());
            drop(live_ctx);

            // Backdate persisted timestamps by 50 days (exceeding typical host
            // monotonic uptime, verifying recovered pre-boot age floors).
            let ownership_path = history_path.with_extension("ownership.json");
            let mut persisted: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&ownership_path).unwrap()).unwrap();
            let fifty_days_ago = (chrono::Utc::now() - chrono::Duration::days(50)).to_rfc3339();
            for entry in persisted["active"].as_array_mut().unwrap() {
                entry["started_at"] = serde_json::json!(fifty_days_ago);
                entry["last_heartbeat_at"] = serde_json::json!(fifty_days_ago);
                entry["last_progress_at"] = serde_json::json!(fifty_days_ago);
            }
            std::fs::write(&ownership_path, serde_json::to_vec(&persisted).unwrap()).unwrap();

            let reloaded = Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
            let loaded_ghost = reloaded.active_build(ghost.id).unwrap();
            let min_expected_age = Duration::from_secs(49 * 24 * 3600);
            assert!(
                loaded_ghost.started_age() >= min_expected_age,
                "pre-boot persisted age must not reset to 0s: {:?}",
                loaded_ghost.started_age()
            );
            assert!(
                loaded_ghost.heartbeat_age() >= min_expected_age,
                "pre-boot persisted heartbeat silence must not reset to 0s: {:?}",
                loaded_ghost.heartbeat_age()
            );
            assert!(
                forget::orphaned_silence(&loaded_ghost, Instant::now())
                    .is_some_and(|silence| silence >= min_expected_age),
                "orphaned_silence must observe full persisted age across reboot"
            );

            let mut ctx = make_test_context(pool.clone(), Arc::clone(&reloaded));
            ctx.bypass_store = Some(Arc::new(tokio::sync::Mutex::new(
                rch_common::BypassRecordStore::with_path(directory.path().join("bypass.json")),
            )));
            let cleared = orch.cancel_build(&ctx, ghost.id, reason, false).await;
            assert_eq!(cleared.status, "cancelled", "{cleared:?}");
            assert_eq!(cleared.slots_released, 2);
            assert_eq!(worker.used_slots(), 1, "unrelated capacity stays reserved");
            assert!(reloaded.active_build(ghost.id).is_none());
            assert!(reloaded.has_terminal_build(ghost.id));
            assert_eq!(reloaded.recent(10)[0].exit_code, 130);
            assert_ne!(
                worker.eligibility().await,
                crate::workers::EligibilityState::TemporaryBypass
            );
        }

        // Guardrail: an abandoned POSIX build with a recorded pgid path still
        // requires remote worker confirmation.
        let unix_worker = crate::workers::WorkerState::new(rch_common::WorkerConfig {
            id: WorkerId::new("linux-1"),
            total_slots: 4,
            tags: vec!["rust".to_string()],
            ..Default::default()
        });
        let mut unix_record = test_record(CancellationState::Requested, 0, false);
        unix_record.worker_endpoint = Some(unix_worker.endpoint_snapshot().await);
        unix_record.remote_pgid_file = Some("/tmp/rch-run/unix-42.pgid".into());
        unix_record.abandoned_unlaunched = true;
        assert!(remote_answer_can_confirm(&unix_record));
        assert!(remote_cancellation_required(&unix_record));
    }

    #[tokio::test]
    async fn test_cancel_inflight_build_records_metadata() {
        let pool = WorkerPool::new();
        let history = Arc::new(BuildHistory::new(100));
        let active = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo test".to_string(),
            0,
            0,
            rch_common::BuildLocation::Remote,
        );
        let ctx = make_test_context(pool, history.clone());
        let orch = CancellationOrchestrator::new(test_config(), test_events());

        let resp = orch
            .cancel_build(&ctx, active.id, CancelReason::Timeout, false)
            .await;
        assert_eq!(resp.status, "cancelled");
        assert_eq!(resp.build_id, active.id);
        assert!(history.active_build(active.id).is_none());

        let recent = history.recent(5);
        let cancelled = recent
            .iter()
            .find(|record| record.id == active.id)
            .expect("cancelled build record should exist");
        let metadata = cancelled
            .cancellation
            .as_ref()
            .expect("cancellation metadata should be present");
        assert_eq!(metadata.origin, "timeout");
        assert_eq!(metadata.reason_code, "timeout");
        assert_eq!(metadata.operation_id, format!("cancel-{}", active.id));
        assert_eq!(metadata.final_state, "completed");
        assert!(metadata.history_cancelled);
    }

    #[tokio::test]
    async fn test_cancel_after_remote_execution_started_warms_cache_without_pin() {
        // GH #81: an interrupted build leaves its partial pool on the worker.
        let pool = WorkerPool::new();
        pool.add_worker(rch_common::WorkerConfig {
            id: WorkerId::new("worker-a"),
            ..Default::default()
        })
        .await;
        let worker = pool.get(&WorkerId::new("worker-a")).await.unwrap();
        let history = Arc::new(BuildHistory::new(100));
        let started = history
            .try_start_active_build_with_waiter(
                "proj".to_string(),
                "worker-a".to_string(),
                "cargo test".to_string(),
                0,
                None,
                0,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        history
            .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                build_id: started.id,
                worker_id: WorkerId::new("worker-a"),
                hook_pid: None,
                local_wrapper_id: None,
                remote_pgid_file: None,
                room_held: false,
                phase: rch_common::BuildHeartbeatPhase::Execute,
                detail: None,
                progress_counter: Some(1),
                progress_percent: None,
            })
            .expect("heartbeat accepted");
        let unsynced = history
            .try_start_active_build_with_waiter(
                "unsynced".to_string(),
                "worker-a".to_string(),
                "cargo test".to_string(),
                0,
                None,
                0,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        let ctx = make_test_context(pool, history.clone());
        let orch = CancellationOrchestrator::new(test_config(), test_events());

        for id in [started.id, unsynced.id] {
            let resp = orch
                .cancel_build(&ctx, id, CancelReason::StuckDetector, false)
                .await;
            assert_eq!(resp.status, "cancelled");
        }
        let warmth = |project: &'static str| {
            let selector = ctx.worker_selector.clone();
            async move {
                selector
                    .cache_warmth("worker-a", project, crate::selection::CacheUse::Test)
                    .await
            }
        };
        assert_eq!(warmth("proj").await, 1.0);
        assert_eq!(warmth("unsynced").await, 0.0);
        assert_eq!(ctx.worker_selector.get_pinned_worker("proj").await, None);
    }

    #[tokio::test]
    async fn cancelled_build_feedback_and_transport_follow_durable_endpoint_ownership() {
        for change in [
            "unchanged",
            "retarget",
            "aba",
            "restart",
            "removed",
            "legacy",
        ] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("history.jsonl");
            let original = rch_common::WorkerConfig {
                id: WorkerId::new("owned-cancellation"),
                host: "admitted.example".into(),
                user: "admitted-user".into(),
                identity_file: "/admitted/key with spaces".into(),
                total_slots: 8,
                ..rch_common::WorkerConfig::default()
            };
            let pool = WorkerPool::new();
            pool.add_worker(original.clone()).await;
            let mut worker = pool.get(&original.id).await.unwrap();
            let history = Arc::new(BuildHistory::new(100).with_persistence(path.clone()));
            let active = history
                .try_start_active_build_with_waiter(
                    "cancelled-project".into(),
                    original.id.to_string(),
                    "cargo test".into(),
                    0,
                    None,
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
            history
                .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                    build_id: active.id,
                    worker_id: original.id.clone(),
                    hook_pid: None,
                    local_wrapper_id: None,
                    remote_pgid_file: Some("/admitted/owned group.pgid".into()),
                    room_held: false,
                    phase: rch_common::BuildHeartbeatPhase::Execute,
                    detail: None,
                    progress_counter: Some(1),
                    progress_percent: None,
                })
                .unwrap();
            let other = history.start_active_build(
                "other-project".into(),
                original.id.to_string(),
                "cargo check".into(),
                0,
                1,
                rch_common::BuildLocation::Remote,
            );
            assert!(worker.reserve_slots(3).await);
            let mut ctx = make_test_context(pool, history);
            if matches!(change, "retarget" | "aba") {
                ctx.pool
                    .add_worker(rch_common::WorkerConfig {
                        host: "replacement.example".into(),
                        user: "replacement-user".into(),
                        identity_file: "/replacement/key".into(),
                        ..original.clone()
                    })
                    .await;
                if change == "aba" {
                    ctx.pool.add_worker(original.clone()).await;
                }
            } else if matches!(change, "restart" | "removed") {
                ctx.history = Arc::new(BuildHistory::load_from_file(&path, 100).unwrap());
                ctx.pool = WorkerPool::new();
                if change == "restart" {
                    ctx.pool.add_worker(original.clone()).await;
                    worker = ctx.pool.get(&original.id).await.unwrap();
                }
                for active in ctx.history.active_builds() {
                    ctx.pool
                        .restore_recovered_slots(&original.id, active.slots)
                        .await
                        .unwrap();
                }
            }
            if change != "removed" {
                worker
                    .record_failure(Some("current endpoint evidence".into()))
                    .await;
            }
            let owned = ctx.history.active_build(active.id).unwrap();
            let mut record = test_record(CancellationState::Completed, 0, true);
            record.build_id = owned.id;
            record.worker_id = owned.worker_id;
            record.worker_endpoint = owned.worker_endpoint;
            record.remote_pgid_file = owned.remote_pgid_file;
            record.reason = CancelReason::Timeout;
            record.slots = 999;
            record.slots_released = 0;
            if change == "legacy" {
                assert!(build_remote_kill_command(&record, false).is_none());
            } else {
                let command = build_remote_kill_command(&record, false).unwrap();
                let argv: Vec<_> = command
                    .as_std()
                    .get_args()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect();
                assert!(
                    argv.windows(2)
                        .any(|args| args == ["-i", "/admitted/key with spaces"])
                );
                assert_eq!(
                    argv[argv.len() - 2],
                    "admitted-user@admitted.example",
                    "{change}"
                );
                assert_eq!(
                    argv.last().unwrap(),
                    &build_remote_kill_script(Some("/admitted/owned group.pgid"), active.id)
                );
                record.worker_id = "different-owner".into();
                assert!(build_remote_kill_command(&record, false).is_none());
                record.worker_id = original.id.to_string();
            }
            // Exercise the post-confirmation boundary; transport receipt and
            // process exit are covered by the real SSH fixtures separately.
            let orch = CancellationOrchestrator::new(test_config(), test_events());
            orch.run_cleanup(&ctx, &mut record).await;
            assert_eq!(
                record.slots_released, 2,
                "{change}: use exact durable owner slots"
            );
            if change == "removed" {
                ctx.pool.add_worker(original.clone()).await;
                worker = ctx.pool.get(&original.id).await.unwrap();
            }
            assert_eq!(worker.used_slots(), 1, "{change}");
            let failures = worker.circuit_stats().await.consecutive_failures();
            assert_eq!(
                failures,
                match change {
                    "unchanged" => 2,
                    "removed" => 0,
                    _ => 1,
                },
                "{change}"
            );
            assert_eq!(
                ctx.worker_selector
                    .cache_warmth(
                        original.id.as_str(),
                        "cancelled-project",
                        crate::selection::CacheUse::Test
                    )
                    .await,
                if change == "unchanged" { 1.0 } else { 0.0 },
                "{change}"
            );
            assert_eq!(
                ctx.worker_selector
                    .get_pinned_worker("cancelled-project")
                    .await,
                None
            );
            orch.run_cleanup(&ctx, &mut record).await;
            assert_eq!(
                worker.used_slots(),
                1,
                "{change}: duplicate cleanup released another build"
            );
            assert_eq!(
                worker.circuit_stats().await.consecutive_failures(),
                failures,
                "{change}: duplicate cleanup advanced circuit failure"
            );
            assert!(ctx.history.active_build(other.id).is_some());
            assert!(ctx.history.active_build(active.id).is_none());
            assert_eq!(ctx.history.recent(10).len(), 1);
        }
    }

    #[tokio::test]
    async fn test_cancel_after_completion_returns_error_post_completion_race() {
        let pool = WorkerPool::new();
        let history = Arc::new(BuildHistory::new(100));
        let active = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo check".to_string(),
            0,
            0,
            rch_common::BuildLocation::Remote,
        );
        let _ = history.finish_active_build(active.id, 0, None, None, None);

        let ctx = make_test_context(pool, history);
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        let resp = orch
            .cancel_build(&ctx, active.id, CancelReason::User, false)
            .await;
        assert_eq!(resp.status, "error");
        assert!(
            resp.message
                .as_deref()
                .is_some_and(|message| message.contains("not found"))
        );
    }

    #[tokio::test]
    async fn test_repeated_cancel_after_completion_is_deterministic() {
        let pool = WorkerPool::new();
        let history = Arc::new(BuildHistory::new(100));
        let active = history.start_active_build(
            "proj".to_string(),
            "worker-a".to_string(),
            "cargo clippy".to_string(),
            0,
            0,
            rch_common::BuildLocation::Remote,
        );
        let ctx = make_test_context(pool, history);
        let orch = CancellationOrchestrator::new(test_config(), test_events());

        let first = orch
            .cancel_build(&ctx, active.id, CancelReason::User, false)
            .await;
        assert_eq!(first.status, "cancelled");

        let second = orch
            .cancel_build(&ctx, active.id, CancelReason::User, false)
            .await;
        assert_eq!(second.status, "error");
    }

    // 2. Double cancel (idempotent) — simulate by trying to cancel the same
    //    non-existent build twice (since we can't easily create active builds
    //    in unit tests without the full pipeline).
    #[tokio::test]
    async fn test_double_cancel_nonexistent_is_idempotent() {
        let pool = WorkerPool::new();
        let history = Arc::new(BuildHistory::new(100));
        let ctx = make_test_context(pool, history);
        let orch = CancellationOrchestrator::new(test_config(), test_events());

        let r1 = orch.cancel_build(&ctx, 42, CancelReason::User, false).await;
        let r2 = orch.cancel_build(&ctx, 42, CancelReason::User, false).await;
        assert_eq!(r1.status, "error");
        assert_eq!(r2.status, "error");
    }

    // 3. Cancellation debt computation: 0 cancellations = 0.0 debt
    #[tokio::test]
    async fn test_cancellation_debt_zero_for_unknown_worker() {
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        let debt = orch.cancellation_debt("w1").await;
        assert!(debt < f64::EPSILON);
    }

    // 4. Cancellation debt increases with cancellation events
    #[tokio::test]
    async fn test_cancellation_debt_increases_with_events() {
        let orch = CancellationOrchestrator::new(test_config(), test_events());

        // Manually record some cancellation stats.
        {
            let mut stats = orch.worker_stats.write().await;
            let entry = stats.entry("w1".to_string()).or_default();
            let now = Instant::now();
            for _ in 0..5 {
                entry.recent_cancellations.push(now);
            }
            for _ in 0..3 {
                entry.recent_escalations.push(now);
            }
            entry.recent_cleanup_failures.push(now);
        }

        let debt = orch.cancellation_debt("w1").await;
        assert!(debt > 0.0);
        assert!(debt <= 1.0);
    }

    // 5. Cancellation debt is capped at 1.0
    #[tokio::test]
    async fn test_cancellation_debt_capped_at_one() {
        let orch = CancellationOrchestrator::new(test_config(), test_events());

        {
            let mut stats = orch.worker_stats.write().await;
            let entry = stats.entry("w1".to_string()).or_default();
            let now = Instant::now();
            for _ in 0..100 {
                entry.recent_cancellations.push(now);
            }
            for _ in 0..100 {
                entry.recent_escalations.push(now);
            }
            for _ in 0..100 {
                entry.recent_cleanup_failures.push(now);
            }
        }

        let debt = orch.cancellation_debt("w1").await;
        assert!((debt - 1.0).abs() < f64::EPSILON || debt <= 1.0);
    }

    #[tokio::test]
    async fn cancellation_retries_do_not_degrade_an_otherwise_healthy_worker() {
        use crate::reliability::{ReliabilityAggregator, ReliabilityConfig, WorkerHealthState};

        let pool = WorkerPool::new();
        let worker_id = WorkerId::new("retry-debt");
        pool.add_worker(rch_common::WorkerConfig {
            id: worker_id.clone(),
            total_slots: 8,
            ..Default::default()
        })
        .await;
        let worker = pool.get(&worker_id).await.unwrap();
        assert!(worker.reserve_slots(5).await);
        let history = Arc::new(BuildHistory::new(100));
        let first = history.start_active_build(
            "retry-project".into(),
            worker_id.to_string(),
            "cargo test".into(),
            0,
            1,
            rch_common::BuildLocation::Remote,
        );
        let ctx = make_test_context(pool, history.clone());
        // Exercise the real cancellation/finalization path without starting
        // signals or transport. An expired attempt retains all reservations.
        let orch = Arc::new(CancellationOrchestrator::new(
            CancellationConfig {
                cleanup_timeout: Duration::ZERO,
                ..test_config()
            },
            test_events(),
        ));
        let mut reliability = ReliabilityAggregator::new(ReliabilityConfig::default());
        reliability.set_cancellation(orch.clone());
        for _ in 0..20 {
            let response = orch
                .cancel_build(&ctx, first.id, CancelReason::StuckDetector, false)
                .await;
            assert_eq!(response.status, "failed");
            assert_eq!(response.slots_released, 0);
            let assessment = reliability.evaluate(&worker, worker_id.as_str()).await;
            assert!((assessment.signals.cancellation_debt - 0.17).abs() < 1e-12);
            assert_eq!(assessment.health_state, WorkerHealthState::Healthy);
            assert_eq!(assessment.penalty, 0.0);
            assert!(!assessment.hard_exclude);
        }
        assert_eq!(worker.used_slots(), 5);
        assert!(history.active_build(first.id).is_some());
        assert!(history.recent(10).is_empty());

        // Different failed builds are independent evidence. Deduplication
        // must not suppress the default reliability penalty for that pattern.
        for index in 1..5 {
            let build = history.start_active_build(
                format!("other-project-{index}"),
                worker_id.to_string(),
                "cargo test".into(),
                0,
                1,
                rch_common::BuildLocation::Remote,
            );
            let response = orch
                .cancel_build(&ctx, build.id, CancelReason::StuckDetector, false)
                .await;
            assert_eq!(response.status, "failed");
            assert_eq!(response.slots_released, 0);
        }
        let assessment = reliability.evaluate(&worker, worker_id.as_str()).await;
        assert!((assessment.signals.cancellation_debt - 0.58).abs() < 1e-12);
        assert_eq!(assessment.health_state, WorkerHealthState::Degraded);
        assert!(assessment.penalty >= ReliabilityConfig::default().degraded_penalty_floor);
        assert_eq!(worker.used_slots(), 5);
        assert_eq!(history.active_builds().len(), 5);
    }

    #[test]
    fn cancellation_incident_debt_expires_without_rearming_on_old_retries() {
        let history = BuildHistory::new(100);
        let build = history.start_active_build(
            "retry-project".into(),
            "w1".into(),
            "cargo test".into(),
            0,
            1,
            rch_common::BuildLocation::Remote,
        );
        let mut record = test_record(CancellationState::Failed, 1, true);
        record.build_id = build.id;
        record.cleanup_ok = false;
        let now = Instant::now();
        let mut stats = WorkerCancelStats::default();
        stats.record(&history, &record, &build.started_at, now);
        assert!((stats.debt(now) - 0.23).abs() < 1e-12);

        let last_moment = now + DEBT_WINDOW - Duration::from_millis(1);
        stats.record(&history, &record, &build.started_at, last_moment);
        assert!((stats.debt(last_moment) - 0.23).abs() < 1e-12);
        assert_eq!(stats.debt(now + DEBT_WINDOW), 0.0);
        let later = now + DEBT_WINDOW + Duration::from_secs(60);
        stats.record(&history, &record, &build.started_at, later);
        assert_eq!(stats.debt(later), 0.0);
        assert_eq!(stats.incidents.len(), 1);

        // A genuinely stronger escalation is fresh evidence; a repeated or
        // weaker attempt still cannot restore the earlier rate/failure debt.
        record.escalation_count = 2;
        stats.record(&history, &record, &build.started_at, later);
        assert!((stats.debt(later) - 0.06).abs() < 1e-12);
        record.escalation_count = 1;
        stats.record(&history, &record, &build.started_at, later);
        assert!((stats.debt(later) - 0.06).abs() < 1e-12);

        // A newly admitted incarnation is distinct even if imported history
        // reuses a numeric build ID. Its first failure must still be counted.
        let replacement_start = "2026-11-23T12:00:01Z";
        record.escalation_count = 0;
        stats.record(&history, &record, replacement_start, later);
        assert!((stats.debt(later) - 0.23).abs() < 1e-12);
        assert_eq!(stats.incidents.len(), 2);

        history
            .finish_active_build(build.id, 130, None, None, None)
            .unwrap();
        let expired = later + DEBT_WINDOW;
        record.state = CancellationState::Completed;
        record.cleanup_ok = true;
        stats.record(&history, &record, &build.started_at, expired);
        assert_eq!(stats.debt(expired), 0.0);
        assert_eq!(stats.incidents.len(), 1);

        // No stale selector read is needed for storage to stay bounded: a
        // fresh incident prunes old events and inactive identities itself.
        record.build_id += 1;
        record.state = CancellationState::Failed;
        record.cleanup_ok = false;
        stats.record(&history, &record, replacement_start, expired);
        assert_eq!(stats.incidents.len(), 1);
        assert_eq!(stats.recent_cancellations.len(), 1);
        assert_eq!(stats.recent_cleanup_failures.len(), 1);
        assert!(stats.recent_escalations.is_empty());
        assert!((stats.debt(expired) - 0.17).abs() < 1e-12);
    }

    #[test]
    fn cancellation_first_cleanup_failure_remains_fresh_evidence() {
        let history = BuildHistory::new(100);
        let build = history.start_active_build(
            "retry-project".into(),
            "w1".into(),
            "cargo test".into(),
            0,
            1,
            rch_common::BuildLocation::Remote,
        );
        let mut record = test_record(CancellationState::Failed, 0, false);
        record.build_id = build.id;
        let mut stats = WorkerCancelStats::default();
        let now = Instant::now();
        stats.record(&history, &record, &build.started_at, now);
        assert!((stats.debt(now) - 0.08).abs() < 1e-12);

        let later = now + DEBT_WINDOW;
        record.cleanup_ok = false;
        stats.record(&history, &record, &build.started_at, later);
        assert!((stats.debt(later) - 0.09).abs() < 1e-12);
        stats.record(&history, &record, &build.started_at, later);
        assert!((stats.debt(later) - 0.09).abs() < 1e-12);
    }

    // 6. CancellationConfig defaults are sensible
    #[test]
    fn test_cancellation_config_defaults() {
        let config = CancellationConfig::default();
        assert_eq!(config.grace_period, Duration::from_secs(5));
        assert_eq!(config.kill_timeout, Duration::from_secs(3));
        assert_eq!(config.remote_kill_timeout, Duration::from_secs(45));
        assert_eq!(config.max_escalations, 3);
        assert_eq!(config.cleanup_timeout, Duration::from_secs(60));
    }

    // 7. Cancel all with no active builds
    #[tokio::test]
    async fn test_cancel_all_no_active_builds() {
        let pool = WorkerPool::new();
        let history = Arc::new(BuildHistory::new(100));
        let ctx = make_test_context(pool, history);
        let orch = CancellationOrchestrator::new(test_config(), test_events());

        let resp = orch.cancel_all_builds(&ctx, false).await;
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.cancelled_count, 0);
        assert!(resp.cancelled.is_empty());
    }

    // 8. CancellationState display
    #[test]
    fn test_cancellation_state_display() {
        assert_eq!(CancellationState::Requested.to_string(), "requested");
        assert_eq!(CancellationState::TermSent.to_string(), "term_sent");
        assert_eq!(
            CancellationState::RemoteKillSent.to_string(),
            "remote_kill_sent"
        );
        assert_eq!(CancellationState::Escalated.to_string(), "escalated");
        assert_eq!(CancellationState::Completed.to_string(), "completed");
        assert_eq!(CancellationState::Failed.to_string(), "failed");
    }

    // 9. CancelReason display
    #[test]
    fn test_cancel_reason_display() {
        assert_eq!(CancelReason::User.to_string(), "user");
        assert_eq!(CancelReason::Timeout.to_string(), "timeout");
        assert_eq!(CancelReason::StuckDetector.to_string(), "stuck_detector");
        assert_eq!(CancelReason::QueueEviction.to_string(), "queue_eviction");
    }

    // 10. Active cancellations list is empty by default
    #[tokio::test]
    async fn test_active_cancellations_empty() {
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        let active = orch.active_cancellations().await;
        assert!(active.is_empty());
    }

    // 11. Record build increments total
    #[tokio::test]
    async fn test_record_build_increments_total() {
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        orch.record_build("w1").await;
        orch.record_build("w1").await;

        let stats = orch.worker_stats.read().await;
        assert_eq!(stats["w1"].total_builds, 2);
    }

    // 12. Debt window prunes old entries
    #[tokio::test]
    async fn test_debt_prunes_old_cancellations() {
        let orch = CancellationOrchestrator::new(test_config(), test_events());

        {
            let mut stats = orch.worker_stats.write().await;
            let entry = stats.entry("w1".to_string()).or_default();
            // Add an "old" cancellation far in the past.
            // We can't set Instant directly to the past, but we can verify
            // that fresh entries produce non-zero debt.
            entry.recent_cancellations.push(Instant::now());
        }

        let debt = orch.cancellation_debt("w1").await;
        // One recent cancellation = rate_debt = 1/5 = 0.2, total ~ 0.2 * 0.4 = 0.08
        assert!(debt > 0.0);
        assert!(debt < 0.5); // Single cancel shouldn't be high.
    }

    #[test]
    fn test_cancellation_decision_path_term_only() {
        let record = test_record(CancellationState::Completed, 0, false);
        let path = cancellation_decision_path(&record);
        assert_eq!(path, vec!["requested", "term_sent", "completed"]);
        assert_eq!(cancellation_escalation_stage(&record), "term");
    }

    #[test]
    fn test_cancellation_decision_path_remote_kill() {
        let record = test_record(CancellationState::Completed, 1, true);
        let path = cancellation_decision_path(&record);
        assert_eq!(
            path,
            vec!["requested", "term_sent", "remote_kill_sent", "completed"]
        );
        assert_eq!(cancellation_escalation_stage(&record), "remote_kill");
    }

    #[test]
    fn test_cancellation_decision_path_sigkill_escalation() {
        let record = test_record(CancellationState::Completed, 2, true);
        let path = cancellation_decision_path(&record);
        assert_eq!(
            path,
            vec![
                "requested",
                "term_sent",
                "remote_kill_sent",
                "escalated",
                "completed"
            ]
        );
        assert_eq!(cancellation_escalation_stage(&record), "sigkill");
    }

    #[test]
    fn test_cancellation_decision_path_failed_before_remote_kill() {
        let record = test_record(CancellationState::Failed, 0, false);
        let path = cancellation_decision_path(&record);
        assert_eq!(path, vec!["requested", "term_sent", "failed"]);
        assert_eq!(cancellation_escalation_stage(&record), "term");
    }

    #[test]
    fn test_cancellation_decision_path_force_cancel() {
        let record = test_record(CancellationState::Completed, 0, true);
        let path = cancellation_decision_path(&record);
        assert_eq!(
            path,
            vec!["requested", "escalated", "remote_kill_sent", "completed"]
        );
        assert_eq!(cancellation_escalation_stage(&record), "remote_kill");
    }

    #[tokio::test(start_paused = true)]
    async fn only_new_confirmed_cancellation_requests_worker_reprobe() {
        let directory = tempfile::tempdir().unwrap();
        let pool = WorkerPool::new();
        let config = rch_common::WorkerConfig {
            id: WorkerId::new("settled-cancellation"),
            total_slots: 4,
            ..Default::default()
        };
        pool.add_worker(config.clone()).await;
        let worker = pool.get(&config.id).await.unwrap();
        let endpoint = worker.endpoint_snapshot().await;
        let history = Arc::new(
            BuildHistory::new(100).with_persistence(directory.path().join("history.jsonl")),
        );
        let owner = history
            .try_start_active_build_with_waiter(
                "abandoned-preparation".into(),
                config.id.to_string(),
                "cargo build".into(),
                0,
                Some("rchw-settled-cancellation".into()),
                2,
                rch_common::BuildLocation::Remote,
                None,
                crate::disk_pressure::DiskHeadroomAdmission::default(),
                Some(endpoint.clone()),
            )
            .unwrap()
            .unwrap();
        let peer = history.start_active_build(
            "active-peer".into(),
            config.id.to_string(),
            "cargo check".into(),
            std::process::id(),
            1,
            rch_common::BuildLocation::Remote,
        );
        assert!(worker.reserve_slots(3).await);
        let store = Arc::new(tokio::sync::Mutex::new(
            rch_common::BypassRecordStore::with_path(directory.path().join("bypass.json")),
        ));
        crate::bypass_recovery_service::record_process_observation_failure(
            &store,
            &worker,
            &endpoint,
            "original-observation-failure",
            1,
        )
        .await
        .unwrap();
        let mut original = store.lock().await.get(config.id.as_str()).cloned().unwrap();
        original.next_probe_unix_ms = u64::MAX;
        store.lock().await.upsert(original.clone()).unwrap();
        let mut context = make_test_context(pool.clone(), history.clone());
        context.bypass_store = Some(store.clone());
        let mut wake = pool.subscribe_endpoint_changes();
        let orchestrator = CancellationOrchestrator::new(test_config(), test_events());
        let mut record = test_record(CancellationState::Failed, 0, false);
        record.build_id = owner.id;
        record.worker_id.clone_from(&owner.worker_id);
        record.worker_endpoint = Some(endpoint);
        record.slots = owner.slots;
        record.slots_released = 0;
        for _ in 0..2 {
            orchestrator.run_cleanup(&context, &mut record).await;
            assert_eq!(store.lock().await.get(config.id.as_str()), Some(&original));
            assert!(history.active_build(owner.id).is_some());
            assert_eq!(worker.used_slots(), 3);
            assert!(!wake.has_changed().unwrap());
        }

        // Model the confirmed terminal result at the orchestrator's real
        // cleanup boundary, without starting a worker process or sending SSH.
        record.state = CancellationState::Completed;
        record.cleanup_ok = true;
        record.abandoned_unlaunched = true;
        orchestrator.run_cleanup(&context, &mut record).await;
        assert_eq!(record.state, CancellationState::Completed);
        assert_eq!(record.slots_released, 2);
        assert_eq!(worker.used_slots(), 1);
        assert!(history.active_build(owner.id).is_none());
        assert!(history.active_build(peer.id).is_some());
        let mut scheduled = store.lock().await.get(config.id.as_str()).cloned().unwrap();
        assert!(scheduled.next_probe_unix_ms < original.next_probe_unix_ms);
        assert_eq!(
            scheduled.consecutive_failures,
            original.consecutive_failures
        );
        assert_eq!(scheduled.backoff, original.backoff);
        assert_eq!(
            worker.eligibility().await,
            crate::workers::EligibilityState::TemporaryBypass
        );
        assert!(wake.has_changed().unwrap());
        wake.borrow_and_update();

        // A subsequent failed probe owns its new schedule. Repeated terminal
        // cleanup has no new durable transition and cannot advance it again.
        scheduled.record_failure(scheduled.next_probe_unix_ms, "new probe failed");
        store.lock().await.upsert(scheduled.clone()).unwrap();
        for _ in 0..2 {
            orchestrator.run_cleanup(&context, &mut record).await;
            assert_eq!(store.lock().await.get(config.id.as_str()), Some(&scheduled));
            assert_eq!(worker.used_slots(), 1);
            assert!(history.active_build(peer.id).is_some());
            assert!(!wake.has_changed().unwrap());
        }
    }

    #[tokio::test]
    async fn cancellation_health_requires_unconfirmed_remote_proof_on_current_endpoint() {
        for case in [
            "unknown",
            "confirmed_remote_local_failed",
            "not_attempted",
            "missing_record",
            "missing_endpoint",
            "retarget",
            "aba",
            "windows",
            // The worker answered RCH_REMOTE_RECORD_ABSENT_V1 for a build too
            // recent for that answer to prove death: retained, not bypassed.
            "record_absent",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let pool = WorkerPool::new();
            let mut config = rch_common::WorkerConfig {
                id: WorkerId::new("busy-worker"),
                total_slots: 8,
                ..Default::default()
            };
            if case == "windows" {
                config.tags.push("os:windows".into());
            }
            pool.add_worker(config.clone()).await;
            let worker = pool.get(&config.id).await.unwrap();
            let history = Arc::new(
                BuildHistory::new(100).with_persistence(directory.path().join("history.jsonl")),
            );
            let owner = history
                .try_start_active_build_with_waiter(
                    "cancelled-project".into(),
                    config.id.to_string(),
                    "cargo test".into(),
                    0,
                    None,
                    2,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            history
                .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                    build_id: owner.id,
                    worker_id: config.id.clone(),
                    hook_pid: None,
                    local_wrapper_id: None,
                    remote_pgid_file: Some("/admitted/owned-group.pgid".into()),
                    room_held: false,
                    phase: rch_common::BuildHeartbeatPhase::Execute,
                    detail: None,
                    progress_counter: Some(1),
                    progress_percent: None,
                })
                .unwrap();
            let other = history.start_active_build(
                "other-project".into(),
                config.id.to_string(),
                "cargo check".into(),
                0,
                1,
                rch_common::BuildLocation::Remote,
            );
            assert!(worker.reserve_slots(3).await);
            let owner = history.active_build(owner.id).unwrap();
            let mut record = test_record(CancellationState::Failed, 1, true);
            record.build_id = owner.id;
            record.worker_id.clone_from(&owner.worker_id);
            record.worker_endpoint = owner.worker_endpoint.clone();
            record.remote_pgid_file = owner.remote_pgid_file.clone();
            record.slots = owner.slots;
            record.slots_released = 0;
            record.remote_kill_confirmed = case == "confirmed_remote_local_failed";
            if case == "record_absent" {
                use std::os::unix::process::ExitStatusExt;
                let absent = std::process::Output {
                    status: std::process::ExitStatus::from_raw(42 << 8),
                    stdout: format!("RCH_REMOTE_RECORD_ABSENT_V1:{}\n", owner.id).into_bytes(),
                    stderr: Vec::new(),
                };
                let deadline = TokioInstant::now() + Duration::from_secs(5);
                assert!(!confirm_remote_cancellation_before(
                    &mut record,
                    &absent,
                    deadline
                ));
                assert!(record.remote_record_absent);
            }
            record.remote_kill_attempted = case != "not_attempted";
            if case == "missing_record" {
                record.remote_pgid_file = None;
            }
            if case == "missing_endpoint" {
                record.worker_endpoint = None;
            }
            if matches!(case, "retarget" | "aba") {
                let mut replacement = config.clone();
                replacement.host = "replacement.example".into();
                worker.update_config(replacement).await;
                if case == "aba" {
                    worker.update_config(config.clone()).await;
                }
            }
            let mut ctx = make_test_context(pool, Arc::clone(&history));
            ctx.bypass_store = Some(Arc::new(tokio::sync::Mutex::new(
                rch_common::BypassRecordStore::with_path(directory.path().join("bypass.json")),
            )));
            let orch = CancellationOrchestrator::new(test_config(), test_events());
            for _ in 0..2 {
                orch.run_cleanup(&ctx, &mut record).await;
            }
            assert_eq!(record.state, CancellationState::Failed, "{case}");
            assert_eq!(record.slots_released, 0, "{case}");
            assert_eq!(worker.used_slots(), 3, "{case}");
            assert!(history.active_build(owner.id).is_some(), "{case}");
            assert!(history.active_build(other.id).is_some(), "{case}");
            assert!(!history.has_terminal_build(owner.id), "{case}");
            assert_eq!(
                worker.eligibility().await == crate::workers::EligibilityState::TemporaryBypass,
                case == "unknown",
                "{case}"
            );
            let persisted =
                rch_common::BypassRecordStore::load(directory.path().join("bypass.json"));
            assert_eq!(
                persisted.contains(config.id.as_str()),
                case == "unknown",
                "{case}"
            );
            if case == "unknown" {
                assert_eq!(
                    persisted
                        .get(config.id.as_str())
                        .unwrap()
                        .consecutive_failures,
                    1,
                    "a duplicate cleanup is the same unresolved incident"
                );
                assert!(!worker.reserve_slots(1).await);
                let mut retry = record.clone();
                retry.requested_at += Duration::from_millis(1);
                orch.run_cleanup(&ctx, &mut retry).await;
                assert_eq!(
                    rch_common::BypassRecordStore::load(directory.path().join("bypass.json"))
                        .get(config.id.as_str())
                        .unwrap()
                        .consecutive_failures,
                    1,
                    "retrying the same retained build is not a new health incident"
                );
                assert_eq!(worker.used_slots(), 3);
            } else if !matches!(case, "retarget" | "aba") {
                assert!(worker.reserve_slots(1).await, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn cancellation_incidents_survive_restart_and_interleaved_retries() {
        let directory = tempfile::tempdir().unwrap();
        let history_path = directory.path().join("history.jsonl");
        let bypass_path = directory.path().join("bypass.json");
        let pool = WorkerPool::new();
        let config = rch_common::WorkerConfig {
            id: WorkerId::new("retry-worker"),
            total_slots: 8,
            ..Default::default()
        };
        pool.add_worker(config.clone()).await;
        let worker = pool.get(&config.id).await.unwrap();
        let history = Arc::new(BuildHistory::new(100).with_persistence(history_path.clone()));
        let mut owners = Vec::new();
        for project in ["first-project", "second-project"] {
            let owner = history
                .try_start_active_build_with_waiter(
                    project.into(),
                    config.id.to_string(),
                    "cargo test".into(),
                    0,
                    None,
                    2,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            history
                .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                    build_id: owner.id,
                    worker_id: config.id.clone(),
                    hook_pid: None,
                    local_wrapper_id: None,
                    remote_pgid_file: Some(format!("/admitted/{}.pgid", owner.id)),
                    room_held: false,
                    phase: rch_common::BuildHeartbeatPhase::Execute,
                    detail: None,
                    progress_counter: Some(1),
                    progress_percent: None,
                })
                .unwrap();
            owners.push(history.active_build(owner.id).unwrap());
        }
        assert!(worker.reserve_slots(4).await);
        let mut ctx = make_test_context(pool, history);
        ctx.bypass_store = Some(Arc::new(tokio::sync::Mutex::new(
            rch_common::BypassRecordStore::with_path(&bypass_path),
        )));
        let mut orch = CancellationOrchestrator::new(test_config(), test_events());
        let first_attempt = Instant::now() - Duration::from_secs(1_000);
        let mut expected = None;

        // Retry the same build before and after another owner fails. Reload
        // the bypass journal and the orchestrator in between: no process-local
        // retry ID or recent incident alone is sufficient to keep this sequence
        // idempotent. Attempts 5 and 6 follow a restart that also reloads build
        // history. Restored owners keep their admission coordinates but not the
        // live endpoint incarnation, so their retries cannot accuse the worker
        // again; the persisted incidents must come through unchanged.
        for (attempt, owner_index) in [0, 0, 1, 0, 1, 0, 1].into_iter().enumerate() {
            if matches!(attempt, 1 | 5) {
                if attempt == 5 {
                    ctx.history =
                        Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
                }
                ctx.bypass_store = Some(Arc::new(tokio::sync::Mutex::new(
                    rch_common::BypassRecordStore::load(&bypass_path),
                )));
                orch = CancellationOrchestrator::new(test_config(), test_events());
            }
            let owner = ctx.history.active_build(owners[owner_index].id).unwrap();
            if attempt >= 5 {
                let restored = owner.worker_endpoint.as_ref().unwrap();
                assert!(worker.lock_current_endpoint(restored).await.is_none());
            }
            let mut record = test_record(CancellationState::Failed, 1, true);
            record.build_id = owner.id;
            record.worker_id.clone_from(&owner.worker_id);
            record.worker_endpoint = owner.worker_endpoint.clone();
            record.remote_pgid_file = owner.remote_pgid_file.clone();
            record.slots = owner.slots;
            record.slots_released = 0;
            record.requested_at = first_attempt + Duration::from_secs(30 * attempt as u64);
            orch.run_cleanup(&ctx, &mut record).await;

            let current = rch_common::BypassRecordStore::load(&bypass_path)
                .get(config.id.as_str())
                .cloned()
                .unwrap();
            if matches!(attempt, 0 | 2) {
                assert_eq!(
                    current.consecutive_failures,
                    if attempt == 0 { 1 } else { 2 }
                );
                expected = Some(current);
            } else {
                assert_eq!(
                    Some(current),
                    expected,
                    "a retry must preserve the recovery deadline, backoff and evidence"
                );
            }
            assert_eq!(record.state, CancellationState::Failed);
            assert_eq!(record.slots_released, 0);
            assert_eq!(worker.used_slots(), 4);
            assert!(!worker.reserve_slots(1).await);
            for owner in &owners {
                assert!(ctx.history.active_build(owner.id).is_some());
                assert!(!ctx.history.has_terminal_build(owner.id));
            }
        }

        // An operator may restore admission while cancellation still owns
        // these slots. Recreate the daemon's journals, then retry both owners
        // through cleanup: neither may undo the acknowledged enable.
        assert_eq!(
            crate::workers::handle_worker_enable(&ctx, &config.id)
                .await
                .status,
            "ok"
        );
        ctx.history = Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
        ctx.bypass_store = Some(Arc::new(tokio::sync::Mutex::new(
            rch_common::BypassRecordStore::load(&bypass_path),
        )));
        for owner in owners {
            let mut record = test_record(CancellationState::Failed, 1, true);
            record.build_id = owner.id;
            record.worker_id = owner.worker_id;
            record.worker_endpoint = owner.worker_endpoint;
            record.remote_pgid_file = owner.remote_pgid_file;
            record.slots = owner.slots;
            orch.run_cleanup(&ctx, &mut record).await;
            assert!(ctx.history.active_build(owner.id).is_some());
            assert!(!ctx.history.has_terminal_build(owner.id));
        }
        assert!(!rch_common::BypassRecordStore::load(&bypass_path).contains(config.id.as_str()));
        assert_eq!(worker.used_slots(), 4);
        assert!(worker.reserve_slots(1).await);
    }

    #[tokio::test]
    async fn test_cancellation_attempts_remote_kill_when_local_hook_exits_with_pgid_file() {
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        let mut record = CancellationRecord {
            build_id: 42,
            worker_id: "missing-worker".to_string(),
            worker_endpoint: None,
            state: CancellationState::Requested,
            reason: CancelReason::User,
            requested_at: Instant::now(),
            completed_at: None,
            escalation_count: 0,
            remote_kill_attempted: false,
            remote_kill_confirmed: false,
            remote_record_absent: false,
            cleanup_ok: true,
            slots: 1,
            slots_released: 0,
            hook_pid: 0,
            hook_process_identity: None,
            remote_pgid_file: None,
            wrapper_already_exited: false,
            abandoned_unlaunched: false,
        };

        orch.execute_cancellation(&mut record, false).await;

        assert_eq!(record.state, CancellationState::Failed);
        assert!(!record.cleanup_ok);
        assert!(record.remote_kill_attempted);
        assert_eq!(record.escalation_count, 1);
        assert_eq!(
            cancellation_decision_path(&record),
            vec!["requested", "term_sent", "remote_kill_sent", "failed"]
        );
        assert_eq!(cancellation_escalation_stage(&record), "remote_kill");
    }

    #[tokio::test]
    async fn test_cancellation_without_remote_work_preserves_term_only_fast_path() {
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        let mut record = CancellationRecord {
            build_id: 43,
            worker_id: "missing-worker".to_string(),
            worker_endpoint: None,
            state: CancellationState::Requested,
            reason: CancelReason::User,
            requested_at: Instant::now(),
            completed_at: None,
            escalation_count: 0,
            remote_kill_attempted: false,
            remote_kill_confirmed: false,
            remote_record_absent: false,
            cleanup_ok: true,
            slots: 0,
            slots_released: 0,
            hook_pid: 0,
            hook_process_identity: None,
            remote_pgid_file: None,
            wrapper_already_exited: false,
            abandoned_unlaunched: false,
        };

        orch.execute_cancellation(&mut record, false).await;

        assert_eq!(record.state, CancellationState::Completed);
        assert!(!record.remote_kill_attempted);
        assert_eq!(record.escalation_count, 0);
        assert_eq!(
            cancellation_decision_path(&record),
            vec!["requested", "term_sent", "completed"]
        );
        assert_eq!(cancellation_escalation_stage(&record), "term");
    }

    #[test]
    fn test_cancellation_operation_id_format() {
        assert_eq!(cancellation_operation_id(4242), "cancel-4242");
    }

    #[test]
    fn cancellation_safety_requires_both_termination_results() {
        for local in [false, true] {
            for remote in [false, true] {
                assert_eq!(
                    cancellation_terminal_state(local, remote),
                    if local && remote {
                        CancellationState::Completed
                    } else {
                        CancellationState::Failed
                    }
                );
            }
        }
    }

    #[tokio::test]
    async fn cancellation_safety_remote_failure_is_retryable_in_graceful_and_force_modes() {
        for force in [false, true] {
            let history = Arc::new(BuildHistory::new(100));
            let active = history.start_active_build(
                "unconfirmed".to_owned(),
                "missing-worker".to_owned(),
                "cargo test".to_owned(),
                0,
                1,
                rch_common::BuildLocation::Remote,
            );
            let ctx = make_test_context(WorkerPool::new(), history.clone());
            let orch = CancellationOrchestrator::new(test_config(), test_events());
            for _ in 0..2 {
                let response = orch
                    .cancel_build(&ctx, active.id, CancelReason::User, force)
                    .await;
                assert_eq!(response.status, "failed");
                assert_eq!(response.slots_released, 0);
                assert!(history.active_build(active.id).is_some());
                assert!(history.recent(10).is_empty());
                assert!(orch.active_cancellations().await.is_empty());
            }
            assert!(orch.cancellation_debt("missing-worker").await > 0.0);
        }
    }

    #[tokio::test]
    async fn cancellation_safety_deadline_preserves_real_reservations_and_exactly_once_cleanup() {
        let pool = WorkerPool::new();
        let config = rch_common::WorkerConfig::default();
        let id = config.id.clone();
        pool.add_worker(config).await;
        let worker = pool.get(&id).await.unwrap();
        assert!(worker.reserve_slots(3).await);
        let history = Arc::new(BuildHistory::new(100));
        let active = history.start_active_build(
            "reserved".to_owned(),
            id.to_string(),
            "cargo test".to_owned(),
            0,
            1,
            rch_common::BuildLocation::Remote,
        );
        let ctx = make_test_context(pool, history.clone());
        let orch = CancellationOrchestrator::new(
            CancellationConfig {
                cleanup_timeout: Duration::ZERO,
                ..test_config()
            },
            test_events(),
        );
        for force in [false, true] {
            let response = orch
                .cancel_build(&ctx, active.id, CancelReason::Timeout, force)
                .await;
            assert_eq!(response.status, "failed");
            assert_eq!(response.slots_released, 0);
            assert_eq!(worker.used_slots(), 3);
            assert!(!worker.reserve_slots(2).await);
            assert!(history.active_build(active.id).is_some());
            assert!(history.recent(10).is_empty());
        }

        // A later confirmed attempt may finalize once, without freeing the two
        // reservations belonging to other work or double-releasing on a race.
        let mut confirmed = test_record(CancellationState::Completed, 1, true);
        confirmed.build_id = active.id;
        confirmed.worker_id = id.to_string();
        confirmed.slots_released = 0;
        orch.run_cleanup(&ctx, &mut confirmed).await;
        assert_eq!(confirmed.slots_released, 1);
        assert_eq!(worker.used_slots(), 2);
        assert!(history.active_build(active.id).is_none());
        assert_eq!(history.recent(10).len(), 1);
        orch.run_cleanup(&ctx, &mut confirmed).await;
        assert_eq!(worker.used_slots(), 2);
        assert_eq!(history.recent(10).len(), 1);
    }

    #[tokio::test]
    async fn legacy_cancellation_never_uses_replacement_config_even_when_forced() {
        let pool = WorkerPool::new();
        let config = rch_common::WorkerConfig::default();
        let id = config.id.clone();
        pool.add_worker(config).await;
        let worker = pool.get(&id).await.unwrap();
        let orch = CancellationOrchestrator::new(
            CancellationConfig {
                cleanup_timeout: Duration::from_millis(40),
                remote_kill_timeout: Duration::from_secs(60),
                ..test_config()
            },
            test_events(),
        );
        for force in [false, true] {
            // The legacy build has no admitted endpoint. Even a current pool
            // entry cannot supply that missing historical identity.
            let lock = worker.config.write().await;
            let mut record = test_record(CancellationState::Requested, 0, false);
            record.worker_id = id.to_string();
            record.hook_pid = 0;
            record.slots_released = 0;
            tokio::time::timeout(
                Duration::from_secs(1),
                orch.execute_cancellation(&mut record, force),
            )
            .await
            .expect("unknown endpoint must not consult a locked replacement");
            assert_eq!(record.state, CancellationState::Failed);
            assert!(!record.cleanup_ok);
            assert!(record.remote_kill_attempted);
            drop(lock);
        }
    }

    #[tokio::test]
    async fn cancellation_safety_bulk_response_excludes_unconfirmed_builds() {
        let history = Arc::new(BuildHistory::new(100));
        let completed = history.start_active_build(
            "no-remote-work".to_owned(),
            "missing".to_owned(),
            "cargo check".to_owned(),
            0,
            0,
            rch_common::BuildLocation::Remote,
        );
        let retained = history.start_active_build(
            "remote-work".to_owned(),
            "missing".to_owned(),
            "cargo test".to_owned(),
            0,
            1,
            rch_common::BuildLocation::Remote,
        );
        let ctx = make_test_context(WorkerPool::new(), history.clone());
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        let response = orch.cancel_all_builds(&ctx, false).await;
        assert_eq!(response.status, "partial");
        assert_eq!(response.cancelled_count, 1);
        assert_eq!(response.cancelled.len(), 1);
        assert_eq!(response.cancelled[0].build_id, completed.id);
        assert!(history.active_build(retained.id).is_some());
        let retry = orch.cancel_all_builds(&ctx, true).await;
        assert_eq!(retry.status, "failed");
        assert_eq!(retry.cancelled_count, 0);
        assert!(retry.cancelled.is_empty());
        assert!(history.active_build(retained.id).is_some());
    }

    #[tokio::test]
    async fn cancellation_safety_escalation_limit_does_not_fake_success() {
        let orch = CancellationOrchestrator::new(
            CancellationConfig {
                max_escalations: 0,
                ..test_config()
            },
            test_events(),
        );
        let mut record = test_record(CancellationState::Requested, 0, false);
        record.hook_pid = 0;
        record.slots_released = 0;
        orch.execute_cancellation(&mut record, false).await;
        assert_eq!(record.state, CancellationState::Failed);
        assert_eq!(record.escalation_count, 0);
        assert!(!record.remote_kill_attempted);
    }

    #[tokio::test]
    async fn cancellation_safety_local_signal_and_exit_probe_use_only_an_owned_child() {
        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        assert!(!send_signal_to_process(0, false));
        assert!(!send_signal_to_process(1, true));
        assert!(!send_signal_to_process(u32::MAX, true));
        assert!(!is_process_alive(0));
        assert!(!is_process_alive(u32::MAX));
        assert!(is_process_alive(std::process::id()));
        let mut child = ChildGuard(
            std::process::Command::new("/bin/sleep")
                .arg("60")
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id();
        assert!(is_process_alive(pid));
        assert!(!wait_for_process_exit(pid, Duration::ZERO).await);
        assert!(send_signal_to_process(pid, false));
        child.0.wait().unwrap();
        assert!(wait_for_process_exit(pid, Duration::from_secs(1)).await);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wrapper_identity_distinguishes_exit_from_unknown_and_pidfd_never_adopts_reuse() {
        struct OwnedChild(std::process::Child);
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = OwnedChild(
            std::process::Command::new("/bin/sleep")
                .arg("60")
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id();
        let identity = crate::history::process_identity(pid).unwrap();
        assert_eq!(
            wrapper_process_state(pid, Some(&identity)),
            WrapperProcessState::Running
        );
        for unknown in [None, Some(""), Some("unparseable:identity")] {
            assert_eq!(
                wrapper_process_state(pid, unknown),
                WrapperProcessState::Unverified
            );
        }
        for invalid in [1, u32::MAX] {
            assert_eq!(
                wrapper_process_state(invalid, Some(&identity)),
                WrapperProcessState::Unverified
            );
        }
        let (boot, ticks) = identity.rsplit_once(':').unwrap();
        let previous = format!("{boot}:{}", ticks.parse::<u64>().unwrap() + 1);
        let mut record = test_record(CancellationState::Requested, 0, false);
        record.hook_pid = pid;
        record.hook_process_identity = Some(previous);
        let owner = CancellationOrchestrator::new(test_config(), test_events());
        assert_eq!(
            wrapper_process_state(pid, record.hook_process_identity.as_deref()),
            WrapperProcessState::Exited,
            "modelled prior incarnation is gone, but the current occupant is alive"
        );
        assert!(CancellationOrchestrator::verified_hook_handle(&record).is_none());
        assert!(
            owner
                .send_verified_signal(&record, true, TokioInstant::now() + Duration::from_secs(1))
                .await
        );
        assert!(
            wait_for_wrapper_exit(
                &record,
                Duration::ZERO,
                TokioInstant::now() + Duration::from_secs(1),
            )
            .await
        );
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "reused PID was signalled"
        );

        record.hook_process_identity = Some(identity);
        assert!(
            !wait_for_wrapper_exit(
                &record,
                Duration::ZERO,
                TokioInstant::now() + Duration::from_secs(1),
            )
            .await
        );
        let handle = CancellationOrchestrator::verified_hook_handle(&record).unwrap();
        assert!(
            owner
                .send_verified_signal(&record, false, TokioInstant::now() + Duration::from_secs(1))
                .await
        );
        child.0.wait().unwrap();
        assert!(
            wait_for_wrapper_exit(
                &record,
                Duration::from_secs(1),
                TokioInstant::now() + Duration::from_secs(2),
            )
            .await
        );
        // The retained kernel handle refers to the exited process even if its
        // numeric PID is reused later; it cannot signal a replacement owner.
        assert_eq!(
            rustix::process::pidfd_send_signal(&handle, rustix::process::Signal::KILL),
            Err(rustix::io::Errno::SRCH)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn recovered_wrapper_exit_reconciles_real_remote_group_once() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;

        const CHILD_ROOT: &str = "RCH_RECOVERED_CANCEL_TEST_ROOT";
        struct OwnedChild(std::process::Child);
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        struct OwnedGroup(std::process::Child);
        impl Drop for OwnedGroup {
            fn drop(&mut self) {
                // Keep the leader unreaped until cleanup, preventing reuse of
                // this test-owned group ID before the final group signal.
                let _ = nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(i32::try_from(self.0.id()).unwrap()),
                    nix::sys::signal::Signal::SIGKILL,
                );
                let _ = self.0.wait();
            }
        }
        if let Some(root) = std::env::var_os(CHILD_ROOT).map(std::path::PathBuf::from) {
            for (scenario, force, model_reuse) in [("exited", false, false), ("reused", true, true)]
            {
                let case = root.join(scenario);
                std::fs::create_dir(&case).unwrap();
                let history_path = case.join("history.jsonl");
                let identity_path = case.join("remote.pgid");
                let counter_path = case.join("executions");
                let child_path = case.join("remote-child.pid");
                let mut wrapper = OwnedChild(
                    std::process::Command::new("/bin/sleep")
                        .arg("60")
                        .spawn()
                        .unwrap(),
                );
                let wrapper_pid = wrapper.0.id();
                let unrelated = OwnedGroup(
                    std::process::Command::new("/bin/sleep")
                        .arg("60")
                        .process_group(0)
                        .spawn()
                        .unwrap(),
                );
                let remote = OwnedGroup(
                    std::process::Command::new("/bin/sh")
                        .args([
                            "-c",
                            "printf 'run\\n' >> \"$1\"; trap '' TERM; sleep 60 & printf '%s\\n' \"$!\" > \"$2\"; wait",
                            "recovery-workload",
                        ])
                        .arg(&counter_path)
                        .arg(&child_path)
                        .process_group(0)
                        .spawn()
                        .unwrap(),
                );
                let remote_child: u32 = tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        if let Ok(text) = std::fs::read_to_string(&child_path)
                            && let Ok(pid) = text.trim().parse()
                        {
                            break pid;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap();
                let config = rch_common::WorkerConfig::default();
                let worker_id = config.id.clone();
                let admitted_worker = crate::workers::WorkerState::new(config.clone());
                let history = BuildHistory::new(100).with_persistence(history_path.clone());
                let wrapper_id = format!("recovery-{scenario}");
                let target = history
                    .try_start_active_build_with_waiter(
                        "recover-target".into(),
                        worker_id.to_string(),
                        "cargo test".into(),
                        wrapper_pid,
                        Some(wrapper_id.clone()),
                        1,
                        rch_common::BuildLocation::Remote,
                        None,
                        crate::disk_pressure::DiskHeadroomAdmission::default(),
                        Some(admitted_worker.endpoint_snapshot().await),
                    )
                    .unwrap()
                    .unwrap();
                let other = history.start_active_build_with_wrapper(
                    "unrelated-target".into(),
                    worker_id.to_string(),
                    "cargo check".into(),
                    unrelated.0.id(),
                    Some("unrelated-wrapper".into()),
                    2,
                    rch_common::BuildLocation::Remote,
                );
                history
                    .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                        build_id: target.id,
                        worker_id: worker_id.clone(),
                        hook_pid: Some(wrapper_pid),
                        local_wrapper_id: Some(wrapper_id.clone()),
                        remote_pgid_file: Some(identity_path.to_string_lossy().into_owned()),
                        room_held: false,
                        phase: rch_common::BuildHeartbeatPhase::Execute,
                        detail: None,
                        progress_counter: None,
                        progress_percent: None,
                    })
                    .unwrap();
                wrapper.0.kill().unwrap();
                wrapper.0.wait().unwrap();
                drop(history);
                if model_reuse {
                    // Model PID reuse in the durable prior-daemon record while
                    // keeping a real unrelated process alive as the sentinel.
                    let path = history_path.with_extension("ownership.json");
                    let mut journal: serde_json::Value =
                        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                    let state = journal["active"]
                        .as_array_mut()
                        .unwrap()
                        .iter_mut()
                        .find(|state| state["id"].as_u64() == Some(target.id))
                        .unwrap();
                    let actual = crate::history::process_identity(unrelated.0.id()).unwrap();
                    let (boot, ticks) = actual.rsplit_once(':').unwrap();
                    state["hook_pid"] = serde_json::json!(unrelated.0.id());
                    state["hook_process_identity"] =
                        serde_json::json!(format!("{boot}:{}", ticks.parse::<u64>().unwrap() + 1));
                    std::fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
                }
                let history = Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
                assert!(history.active_build(target.id).unwrap().recovered);
                let pool = WorkerPool::new();
                pool.add_worker(config).await;
                let worker = pool.get(&worker_id).await.unwrap();
                for active in history.active_builds() {
                    worker.restore_slots(active.slots).unwrap();
                }
                assert_eq!(worker.used_slots(), 3);
                let ctx = make_test_context(pool, history.clone());
                let owner = CancellationOrchestrator::new(
                    CancellationConfig {
                        remote_kill_timeout: Duration::from_secs(5),
                        cleanup_timeout: Duration::from_secs(10),
                        ..test_config()
                    },
                    test_events(),
                );
                let observed = crate::history::process_identity(remote.0.id()).unwrap();
                let (boot, ticks) = observed.rsplit_once(':').unwrap();
                let valid = format!(
                    "RCH_REMOTE_PROCESS_V1:{}:{boot}:{}:{ticks}\n",
                    target.id,
                    remote.0.id()
                );
                std::fs::write(&identity_path, &valid).unwrap();
                for failure in ["unavailable", "wrong-build"] {
                    std::fs::write(root.join("transport"), failure).unwrap();
                    if failure == "wrong-build" {
                        std::fs::write(
                            &identity_path,
                            format!(
                                "RCH_REMOTE_PROCESS_V1:{}:{boot}:{}:{ticks}\n",
                                target.id + 1,
                                remote.0.id()
                            ),
                        )
                        .unwrap();
                    }
                    let response = owner
                        .cancel_build(&ctx, target.id, CancelReason::User, force)
                        .await;
                    assert_eq!(response.status, "failed", "{scenario}/{failure}");
                    assert_eq!(response.slots_released, 0);
                    assert_eq!(worker.used_slots(), 3);
                    assert!(history.active_build(target.id).is_some());
                    assert!(is_process_alive(remote.0.id()));
                    assert!(is_process_alive(unrelated.0.id()));
                }
                std::fs::write(root.join("transport"), "connected").unwrap();
                std::fs::write(&identity_path, valid).unwrap();
                let config_lock = worker.config.write().await;
                let task_owner = owner.clone();
                let task_context = ctx.clone();
                let completion = tokio::spawn(async move {
                    task_owner
                        .cancel_build(&task_context, target.id, CancelReason::User, force)
                        .await
                });
                wait_for_cancellation_attempts(&owner, 1).await;
                let duplicate = owner
                    .cancel_build(&ctx, target.id, CancelReason::User, force)
                    .await;
                assert_eq!(duplicate.status, "cancelling");
                assert_eq!(duplicate.slots_released, 0);
                drop(config_lock);
                let completed = completion.await.unwrap();
                assert_eq!(completed.status, "cancelled", "{completed:?}");
                assert_eq!(completed.slots_released, 1);
                assert_eq!(worker.used_slots(), 2);
                assert!(!is_process_alive(remote.0.id()));
                assert!(!is_process_alive(remote_child));
                assert!(is_process_alive(unrelated.0.id()));
                assert!(history.active_build(other.id).is_some());
                assert!(history.active_build(target.id).is_none());
                assert_eq!(
                    history
                        .terminal_build(target.id, &wrapper_id)
                        .unwrap()
                        .exit_code,
                    130
                );
                assert_eq!(std::fs::read_to_string(&counter_path).unwrap(), "run\n");
                let duplicate = owner
                    .cancel_build(&ctx, target.id, CancelReason::User, force)
                    .await;
                assert_eq!(duplicate.slots_released, 0);
                assert_eq!(worker.used_slots(), 2);
                let reopened = BuildHistory::load_from_file(&history_path, 100).unwrap();
                assert!(reopened.active_build(target.id).is_none());
                assert!(reopened.active_build(other.id).is_some());
                assert!(reopened.terminal_build(target.id, &wrapper_id).is_some());
            }
            std::fs::write(root.join("completed"), "ok").unwrap();
            return;
        }
        // Only SSH transport is replaced. Its payload is the exact production
        // identity/termination protocol operating on real controlled groups.
        let root = tempfile::tempdir().unwrap().keep();
        let ssh = root.join("ssh");
        std::fs::write(
            &ssh,
            r#"#!/bin/sh
if [ "$1" = -G ]; then
    printf 'hostname none\nforkafterauthentication no\n'
    exit 0
fi
mode=$(/bin/cat "$RCH_RECOVERED_CANCEL_TEST_ROOT/transport") || exit 99
[ "$mode" != unavailable ] || exit 255
for argument do payload=$argument; done
exec /bin/sh -c "$payload"
"#,
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let output = tokio::time::timeout(
            Duration::from_secs(40),
            tokio::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cancellation::tests::recovered_wrapper_exit_reconciles_real_remote_group_once",
                    "--nocapture",
                ])
                .env(CHILD_ROOT, &root)
                .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
                // The substitute SSH runs the cancellation payload, which
                // locates rch-wkr itself; without this it falls back to the
                // host's installed (previous-release) worker.
                .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            output.status.success(),
            "isolated recovery failed: {output:?}"
        );
        assert!(root.join("completed").is_file());
    }

    #[test]
    fn remote_cancel_receipt_requires_success_and_one_complete_matching_record() {
        use std::os::unix::process::ExitStatusExt;

        for (code, stdout, expected) in [
            (0, "RCH_REMOTE_CANCELLED_V1:42\n", true),
            (0, "", false),
            (0, "RCH_REMOTE_CANCELLED_V1:42", false),
            (0, "RCH_REMOTE_CANCELLED_V1:41\n", false),
            (
                0,
                "RCH_REMOTE_CANCELLED_V1:42\nRCH_REMOTE_CANCELLED_V1:42\n",
                false,
            ),
            (255, "RCH_REMOTE_CANCELLED_V1:42\n", false),
        ] {
            let output = std::process::Output {
                status: std::process::ExitStatus::from_raw(code << 8),
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
            };
            assert_eq!(
                remote_kill_confirmed(&output, 42),
                expected,
                "{code}: {stdout:?}"
            );
        }
    }

    /// The bounded census runs `ps` in its own shell under a timeout
    /// (14aea498), so a `ps()` function never reaches it. Install the fake as
    /// an executable on PATH, written by the fixture shell itself so this
    /// test process never holds its write descriptor (bd-p7auy). `$OBS` is
    /// the fixture shell, which the census requires to see as its observer.
    fn fake_ps_on_path(dir: &std::path::Path, body: &str) -> String {
        let bin = dir.join("fake-ps-bin");
        let bin = shell_escape::escape(bin.to_str().unwrap().into()).into_owned();
        format!(
            "mkdir -p {bin} && cat > {bin}/ps.tmp <<'RCH_FAKE_PS'\n#!/bin/sh\n{body}\nRCH_FAKE_PS\n\
             chmod 700 {bin}/ps.tmp && mv -f {bin}/ps.tmp {bin}/ps || exit 99\n\
             OBS=$$; PATH={bin}:$PATH; export OBS PATH\n"
        )
    }

    async fn remote_cancel_probe_fixture(
        path: &std::path::Path,
        prefix: &str,
    ) -> std::process::Output {
        tokio::time::timeout(
            Duration::from_secs(5),
            // The observer needs its own valid group, including in test
            // runners whose initial process group is the reserved ID 1.
            tokio::process::Command::new("/bin/sh")
                .process_group(0)
                .arg("-c")
                .arg(format!(
                    "{}\n{prefix}\n{REMOTE_CANCELLATION_SCRIPT}",
                    rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
                ))
                .arg("rch-cancel-fixture")
                .arg(path)
                .arg("42")
                .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("remote cancellation probe exceeded its test deadline")
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    struct RemoteCancelOwnedGroup(std::process::Child);

    #[cfg(target_os = "linux")]
    impl Drop for RemoteCancelOwnedGroup {
        fn drop(&mut self) {
            // Keep the leader unreaped until here, so its PID cannot be
            // reused by another group before this owned cleanup.
            let pid = i32::try_from(self.0.id()).unwrap();
            let _ = nix::sys::signal::killpg(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGKILL,
            );
            let _ = self.0.wait();
        }
    }

    #[cfg(target_os = "linux")]
    fn remote_cancel_record(build_id: u64, pgid: u32) -> String {
        let identity = crate::history::process_identity(pgid).unwrap();
        let (boot, start) = identity.rsplit_once(':').unwrap();
        format!("RCH_REMOTE_PROCESS_V1:{build_id}:{boot}:{pgid}:{start}\n")
    }

    #[tokio::test]
    async fn remote_cancel_rejects_unsafe_and_missing_identity_without_signalling() {
        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("group with 'quote $dollar;`backtick`.pgid");
        // The spy cannot send a real signal even if validation regresses.
        let spy = "kill() { printf SIGNALLED; return 0; }; sleep() { :; };";
        for value in [
            "",
            "0",
            "1",
            "-1",
            "-42",
            "00",
            "012",
            "2 3",
            "2\n3",
            "2147483648",
            "999999999999999999999",
            "$(false)",
        ] {
            std::fs::write(&path, value).unwrap();
            let output = remote_cancel_probe_fixture(&path, spy).await;
            assert_eq!(output.status.code(), Some(42), "{value:?}");
            assert!(
                output.stdout.is_empty(),
                "invalid ID reached a signal: {value:?}"
            );
        }
        let link = root.join("link.pgid");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        for invalid in [root.join("missing.pgid"), root.clone(), link] {
            let output = remote_cancel_probe_fixture(&invalid, spy).await;
            assert_eq!(output.status.code(), Some(42));
            assert!(!remote_kill_confirmed(&output, 42));
            // Only a truly missing record is reported as absent; a directory
            // or a symlink in its place is an unreadable record, not absence.
            let missing = invalid.ends_with("missing.pgid");
            assert_eq!(remote_record_absent(&output, 42), missing, "{invalid:?}");
            if !missing {
                assert!(output.stdout.is_empty());
            }
        }
        let script = build_remote_kill_script(None, 42);
        assert!(
            !script.contains("pkill"),
            "missing identity must not select processes by text"
        );
        let output = tokio::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(!remote_kill_confirmed(&output, 42));
    }

    #[tokio::test]
    async fn remote_cancel_observation_errors_and_survivors_never_confirm_success() {
        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("group.pgid");
        std::fs::write(&path, "123\n").unwrap();
        // Execute the production shell source with OS failures and time injected.
        // Advance time only during sleep: the last completed census must remain
        // valid until the next loop guard, preserving live versus unknown.
        const CLOCK: &str = r#"
rch_cancel_test_clock=100
rch_observation_clock() { rch_observation_now=$rch_cancel_test_clock; }
sleep() { rch_cancel_test_clock=$((rch_cancel_test_clock + 1500)); }
"#;
        // All kill calls are inert; the production elapsed deadline still stops
        // settlement, without spending thirty real seconds in the fixture.
        // This legacy record proves no identity, so an unknown census refuses with
        // 43 (87695314): unknown grants neither stop authority nor proof of death.
        // The identified case below keeps the 44 observation fault covered.
        // An empty group is confirmed only after a second census of its
        // session, pid, sid, state, nlwp (117d6dd6): a live process there,
        // or an unreadable session census, vetoes success.
        const OBSERVER_SESSION: &str = "printf '%s 99 S 1\\n' \"$OBS\"";
        for (probe, session, expected) in [
            ("exit 1", OBSERVER_SESSION, 43),
            (":", OBSERVER_SESSION, 43),
            ("printf 'not a process table\\n'", OBSERVER_SESSION, 43),
            // The thread census is pid, lwp, pgid, stat, nlwp (be002dc0).
            ("printf '10 10 10 S 1\\n'", OBSERVER_SESSION, 43),
            (
                "printf '%s %s 123 S 1\\n' \"$OBS\" \"$OBS\"",
                OBSERVER_SESSION,
                43,
            ),
            (
                "printf '%s %s 99 S 1\\n100 100 123 R 1\\n' \"$OBS\" \"$OBS\"",
                OBSERVER_SESSION,
                43,
            ),
            (
                "printf '%s %s 99 S 1\\n100 100 123 Z 1\\n101 101 123 S 1\\n' \"$OBS\" \"$OBS\"",
                OBSERVER_SESSION,
                43,
            ),
            (
                "printf '%s %s 99 S 1\\n100 100 123 Z 1\\n' \"$OBS\" \"$OBS\"",
                "printf '%s 99 S 1\\n100 123 Z 1\\n' \"$OBS\"",
                0,
            ),
            (
                "printf '%s %s 99 S 1\\n' \"$OBS\" \"$OBS\"",
                OBSERVER_SESSION,
                0,
            ),
            // The group is empty, but its session still runs a process that
            // left the group: never success, and no identity to signal it.
            (
                "printf '%s %s 99 S 1\\n100 100 123 Z 1\\n' \"$OBS\" \"$OBS\"",
                "printf '%s 99 S 1\\n100 123 Z 1\\n101 123 S 1\\n' \"$OBS\"",
                43,
            ),
            (
                "printf '%s %s 99 S 1\\n' \"$OBS\" \"$OBS\"",
                "printf 'not a session table\\n'",
                43,
            ),
        ] {
            let fake_ps = format!("case \"$*\" in\n*sid=*) {session};;\n*) {probe};;\nesac");
            let prefix = format!(
                "{CLOCK}\nkill() {{ return 0; }};\n{}",
                fake_ps_on_path(&root, &fake_ps)
            );
            let output = remote_cancel_probe_fixture(&path, &prefix).await;
            #[cfg(target_os = "linux")]
            {
                assert_eq!(
                    output.status.code(),
                    Some(expected),
                    "{fake_ps}: {output:?}"
                );
                assert_eq!(remote_kill_confirmed(&output, 42), expected == 0);
            }
            // The protocol reads its record with GNU `stat -c` and procfs, so
            // elsewhere it stops before observing and must never confirm.
            #[cfg(not(target_os = "linux"))]
            {
                let _ = expected;
                assert!(!remote_kill_confirmed(&output, 42), "{fake_ps}: {output:?}");
            }
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;

            let group = RemoteCancelOwnedGroup(
                std::process::Command::new("/bin/sleep")
                    .arg("60")
                    .process_group(0)
                    .spawn()
                    .unwrap(),
            );
            let pgid = group.0.id();
            std::fs::write(&path, remote_cancel_record(42, pgid)).unwrap();
            // The leader has real matching boot/start evidence. Only OS
            // signals and observations are injected: the reported survivor
            // must keep cancellation unconfirmed after bounded escalation.
            let prefix = format!(
                "{CLOCK}\nkill() {{ return 0; }};\n{}",
                fake_ps_on_path(
                    &root,
                    &format!(
                        "printf '%s %s 1 S 1\\n{pgid} {pgid} {pgid} S 1\\n' \"$OBS\" \"$OBS\""
                    )
                )
            );
            let output = remote_cancel_probe_fixture(&path, &prefix).await;
            assert_eq!(output.status.code(), Some(45), "{output:?}");
            assert!(!remote_kill_confirmed(&output, 42));
            assert!(is_process_alive(pgid));

            // With identity established, a failed census stays an observation
            // fault rather than the authority refusal the legacy record gets.
            let prefix = format!(
                "{CLOCK}\nkill() {{ return 0; }};\n{}",
                fake_ps_on_path(&root, "exit 1")
            );
            let output = remote_cancel_probe_fixture(&path, &prefix).await;
            assert_eq!(output.status.code(), Some(44), "{output:?}");
            assert!(!remote_kill_confirmed(&output, 42));
            assert!(is_process_alive(pgid));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn remote_cancel_rejects_stale_identity_without_signalling_owned_sentinel() {
        use std::os::unix::process::CommandExt;

        let sentinel = RemoteCancelOwnedGroup(
            std::process::Command::new("/bin/sleep")
                .arg("60")
                .process_group(0)
                .spawn()
                .unwrap(),
        );
        let pgid = sentinel.0.id();
        let identity = crate::history::process_identity(pgid).unwrap();
        let (boot, start) = identity.rsplit_once(':').unwrap();
        let other_boot = if boot == "00000000-0000-0000-0000-000000000000" {
            "11111111-1111-1111-1111-111111111111"
        } else {
            "00000000-0000-0000-0000-000000000000"
        };
        let prior_start = start.parse::<u64>().unwrap().checked_add(1).unwrap();
        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("identity.pgid");
        // Since 812d6a97 a record from another boot is judged by boot evidence
        // before any live check: the zero UUID is not valid evidence (44,
        // unavailable). A valid prior boot settles as gone; remote_reboot_recovery.py
        // covers that. Either way the reused occupant is never signalled.
        for (case, record, expected) in [
            ("wrong-build", remote_cancel_record(41, pgid), 43),
            (
                "wrong-boot",
                format!("RCH_REMOTE_PROCESS_V1:42:{other_boot}:{pgid}:{start}\n"),
                44,
            ),
            (
                // Model a reused leader PID with a different recorded start;
                // the current PID occupant is a real controlled sentinel.
                "reused-leader-start",
                format!("RCH_REMOTE_PROCESS_V1:42:{boot}:{pgid}:{prior_start}\n"),
                43,
            ),
            ("legacy-live-group", format!("{pgid}\n"), 43),
        ] {
            std::fs::write(&path, &record).unwrap();
            let output = remote_cancel_probe_fixture(&path, "").await;
            assert_eq!(output.status.code(), Some(expected), "{case}: {output:?}");
            assert!(
                output.stdout.is_empty(),
                "{case}: false cancellation receipt"
            );
            assert!(
                is_process_alive(pgid),
                "{case}: signalled unrelated occupant"
            );
            assert_eq!(
                crate::history::process_identity(pgid).as_deref(),
                Some(identity.as_str())
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), record);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn remote_cancel_retains_live_orphan_when_recorded_leader_cannot_be_verified() {
        use std::os::unix::process::CommandExt;

        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("orphan.pgid");
        let child_pid_path = root.join("orphan-child.pid");
        let script = format!(
            "{}\nrch_remote_record \"$1\" 42 || exit 99\n\
             sleep 60 &\n\
             printf '%s\\n' \"$!\" > \"$2\"\n\
             exit 0\n",
            rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
        );
        let group = RemoteCancelOwnedGroup(
            std::process::Command::new("/bin/sh")
                .args(["-c", &script, "rch-orphan-fixture"])
                .arg(&path)
                .arg(&child_pid_path)
                .process_group(0)
                .spawn()
                .unwrap(),
        );
        let child_pid: u32 = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(text) = std::fs::read_to_string(&child_pid_path)
                    && let Ok(pid) = text.trim().parse::<u32>()
                    && !is_process_alive(group.0.id())
                {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let record = std::fs::read_to_string(&path).unwrap();
        assert!(record.starts_with("RCH_REMOTE_PROCESS_V1:42:"));
        assert!(is_process_alive(child_pid));
        for _ in 0..2 {
            let output = remote_cancel_probe_fixture(&path, "").await;
            assert_eq!(output.status.code(), Some(43), "{output:?}");
            assert!(output.stdout.is_empty());
            assert!(
                is_process_alive(child_pid),
                "unverified orphan was signalled"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), record);
        }
    }

    // Exercise the actual daemon script and receipt parser, including the V2
    // systemd lookup after a real leader exits. An unwritable TMPDIR alone
    // cannot detect shells which fall back to /tmp for a large here-document.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires systemd user scopes, private tmpfs and a matching RCH_WKR_BIN"]
    fn remote_cancel_on_full_tmpfs() {
        use std::os::unix::fs::MetadataExt as _;

        const RECORD: &str = "/tmp/rch-full/42.pgid";
        let launch = format!(
            "{}\nrch_remote_record \"$1\" 42 || exit $?",
            rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
        );
        let output = std::process::Command::new("systemd-run")
            .args([
                "--user",
                "--wait",
                "--pipe",
                "--collect",
                "--quiet",
                "--expand-environment=no",
                "--property=RuntimeMaxSec=90",
                "--property=TemporaryFileSystem=/tmp:size=2M,mode=1777,nosuid,nodev",
                "--",
                "/bin/sh",
                "-ec",
                r#"
export LC_ALL=C TMPDIR=/tmp HOME=/tmp/rch-full RCH_WKR_BIN="$1"
stage=isolation
trap 'rc=$?; if test "$rc" != 0; then echo "failed at $stage ($rc)" >&2; fi' EXIT
test "$(stat -c %d /tmp)" != "$2"
test "$(stat -fc %T /tmp)" = tmpfs
test "$(df -k --output=size /tmp | tail -1 | tr -d ' ')" = 2048
stage=admission
umask 077
mkdir -p "$HOME/.config/rch"
printf 'version=1\nsystemd_slice=app.slice\n' > "$HOME/.config/rch/worker-execution.conf"
"$RCH_WKR_BIN" setsid -- /bin/sh -c "$3" rch-test "$4"
grep -q '^RCH_REMOTE_PROCESS_V2:42:' "$4"
before=$(cksum "$4")
stage=fill
# Exhaust the record directory and the shell's fallback scratch together.
if failure=$(dd if=/dev/zero of="$HOME/filler" bs=65536 count=33 2>&1); then exit 20; fi
case "$failure" in *"No space left on device"*) ;; *) echo "$failure" >&2; exit 21;; esac
test "$(stat -fc %a /tmp)" = 0
stage=wrong-build
wrong=0
/bin/sh -c "$5" || wrong=$?
test "$wrong" = 43
stage=confirmation
/bin/sh -c "$6"
stage=retention
test "$(cksum "$4")" = "$before"
test "$(stat -fc %a /tmp)" = 0
"#,
                "rch-full-tmpfs",
            ])
            .arg(rch_common::testing::worker_binary())
            .arg(std::fs::metadata("/tmp").unwrap().dev().to_string())
            .arg(launch)
            .arg(RECORD)
            .arg(build_remote_kill_script(Some(RECORD), 43))
            .arg(build_remote_kill_script(Some(RECORD), 42))
            .output()
            .expect("start isolated systemd worker");
        assert!(remote_kill_confirmed(&output, 42), "{output:?}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn remote_cancel_real_process_group_is_verified_and_retryable() {
        use std::os::unix::process::CommandExt;

        let root = tempfile::tempdir().unwrap().keep();
        let child_pid_path = root.join("child.pid");
        let group = RemoteCancelOwnedGroup(
            std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    "trap '' TERM; sleep 60 & printf '%s\\n' \"$!\" > \"$1\"; wait",
                    "rch-group",
                ])
                .arg(&child_pid_path)
                .process_group(0)
                .spawn()
                .unwrap(),
        );
        let unrelated = RemoteCancelOwnedGroup(
            std::process::Command::new("/bin/sleep")
                .arg("60")
                .process_group(0)
                .spawn()
                .unwrap(),
        );
        let child_pid: u32 = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(text) = std::fs::read_to_string(&child_pid_path)
                    && let Ok(pid) = text.trim().parse::<u32>()
                {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let path = root.join("group with 'quote $dollar;`backtick`.pgid");
        std::fs::write(&path, remote_cancel_record(42, group.0.id())).unwrap();
        let script = build_remote_kill_script(Some(path.to_str().unwrap()), 42);
        for _ in 0..2 {
            let output = tokio::time::timeout(
                Duration::from_secs(8),
                tokio::process::Command::new("/bin/sh")
                    .args(["-c", &script])
                    .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(remote_kill_confirmed(&output, 42), "{output:?}");
            assert!(!is_process_alive(group.0.id()));
            assert!(!is_process_alive(child_pid));
            assert!(is_process_alive(unrelated.0.id()));
        }
        // Legacy records may confirm an already empty group, but the live
        // legacy sentinel case above proves they never grant signalling rights.
        std::fs::write(&path, format!("{}\n", group.0.id())).unwrap();
        let output = remote_cancel_probe_fixture(&path, "").await;
        assert!(remote_kill_confirmed(&output, 42), "{output:?}");
        assert!(is_process_alive(unrelated.0.id()));
    }

    #[tokio::test]
    async fn remote_cancel_transport_requires_receipt_before_releasing_reservations() {
        const CHILD_ROOT: &str = "RCH_REMOTE_CANCEL_TEST_ROOT";
        if let Some(root) = std::env::var_os(CHILD_ROOT).map(std::path::PathBuf::from) {
            let pool = WorkerPool::new();
            let config = rch_common::WorkerConfig {
                host: "admitted.example".into(),
                user: "admitted-user".into(),
                identity_file: "/admitted/key with spaces".into(),
                ..rch_common::WorkerConfig::default()
            };
            let id = config.id.clone();
            pool.add_worker(config.clone()).await;
            let worker = pool.get(&id).await.unwrap();
            assert!(worker.reserve_slots(3).await);
            let history = Arc::new(BuildHistory::new(100));
            let active = history
                .try_start_active_build_with_waiter(
                    "receipt".to_owned(),
                    id.to_string(),
                    "cargo test".to_owned(),
                    0,
                    None,
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            // Running ownership remains on the original host after this ID
            // points elsewhere; the replacement keeps its other reservations.
            pool.add_worker(rch_common::WorkerConfig {
                host: "replacement.example".into(),
                user: "replacement-user".into(),
                identity_file: "/replacement/key".into(),
                ..config.clone()
            })
            .await;
            std::fs::write(root.join("build-id"), active.id.to_string()).unwrap();
            let ctx = make_test_context(pool, history.clone());
            // Exercise the production budgets: the valid receipt below is
            // deliberately later than the old ten-second remote cutoff.
            // Transport status alone, malformed receipts, and hard hangs must
            // still retain the original reservation.
            let orch = CancellationOrchestrator::new(CancellationConfig::default(), test_events());
            for mode in [
                "empty",
                "truncated",
                "wrong-id",
                "duplicate",
                "failed",
                "absent",
                "stdout-overflow",
                "stderr-overflow",
                "hang",
                "confirmed",
            ] {
                std::fs::write(root.join("mode"), mode).unwrap();
                let mut record = test_record(CancellationState::Requested, 0, false);
                record.build_id = active.id;
                record.worker_id = id.to_string();
                record.worker_endpoint = active.worker_endpoint.clone();
                record.hook_pid = 0;
                record.slots_released = 0;
                record.remote_pgid_file = Some("/test/owned-group.pgid".to_owned());
                if mode == "hang" {
                    let bounded = CancellationOrchestrator::new(
                        CancellationConfig {
                            cleanup_timeout: Duration::from_secs(1),
                            remote_kill_timeout: Duration::from_secs(60),
                            ..test_config()
                        },
                        test_events(),
                    );
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        bounded.execute_cancellation(&mut record, true),
                    )
                    .await
                    .expect("overall deadline must bound a hanging admitted transport");
                } else {
                    orch.execute_cancellation(&mut record, true).await;
                }
                assert_eq!(record.remote_kill_confirmed, mode == "confirmed", "{mode}");
                let argv = std::fs::read_to_string(root.join("ssh-argv")).unwrap();
                let argv: Vec<_> = argv.lines().collect();
                assert!(
                    argv.windows(2)
                        .any(|args| args == ["-i", "/admitted/key with spaces"])
                );
                assert!(argv.contains(&"admitted-user@admitted.example"));
                assert!(!argv.contains(&"replacement-user@replacement.example"));
                if mode == "hang" {
                    let pid = std::fs::read_to_string(root.join("hanging-ssh-pid"))
                        .unwrap()
                        .trim()
                        .parse()
                        .unwrap();
                    assert!(
                        wait_for_process_exit(pid, Duration::from_secs(2)).await,
                        "deadline abandoned the owned SSH process"
                    );
                }
                orch.run_cleanup(&ctx, &mut record).await;
                if mode == "confirmed" {
                    assert_eq!(record.state, CancellationState::Completed);
                    assert_eq!(record.slots_released, 1);
                    assert_eq!(worker.used_slots(), 2);
                    assert!(history.active_build(active.id).is_none());
                    orch.run_cleanup(&ctx, &mut record).await;
                    assert_eq!(worker.used_slots(), 2);
                } else {
                    assert_eq!(record.state, CancellationState::Failed, "{mode}");
                    assert_eq!(record.slots_released, 0);
                    assert_eq!(worker.used_slots(), 3);
                    assert!(history.active_build(active.id).is_some());
                    assert!(history.recent(10).is_empty());
                }
            }
            // Record absence is affirmative only for an independently
            // authenticated abandoned, unlaunched owner.
            std::fs::write(root.join("mode"), "absent").unwrap();
            let mut abandoned = test_record(CancellationState::Requested, 0, false);
            abandoned.build_id = active.id;
            abandoned.worker_id = id.to_string();
            abandoned.worker_endpoint = active.worker_endpoint.clone();
            abandoned.remote_pgid_file = Some("/test/owned-group.pgid".into());
            abandoned.abandoned_unlaunched = true;
            assert!(
                orch.try_remote_kill(
                    &mut abandoned,
                    TokioInstant::now() + scale_duration(orch.config.cleanup_timeout),
                )
                .await
            );
            assert!(abandoned.remote_kill_confirmed);
            std::fs::write(root.join("child-completed"), "ok").unwrap();
            return;
        }

        // Isolate PATH in a child test process; never change global test env or
        // contact a worker. The fake SSH controls only exit/status receipts.
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap().keep();
        let ssh = root.join("ssh");
        std::fs::write(
            &ssh,
            r#"#!/bin/sh
if [ "$1" = -G ]; then
    printf 'hostname none\nforkafterauthentication no\n'
    exit 0
fi
# First, before any other spawn: a short deadline on a loaded host can stop
# this process before the slower commands below run.
printf '%s\n' "$$" > "$RCH_REMOTE_CANCEL_TEST_ROOT/hanging-ssh-pid"
id=$(/bin/cat "$RCH_REMOTE_CANCEL_TEST_ROOT/build-id") || exit 99
mode=$(/bin/cat "$RCH_REMOTE_CANCEL_TEST_ROOT/mode") || exit 99
printf '%s\n' "$@" > "$RCH_REMOTE_CANCEL_TEST_ROOT/ssh-argv"
case "$mode" in
  empty) exit 0;;
  truncated) printf 'RCH_REMOTE_CANCELLED_V1:%s' "$id";;
  wrong-id) printf 'RCH_REMOTE_CANCELLED_V1:0\n';;
  duplicate) printf 'RCH_REMOTE_CANCELLED_V1:%s\n' "$id" "$id";;
  failed) printf 'RCH_REMOTE_CANCELLED_V1:%s\n' "$id"; exit 255;;
  absent) printf 'RCH_REMOTE_RECORD_ABSENT_V1:%s\n' "$id"; exit 42;;
  stdout-overflow) printf 'RCH_REMOTE_CANCELLED_V1:%s\n' "$id"; dd if=/dev/zero bs=1048576 count=1 2>/dev/null;;
  stderr-overflow) printf 'RCH_REMOTE_CANCELLED_V1:%s\n' "$id"; dd if=/dev/zero bs=1048576 count=1 >&2 2>/dev/null;;
  hang) exec /bin/sleep 60;;
  confirmed) /bin/sleep 11; printf 'RCH_REMOTE_CANCELLED_V1:%s\n' "$id";;
  *) exit 99;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let output = tokio::time::timeout(
            CancellationConfig::default().cleanup_timeout + Duration::from_secs(5),
            tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "cancellation::tests::remote_cancel_transport_requires_receipt_before_releasing_reservations", "--nocapture"])
                .env(CHILD_ROOT, &root)
                .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            output.status.success(),
            "isolated SSH fixture failed: {output:?}"
        );
        assert!(
            root.join("child-completed").is_file(),
            "child regression did not execute"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn legacy_cancellation_cannot_release_from_a_replacement_endpoints_absence() {
        if let Some(root) =
            std::env::var_os("RCH_ADMIN_CANCEL_TEST_ROOT").map(std::path::PathBuf::from)
        {
            for admitted in [false, true] {
                let case = root.join(if admitted { "admitted" } else { "legacy" });
                std::fs::create_dir_all(case.join("original")).unwrap();
                std::fs::create_dir_all(case.join("replacement")).unwrap();
                let original_record = case.join("original/owned-build.pgid");
                let original_bytes = b"original worker process evidence remains unverified\n";
                std::fs::write(&original_record, original_bytes).unwrap();
                let config = rch_common::WorkerConfig {
                    id: WorkerId::new("retargeted-cancellation"),
                    host: "original.example".into(),
                    user: "original-user".into(),
                    identity_file: "/original/key".into(),
                    total_slots: 8,
                    ..rch_common::WorkerConfig::default()
                };
                let pool = WorkerPool::new();
                pool.add_worker(config.clone()).await;
                let worker = pool.get(&config.id).await.unwrap();
                let history_path = case.join("history.jsonl");
                let history = BuildHistory::new(10).with_persistence(history_path.clone());
                let endpoint = if admitted {
                    Some(worker.endpoint_snapshot().await)
                } else {
                    None
                };
                let target = history
                    .try_start_active_build_with_waiter(
                        "historical-build".into(),
                        config.id.to_string(),
                        "cargo test".into(),
                        0,
                        None,
                        3,
                        rch_common::BuildLocation::Remote,
                        None,
                        crate::disk_pressure::DiskHeadroomAdmission::default(),
                        endpoint,
                    )
                    .unwrap()
                    .unwrap();
                history
                    .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                        build_id: target.id,
                        worker_id: config.id.clone(),
                        hook_pid: None,
                        local_wrapper_id: None,
                        // Absolute, through the dialed worker's alias: only
                        // the original endpoint's tree holds this record.
                        remote_pgid_file: Some(
                            root.join("worker/owned-build.pgid")
                                .to_str()
                                .unwrap()
                                .into(),
                        ),
                        room_held: false,
                        phase: rch_common::BuildHeartbeatPhase::Execute,
                        detail: None,
                        progress_counter: Some(1),
                        progress_percent: None,
                    })
                    .unwrap();
                let unrelated = history.start_active_build(
                    "unrelated-owner".into(),
                    config.id.to_string(),
                    "cargo check".into(),
                    0,
                    2,
                    rch_common::BuildLocation::Remote,
                );
                // A real persisted legacy ownership row supplies the age;
                // do not advance Tokio away from the process timeout clock.
                let ownership_path = history_path.with_extension("ownership.json");
                let mut snapshot: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&ownership_path).unwrap()).unwrap();
                let stale = (chrono::Utc::now() - ChronoDuration::hours(7)).to_rfc3339();
                let row = snapshot["active"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|row| row["id"].as_u64() == Some(target.id))
                    .unwrap();
                for field in ["started_at", "last_heartbeat_at", "last_progress_at"] {
                    row[field] = serde_json::json!(stale);
                }
                std::fs::write(&ownership_path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
                drop(history);

                // The ID is retargeted, then the daemon restarts with that
                // replacement. Its empty directory cannot prove anything
                // about the process record retained on the original worker.
                let replacement = rch_common::WorkerConfig {
                    host: "replacement.example".into(),
                    user: "replacement-user".into(),
                    identity_file: "/replacement/key".into(),
                    ..config.clone()
                };
                worker.update_config(replacement.clone()).await;
                let restored = Arc::new(BuildHistory::load_from_file(&history_path, 10).unwrap());
                let pool = WorkerPool::new();
                pool.add_worker(replacement).await;
                for active in restored.active_builds() {
                    pool.restore_recovered_slots(&WorkerId::new(&active.worker_id), active.slots)
                        .await
                        .unwrap();
                }
                let current = pool.get(&config.id).await.unwrap();
                assert_eq!(current.used_slots(), 5);
                assert!(provably_abandoned_unlaunched(
                    &restored.active_build(target.id).unwrap(),
                    Instant::now(),
                    |_| false,
                ));
                let ctx = make_test_context(pool, restored.clone());
                let orch = CancellationOrchestrator::new(
                    CancellationConfig {
                        remote_kill_timeout: Duration::from_secs(5),
                        cleanup_timeout: Duration::from_secs(8),
                        ..test_config()
                    },
                    test_events(),
                );
                std::fs::write(root.join("build-id"), target.id.to_string()).unwrap();
                std::fs::write(root.join("case-root"), case.to_str().unwrap()).unwrap();
                std::fs::write(root.join("mode"), "worker-root").unwrap();
                let failed = orch
                    .cancel_build(&ctx, target.id, CancelReason::StuckDetector, true)
                    .await;
                assert_eq!(
                    failed.status,
                    "failed",
                    "admitted={admitted}: {failed:?}; ssh={:?}",
                    std::fs::read_to_string(root.join("ssh-argv")),
                );
                assert_eq!(failed.slots_released, 0);
                assert_eq!(current.used_slots(), 5);
                assert!(restored.active_build(target.id).is_some());
                assert!(restored.active_build(unrelated.id).is_some());
                assert!(!restored.has_terminal_build(target.id));
                assert_eq!(std::fs::read(&original_record).unwrap(), original_bytes);
                let persisted = BuildHistory::load_from_file(&history_path, 10).unwrap();
                assert_eq!(persisted.active_build(target.id).unwrap().slots, 3);
                assert!(persisted.active_build(unrelated.id).is_some());

                if admitted {
                    let argv = std::fs::read_to_string(root.join("ssh-argv")).unwrap();
                    assert!(
                        argv.lines()
                            .any(|arg| arg == "original-user@original.example")
                    );
                    assert!(!argv.contains("replacement-user@replacement.example"));
                    // Only the original endpoint's later absence may settle
                    // its exact restored reservation. Preserve the old bytes.
                    std::fs::rename(&original_record, case.join("retained-process-evidence"))
                        .unwrap();
                    let completed = orch
                        .cancel_build(&ctx, target.id, CancelReason::StuckDetector, true)
                        .await;
                    assert_eq!(completed.status, "cancelled", "{completed:?}");
                    assert_eq!(completed.slots_released, 3);
                    assert_eq!(current.used_slots(), 2);
                    assert!(restored.active_build(target.id).is_none());
                    assert!(restored.active_build(unrelated.id).is_some());
                    assert!(restored.has_terminal_build(target.id));
                    let confirmed_dials = std::fs::read_to_string(root.join("dials")).unwrap();
                    assert_eq!(confirmed_dials.lines().count(), 3);
                    assert_eq!(
                        std::fs::read_to_string(root.join("probe-dials"))
                            .unwrap()
                            .lines()
                            .count(),
                        1
                    );
                    assert_eq!(
                        std::fs::read_to_string(root.join("cancellation-dials"))
                            .unwrap()
                            .lines()
                            .count(),
                        2
                    );
                    let duplicate = orch
                        .cancel_build(&ctx, target.id, CancelReason::StuckDetector, true)
                        .await;
                    assert_eq!(duplicate.slots_released, 0);
                    assert_eq!(current.used_slots(), 2);
                    assert_eq!(
                        std::fs::read_to_string(root.join("dials")).unwrap(),
                        confirmed_dials
                    );
                    let restarted = BuildHistory::load_from_file(&history_path, 10).unwrap();
                    assert!(restarted.active_build(target.id).is_none());
                    assert_eq!(restarted.active_build(unrelated.id).unwrap().slots, 2);
                } else {
                    assert!(failed.message.unwrap().contains("Original worker endpoint"));
                    assert!(
                        !root.join("dials").exists(),
                        "unknown endpoint must never dial"
                    );
                }
            }
            std::fs::write(root.join("child-completed"), "ok").unwrap();
            return;
        }
        run_admin_cancel_fixture(
            "cancellation::tests::legacy_cancellation_cannot_release_from_a_replacement_endpoints_absence",
        ).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_worker_automatic_cancellation_respects_disable_and_owned_recovery() {
        use rch_common::bypass_record::AdminDisableStore;

        const CHILD_ROOT: &str = "RCH_ADMIN_CANCEL_TEST_ROOT";
        if let Some(root) = std::env::var_os(CHILD_ROOT).map(std::path::PathBuf::from) {
            let store_path = root.join("admin.json");
            let history_path = root.join("history.jsonl");
            let store = Arc::new(tokio::sync::Mutex::new(AdminDisableStore::with_path(
                &store_path,
            )));
            let pool = WorkerPool::new().with_admin_disable_store(store.clone());
            let config = rch_common::WorkerConfig {
                id: WorkerId::new("owned-disabled-worker"),
                host: "admitted.example".into(),
                user: "admitted-user".into(),
                identity_file: "/admitted/key".into(),
                total_slots: 8,
                ..rch_common::WorkerConfig::default()
            };
            let id = config.id.clone();
            pool.add_worker(config.clone()).await;
            let worker = pool.get(&id).await.unwrap();
            assert!(worker.reserve_slots(3).await);
            let wrapper = CancellationOwnedChild(
                std::process::Command::new("/bin/sleep")
                    .arg("60")
                    .spawn()
                    .unwrap(),
            );
            let history = Arc::new(BuildHistory::new(100).with_persistence(history_path.clone()));
            let target = history
                .try_start_active_build_with_waiter(
                    "disabled-target".into(),
                    id.to_string(),
                    "cargo test".into(),
                    wrapper.0.id(),
                    Some("disabled-target-wrapper".into()),
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            history
                .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                    build_id: target.id,
                    worker_id: id.clone(),
                    hook_pid: None,
                    local_wrapper_id: Some("disabled-target-wrapper".into()),
                    remote_pgid_file: Some("/owned/remote.pgid".into()),
                    room_held: false,
                    phase: rch_common::BuildHeartbeatPhase::Execute,
                    detail: None,
                    progress_counter: Some(1),
                    progress_percent: None,
                })
                .unwrap();
            let other = history.start_active_build(
                "unrelated-owner".into(),
                id.to_string(),
                "cargo check".into(),
                0,
                2,
                rch_common::BuildLocation::Remote,
            );
            let mut ctx = make_test_context(pool, history);
            ctx.admin_disable_store = Some(store);
            let orch = CancellationOrchestrator::new(
                CancellationConfig {
                    remote_kill_timeout: Duration::from_secs(10),
                    cleanup_timeout: Duration::from_secs(15),
                    ..test_config()
                },
                test_events(),
            );
            std::fs::write(root.join("build-id"), target.id.to_string()).unwrap();
            std::fs::write(root.join("mode"), "confirmed").unwrap();
            assert_eq!(
                crate::workers::handle_worker_disable(
                    &ctx,
                    &id,
                    Some("operator".into()),
                    false,
                    None
                )
                .await
                .status,
                "ok"
            );
            for reason in [
                CancelReason::StuckDetector,
                CancelReason::Timeout,
                CancelReason::QueueEviction,
            ] {
                let deferred = orch.cancel_build(&ctx, target.id, reason, true).await;
                assert_eq!(deferred.status, "deferred");
                assert_eq!(deferred.slots_released, 0);
                assert!(
                    is_process_alive(wrapper.0.id()),
                    "disabled before local signal"
                );
                assert_eq!(worker.used_slots(), 3);
                assert!(ctx.history.active_build(target.id).is_some());
            }
            assert!(!root.join("dials").exists());
            assert!(orch.worker_stats.read().await.is_empty());

            // Durable administrative intent remains authoritative with no
            // inventory entry after restart, then with a different endpoint
            // reusing the ID. Ownership still names the original SSH target.
            let restarted = Arc::new(tokio::sync::Mutex::new(
                AdminDisableStore::try_load(&store_path).unwrap(),
            ));
            let pool = WorkerPool::new().with_admin_disable_store(restarted.clone());
            let history = Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
            for active in history.active_builds() {
                pool.restore_recovered_slots(&id, active.slots)
                    .await
                    .unwrap();
            }
            ctx = make_test_context(pool, history);
            ctx.admin_disable_store = Some(restarted);
            assert_eq!(
                orch.cancel_build(&ctx, target.id, CancelReason::StuckDetector, true)
                    .await
                    .status,
                "deferred"
            );
            ctx.pool
                .add_worker(rch_common::WorkerConfig {
                    host: "replacement.example".into(),
                    user: "replacement-user".into(),
                    ..config
                })
                .await;
            let worker = ctx.pool.get(&id).await.unwrap();
            assert!(worker.is_disabled().await);
            assert_eq!(worker.used_slots(), 3);
            assert_eq!(
                orch.cancel_build(&ctx, target.id, CancelReason::StuckDetector, true)
                    .await
                    .status,
                "deferred"
            );
            assert!(!root.join("dials").exists());
            assert!(is_process_alive(wrapper.0.id()));

            // An explicit user cancellation retains its bounded override,
            // settles only its owned build, and never enables the worker.
            let cancelled = orch
                .cancel_build(&ctx, target.id, CancelReason::User, true)
                .await;
            assert_eq!(cancelled.status, "cancelled", "{cancelled:?}");
            assert_eq!(cancelled.slots_released, 1);
            assert!(!is_process_alive(wrapper.0.id()));
            assert_eq!(worker.used_slots(), 2);
            assert!(ctx.history.active_build(target.id).is_none());
            assert!(ctx.history.active_build(other.id).is_some());
            assert!(worker.is_disabled().await);
            let argv = std::fs::read_to_string(root.join("ssh-argv")).unwrap();
            assert!(
                argv.lines()
                    .any(|arg| arg == "admitted-user@admitted.example")
            );
            assert!(!argv.contains("replacement-user@replacement.example"));

            // A live administrative disable must also cancel an already
            // running owned SSH group, even when saving the intent fails.
            assert_eq!(
                crate::workers::handle_worker_enable(&ctx, &id).await.status,
                "ok"
            );
            worker
                .record_transport_result(
                    true,
                    Duration::from_secs(30),
                    &rch_common::CircuitBreakerConfig::default(),
                )
                .await;
            assert!(worker.reserve_slots(1).await);
            let in_flight = ctx
                .history
                .try_start_active_build_with_waiter(
                    "in-flight-disable".into(),
                    id.to_string(),
                    "cargo test".into(),
                    0,
                    None,
                    1,
                    rch_common::BuildLocation::Remote,
                    None,
                    crate::disk_pressure::DiskHeadroomAdmission::default(),
                    Some(worker.endpoint_snapshot().await),
                )
                .unwrap()
                .unwrap();
            ctx.history
                .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                    build_id: in_flight.id,
                    worker_id: id.clone(),
                    hook_pid: None,
                    local_wrapper_id: None,
                    remote_pgid_file: Some("/owned/second.pgid".into()),
                    room_held: false,
                    phase: rch_common::BuildHeartbeatPhase::Execute,
                    detail: None,
                    progress_counter: Some(1),
                    progress_percent: None,
                })
                .unwrap();
            std::fs::write(root.join("build-id"), in_flight.id.to_string()).unwrap();
            std::fs::write(root.join("mode"), "hang").unwrap();
            let attempt_owner = orch.clone();
            let attempt_context = ctx.clone();
            let attempt = tokio::spawn(async move {
                attempt_owner
                    .cancel_build(
                        &attempt_context,
                        in_flight.id,
                        CancelReason::StuckDetector,
                        true,
                    )
                    .await
            });
            let proxy_pid: u32 = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Ok(text) = std::fs::read_to_string(root.join("proxy-pid"))
                        && let Ok(pid) = text.trim().parse()
                    {
                        break pid;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            let dials = std::fs::read_to_string(root.join("dials")).unwrap();
            assert_eq!(dials.lines().count(), 2);
            let ssh_pid: u32 = dials.lines().last().unwrap().parse().unwrap();
            assert!(is_process_alive(proxy_pid));
            std::fs::rename(&store_path, root.join("saved-admin.json")).unwrap();
            std::fs::create_dir(&store_path).unwrap();
            assert_eq!(
                crate::workers::handle_worker_disable(
                    &ctx,
                    &id,
                    Some("operator".into()),
                    false,
                    None
                )
                .await
                .status,
                "error"
            );
            let deferred = tokio::time::timeout(Duration::from_secs(3), attempt)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(deferred.status, "deferred");
            assert_eq!(deferred.slots_released, 0);
            assert!(wait_for_process_exit(ssh_pid, Duration::from_secs(2)).await);
            assert!(wait_for_process_exit(proxy_pid, Duration::from_secs(2)).await);
            assert_eq!(worker.used_slots(), 3);
            assert!(ctx.history.active_build(in_flight.id).is_some());
            assert!(ctx.history.active_build(other.id).is_some());
            assert_eq!(
                orch.cancel_build(&ctx, in_flight.id, CancelReason::StuckDetector, true)
                    .await
                    .status,
                "deferred"
            );
            assert_eq!(std::fs::read_to_string(root.join("dials")).unwrap(), dials);
            std::fs::write(root.join("mode"), "confirmed").unwrap();
            let cancelled = orch
                .cancel_build(&ctx, in_flight.id, CancelReason::User, true)
                .await;
            assert_eq!(cancelled.status, "cancelled", "{cancelled:?}");
            assert_eq!(cancelled.slots_released, 1);
            assert_eq!(worker.used_slots(), 2);
            assert!(worker.is_disabled().await);
            assert!(ctx.history.active_build(other.id).is_some());
            std::fs::write(root.join("child-completed"), "ok").unwrap();
            return;
        }

        run_admin_cancel_fixture(
            "cancellation::tests::offline_worker_automatic_cancellation_respects_disable_and_owned_recovery",
        ).await;
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn run_admin_cancel_fixture(test_name: &str) {
        // Only this subprocess sees the controlled transport. No shared test
        // environment is changed and no worker is contacted.
        const CHILD_ROOT: &str = "RCH_ADMIN_CANCEL_TEST_ROOT";
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap().keep();
        let ssh = root.join("ssh");
        std::fs::write(
            &ssh,
            r#"#!/bin/sh
if [ "$1" = -G ]; then
    printf 'hostname none\nforkafterauthentication no\n'
    exit 0
fi
for argument in "$@"; do
    [ "$argument" != -O ] || exit 0
    script=$argument
done
printf '%s\n' "$$" >> "$RCH_ADMIN_CANCEL_TEST_ROOT/dials"
printf '%s\n' "$@" > "$RCH_ADMIN_CANCEL_TEST_ROOT/ssh-argv"
id=$(/bin/cat "$RCH_ADMIN_CANCEL_TEST_ROOT/build-id") || exit 99
mode=$(/bin/cat "$RCH_ADMIN_CANCEL_TEST_ROOT/mode") || exit 99
if [ "$script" = 'echo RCH_TRANSPORT_READY_V1' ]; then
    printf '%s\n' "$$" >> "$RCH_ADMIN_CANCEL_TEST_ROOT/probe-dials"
    if [ "$mode" = probe-held ]; then
        printf '%s\n' "$$" > "$RCH_ADMIN_CANCEL_TEST_ROOT/probe-pid"
        while [ "$mode" = probe-held ]; do
            /bin/sleep 0.02
            mode=$(/bin/cat "$RCH_ADMIN_CANCEL_TEST_ROOT/mode") || exit 99
        done
    fi
    if [ "$mode" = unavailable ]; then
        printf 'ssh: connect to original worker: Connection refused\n' >&2
        exit 255
    fi
    printf 'RCH_TRANSPORT_READY_V1\n'
    exit 0
fi
printf '%s\n' "$$" >> "$RCH_ADMIN_CANCEL_TEST_ROOT/cancellation-dials"
if [ "$mode" = worker-root ]; then
    target=; script=
    for argument in "$@"; do target=$script; script=$argument; done
    case "$target" in
        original-user@original.example) worker_root=original;;
        replacement-user@replacement.example) worker_root=replacement;;
        *) exit 99;;
    esac
    case_root=$(/bin/cat "$RCH_ADMIN_CANCEL_TEST_ROOT/case-root") || exit 99
    # Records are absolute, as production reports them, and the worker's
    # native absence observer refuses relative ones. This alias is the
    # dialed endpoint's own filesystem, so a replacement's empty tree
    # cannot answer for the original worker's record.
    /bin/ln -sfn "$case_root/$worker_root" "$RCH_ADMIN_CANCEL_TEST_ROOT/worker" || exit 99
    cd "$case_root/$worker_root" || exit 99
    exec /bin/sh -c "$script"
elif [ "$mode" = hang ]; then
    /bin/sh -c 'printf "%s\n" "$$" > "$RCH_ADMIN_CANCEL_TEST_ROOT/proxy-pid"; exec /bin/sleep 60' &
    wait
elif [ "$mode" = unavailable ]; then
    printf 'ssh: connect to original worker: Connection refused\n' >&2
    exit 255
else
    printf 'RCH_REMOTE_CANCELLED_V1:%s\n' "$id"
fi
"#,
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let output = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test_name, "--nocapture"])
                .env(CHILD_ROOT, &root)
                .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
                // worker-root mode runs the production cancellation script,
                // whose absence proof locates rch-wkr itself; without this it
                // falls back to the host's installed (previous-release) worker.
                .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            output.status.success(),
            "isolated admin cancellation fixture failed: {output:?}"
        );
        assert!(root.join("child-completed").is_file());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn historical_endpoint_cancellations_share_original_transport_cooldown() {
        if let Some(root) =
            std::env::var_os("RCH_ADMIN_CANCEL_TEST_ROOT").map(std::path::PathBuf::from)
        {
            for transition in ["retarget", "absent"] {
                let case = root.join(transition);
                std::fs::create_dir_all(&case).unwrap();
                let circuit = rch_common::CircuitBreakerConfig {
                    failure_threshold: 3,
                    open_cooldown_secs: 900,
                    ..Default::default()
                };
                let heartbeat = Duration::from_secs(30);
                let original_config = rch_common::WorkerConfig {
                    id: WorkerId::new(format!("historical-outage-{transition}")),
                    host: "offline-original.example".into(),
                    total_slots: 32,
                    ..Default::default()
                };
                let pool = WorkerPool::new();
                pool.add_worker(original_config.clone()).await;
                let original = pool.get(&original_config.id).await.unwrap();
                assert!(original.reserve_slots(12).await);
                let history_path = case.join("history.jsonl");
                let history = BuildHistory::new(100).with_persistence(history_path.clone());
                let mut build_ids = Vec::new();
                for index in 0..12 {
                    let build = history
                        .try_start_active_build_with_waiter(
                            format!("historical-{index}"),
                            original_config.id.to_string(),
                            "cargo test".into(),
                            0,
                            None,
                            1,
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
                            worker_id: original_config.id.clone(),
                            hook_pid: None,
                            local_wrapper_id: None,
                            remote_pgid_file: Some(format!("/original/{index}.pgid")),
                            room_held: false,
                            phase: rch_common::BuildHeartbeatPhase::Execute,
                            detail: None,
                            progress_counter: Some(1),
                            progress_percent: None,
                        })
                        .unwrap();
                    build_ids.push(build.id);
                }
                // Reload actual durable ownership: the transport gate must
                // match captured coordinates without a runtime incarnation.
                let history = Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
                for _ in 0..circuit.failure_threshold {
                    original
                        .record_transport_result(false, heartbeat, &circuit)
                        .await;
                }
                assert!(original.transport_is_down().await);
                let down_since = Instant::now();
                let mut healthy_config = rch_common::WorkerConfig {
                    host: "healthy-replacement.example".into(),
                    ..original_config.clone()
                };
                if transition == "absent" {
                    assert!(pool.remove_worker(&original_config.id).await);
                    for active in history.active_builds() {
                        pool.restore_recovered_slots(
                            &WorkerId::new(active.worker_id),
                            active.slots,
                        )
                        .await
                        .unwrap();
                    }
                    healthy_config.id = WorkerId::new("independent-healthy-peer");
                }
                pool.add_worker(healthy_config.clone()).await;
                let healthy = pool.get(&healthy_config.id).await.unwrap();
                healthy
                    .record_transport_result(true, heartbeat, &circuit)
                    .await;
                // Retargeting starts the replacement endpoint Unreachable, and
                // slot admission requires schedulable eligibility. Record the
                // healthy probe that would qualify it before a build lands.
                healthy.apply_health_status(WorkerStatus::Healthy).await;
                assert!(healthy.reserve_slots(3).await);
                let peer = history
                    .try_start_active_build_with_waiter(
                        "healthy-owned-build".into(),
                        healthy_config.id.to_string(),
                        "cargo check".into(),
                        0,
                        None,
                        3,
                        rch_common::BuildLocation::Remote,
                        None,
                        crate::disk_pressure::DiskHeadroomAdmission::default(),
                        Some(healthy.endpoint_snapshot().await),
                    )
                    .unwrap()
                    .unwrap();
                history
                    .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                        build_id: peer.id,
                        worker_id: healthy_config.id.clone(),
                        hook_pid: None,
                        local_wrapper_id: None,
                        remote_pgid_file: Some("/healthy/owned.pgid".into()),
                        room_held: false,
                        phase: rch_common::BuildHeartbeatPhase::Execute,
                        detail: None,
                        progress_counter: Some(1),
                        progress_percent: None,
                    })
                    .unwrap();
                let ctx = make_test_context(pool, history.clone());
                let orch = CancellationOrchestrator::new(
                    CancellationConfig {
                        remote_kill_timeout: Duration::from_secs(5),
                        cleanup_timeout: Duration::from_secs(8),
                        ..test_config()
                    },
                    test_events(),
                );
                std::fs::write(root.join("mode"), "confirmed").unwrap();
                std::fs::write(root.join("build-id"), peer.id.to_string()).unwrap();
                let completed = orch
                    .cancel_build(&ctx, peer.id, CancelReason::StuckDetector, true)
                    .await;
                assert_eq!(completed.status, "cancelled", "{transition}: {completed:?}");
                assert_eq!(completed.slots_released, 3);
                assert_eq!(
                    healthy.used_slots(),
                    if transition == "retarget" { 12 } else { 0 }
                );
                let healthy_argv = std::fs::read_to_string(root.join("ssh-argv")).unwrap();
                assert!(healthy_argv.contains("@healthy-replacement.example"));
                let before_outage = std::fs::read_to_string(root.join("dials")).unwrap();

                std::fs::write(root.join("mode"), "unavailable").unwrap();
                for build_id in &build_ids {
                    std::fs::write(root.join("build-id"), build_id.to_string()).unwrap();
                    let response = orch
                        .cancel_build(&ctx, *build_id, CancelReason::StuckDetector, true)
                        .await;
                    assert!(matches!(response.status.as_str(), "failed" | "deferred"));
                    assert_eq!(response.slots_released, 0, "{response:?}");
                    assert!(history.active_build(*build_id).is_some());
                    assert!(!history.has_terminal_build(*build_id));
                }
                assert_eq!(history.active_builds().len(), 12);
                let restored = BuildHistory::load_from_file(&history_path, 100).unwrap();
                assert_eq!(
                    restored
                        .active_builds()
                        .iter()
                        .map(|build| build.slots)
                        .sum::<u32>(),
                    12
                );
                assert!(down_since.elapsed() < circuit.recovery_probe_interval());
                let after_outage = std::fs::read_to_string(root.join("dials")).unwrap();
                assert_eq!(
                    after_outage.lines().count() - before_outage.lines().count(),
                    0,
                    "{transition}: distinct historical builds redialled the original endpoint inside its configured 900-second cooldown; ownership stayed active"
                );

                // Returning the original coordinates must keep the same
                // cooldown, while restoring the exact surviving reservation.
                ctx.pool.add_worker(original_config.clone()).await;
                let returned = ctx.pool.get(&original_config.id).await.unwrap();
                assert_eq!(returned.used_slots(), 12);
                let response = orch
                    .cancel_build(&ctx, build_ids[0], CancelReason::StuckDetector, true)
                    .await;
                assert_eq!(response.status, "deferred");
                assert_eq!(response.slots_released, 0);
                assert_eq!(
                    std::fs::read_to_string(root.join("dials")).unwrap(),
                    after_outage
                );
            }
            std::fs::write(root.join("child-completed"), "ok").unwrap();
            return;
        }
        run_admin_cancel_fixture(
            "cancellation::tests::historical_endpoint_cancellations_share_original_transport_cooldown",
        ).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn historical_endpoint_cancellation_without_process_record_never_probes() {
        if let Some(root) =
            std::env::var_os("RCH_ADMIN_CANCEL_TEST_ROOT").map(std::path::PathBuf::from)
        {
            for transition in ["retargeted", "absent"] {
                let config = rch_common::WorkerConfig {
                    id: WorkerId::new(format!("missing-record-{transition}")),
                    host: "never-contact.example".into(),
                    total_slots: 8,
                    ..Default::default()
                };
                let pool = WorkerPool::new();
                pool.add_worker(config.clone()).await;
                let original = pool.get(&config.id).await.unwrap();
                assert!(original.reserve_slots(2).await);
                let path = root.join(format!("{transition}-no-record.jsonl"));
                let history = Arc::new(BuildHistory::new(10).with_persistence(path.clone()));
                let build = history
                    .try_start_active_build_with_waiter(
                        "unconfirmed-no-record".into(),
                        config.id.to_string(),
                        "cargo test".into(),
                        0,
                        None,
                        2,
                        rch_common::BuildLocation::Remote,
                        None,
                        crate::disk_pressure::DiskHeadroomAdmission::default(),
                        Some(original.endpoint_snapshot().await),
                    )
                    .unwrap()
                    .unwrap();
                if transition == "retargeted" {
                    pool.add_worker(rch_common::WorkerConfig {
                        host: "replacement.example".into(),
                        ..config.clone()
                    })
                    .await;
                } else {
                    assert!(pool.remove_worker(&config.id).await);
                    pool.restore_recovered_slots(&config.id, 2).await.unwrap();
                }
                let ctx = make_test_context(pool, history.clone());
                let orch = CancellationOrchestrator::new(test_config(), test_events());
                std::fs::write(root.join("mode"), "confirmed").unwrap();
                std::fs::write(root.join("build-id"), build.id.to_string()).unwrap();
                let response = orch
                    .cancel_build(&ctx, build.id, CancelReason::StuckDetector, true)
                    .await;
                assert_eq!(response.status, "failed", "{transition}: {response:?}");
                assert_eq!(response.slots_released, 0);
                assert!(history.active_build(build.id).is_some());
                assert!(!history.has_terminal_build(build.id));
                assert!(
                    !root.join("dials").exists(),
                    "a harmless probe cannot prove a missing process identity"
                );
                let restored = BuildHistory::load_from_file(&path, 10).unwrap();
                assert_eq!(restored.active_build(build.id).unwrap().slots, 2);
                ctx.pool.add_worker(config.clone()).await;
                assert_eq!(ctx.pool.get(&config.id).await.unwrap().used_slots(), 2);
            }
            std::fs::write(root.join("child-completed"), "ok").unwrap();
            return;
        }
        run_admin_cancel_fixture(
            "cancellation::tests::historical_endpoint_cancellation_without_process_record_never_probes",
        ).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn historical_endpoint_probes_bound_failures_and_restore_owned_progress() {
        use rch_common::bypass_record::AdminDisableStore;

        if let Some(root) =
            std::env::var_os("RCH_ADMIN_CANCEL_TEST_ROOT").map(std::path::PathBuf::from)
        {
            let config = rch_common::WorkerConfig {
                id: WorkerId::new("restarted-historical-worker"),
                host: "historical.example".into(),
                total_slots: 16,
                ..Default::default()
            };
            let original_pool = WorkerPool::new();
            original_pool.add_worker(config.clone()).await;
            let original = original_pool.get(&config.id).await.unwrap();
            let history_path = root.join("recovery-history.jsonl");
            let history = BuildHistory::new(100).with_persistence(history_path.clone());
            let mut build_ids = Vec::new();
            for index in 0..8 {
                let build = history
                    .try_start_active_build_with_waiter(
                        format!("historical-recovery-{index}"),
                        config.id.to_string(),
                        "cargo test".into(),
                        0,
                        None,
                        1,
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
                        local_wrapper_id: None,
                        remote_pgid_file: Some(format!("/historical/{index}.pgid")),
                        room_held: false,
                        phase: rch_common::BuildHeartbeatPhase::Execute,
                        detail: None,
                        progress_counter: Some(1),
                        progress_percent: None,
                    })
                    .unwrap();
                build_ids.push(build.id);
            }
            let store_path = root.join("recovery-admin.json");
            let store = Arc::new(tokio::sync::Mutex::new(AdminDisableStore::with_path(
                &store_path,
            )));
            let circuit = rch_common::CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 0,
                ..Default::default()
            };
            // Both probe cadences outlast the parent fixture's 30 s watchdog.
            // Only explicit clock advances can make a new dial due. Resume
            // real time for each SSH child so its actual I/O deadlines apply.
            let normal_interval = Duration::from_secs(60);
            let advance_probes = |interval| async move {
                tokio::time::pause();
                tokio::time::advance(interval).await;
                tokio::time::resume();
            };
            let pool = WorkerPool::new()
                .with_recovery_transport_policy(
                    circuit.clone(),
                    normal_interval,
                    Duration::from_secs(10),
                )
                .with_admin_disable_store(store.clone());
            let history = Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
            for active in history.active_builds() {
                pool.restore_recovered_slots(&config.id, active.slots)
                    .await
                    .unwrap();
            }
            let mut ctx = make_test_context(pool, history.clone());
            ctx.admin_disable_store = Some(store);
            let orch = CancellationOrchestrator::new(test_config(), test_events());
            std::fs::write(root.join("build-id"), build_ids[0].to_string()).unwrap();
            std::fs::write(root.join("mode"), "probe-held").unwrap();
            let first_owner = orch.clone();
            let first_context = ctx.clone();
            let first_id = build_ids[0];
            let first = tokio::spawn(async move {
                first_owner
                    .cancel_build(&first_context, first_id, CancelReason::StuckDetector, true)
                    .await
            });
            let probe_pid: u32 = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Ok(pid) = std::fs::read_to_string(root.join("probe-pid"))
                        && let Ok(pid) = pid.trim().parse()
                    {
                        break pid;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            let mut concurrent = Vec::new();
            for build_id in build_ids.iter().copied().skip(1) {
                let owner = orch.clone();
                let context = ctx.clone();
                concurrent.push(tokio::spawn(async move {
                    owner
                        .cancel_build(&context, build_id, CancelReason::StuckDetector, true)
                        .await
                }));
            }
            for attempted in concurrent {
                let response = attempted.await.unwrap();
                assert_eq!(response.status, "deferred");
                assert_eq!(response.slots_released, 0);
            }
            assert!(
                !first.is_finished(),
                "concurrency must be exercised during the actual probe"
            );
            assert!(is_process_alive(probe_pid));
            assert_eq!(
                std::fs::read_to_string(root.join("dials"))
                    .unwrap()
                    .lines()
                    .count(),
                1
            );
            assert!(!root.join("cancellation-dials").exists());
            std::fs::write(root.join("mode"), "unavailable").unwrap();
            assert_eq!(first.await.unwrap().status, "deferred");
            assert!(wait_for_process_exit(probe_pid, Duration::from_secs(2)).await);

            // A fresh owner cannot reset the endpoint's consecutive failures.
            advance_probes(normal_interval).await;
            let second = orch
                .cancel_build(&ctx, build_ids[1], CancelReason::StuckDetector, true)
                .await;
            assert_eq!(second.status, "deferred");
            assert_eq!(
                std::fs::read_to_string(root.join("dials"))
                    .unwrap()
                    .lines()
                    .count(),
                2
            );
            for build_id in &build_ids {
                let deferred = orch
                    .cancel_build(&ctx, *build_id, CancelReason::StuckDetector, true)
                    .await;
                assert_eq!(deferred.status, "deferred");
                assert_eq!(deferred.slots_released, 0);
            }
            assert_eq!(
                std::fs::read_to_string(root.join("dials"))
                    .unwrap()
                    .lines()
                    .count(),
                2
            );
            assert!(!root.join("cancellation-dials").exists());
            assert!(orch.worker_stats.read().await.is_empty());
            assert_eq!(history.active_builds().len(), 8);

            // Explicit disable remains authoritative even after the slow
            // probe becomes due and the original endpoint answers again.
            assert_eq!(
                crate::workers::handle_worker_disable(
                    &ctx,
                    &config.id,
                    Some("maintenance".into()),
                    false,
                    None
                )
                .await
                .status,
                "ok"
            );
            assert!(
                AdminDisableStore::try_load(&store_path)
                    .unwrap()
                    .get(config.id.as_str())
                    .is_some()
            );
            advance_probes(circuit.recovery_probe_interval()).await;
            std::fs::write(root.join("mode"), "confirmed").unwrap();
            let disabled = orch
                .cancel_build(&ctx, build_ids[0], CancelReason::StuckDetector, true)
                .await;
            assert_eq!(disabled.status, "deferred");
            assert_eq!(disabled.slots_released, 0);
            assert_eq!(
                std::fs::read_to_string(root.join("dials"))
                    .unwrap()
                    .lines()
                    .count(),
                2
            );
            assert_eq!(
                crate::workers::handle_worker_enable(&ctx, &config.id)
                    .await
                    .status,
                "ok"
            );

            // Connectivity alone releases nothing: one harmless probe is
            // followed by the exact cancellation receipt for this owner.
            let recovered = orch
                .cancel_build(&ctx, build_ids[0], CancelReason::StuckDetector, true)
                .await;
            assert_eq!(recovered.status, "cancelled", "{recovered:?}");
            assert_eq!(recovered.slots_released, 1);
            assert_eq!(
                std::fs::read_to_string(root.join("probe-dials"))
                    .unwrap()
                    .lines()
                    .count(),
                3
            );
            assert_eq!(
                std::fs::read_to_string(root.join("cancellation-dials"))
                    .unwrap()
                    .lines()
                    .count(),
                1
            );
            assert_eq!(history.active_builds().len(), 7);
            std::fs::write(root.join("build-id"), build_ids[1].to_string()).unwrap();
            let next = orch
                .cancel_build(&ctx, build_ids[1], CancelReason::StuckDetector, true)
                .await;
            assert_eq!(next.status, "cancelled", "{next:?}");
            assert_eq!(next.slots_released, 1);
            assert_eq!(
                std::fs::read_to_string(root.join("dials"))
                    .unwrap()
                    .lines()
                    .count(),
                5
            );
            let duplicate = orch
                .cancel_build(&ctx, build_ids[0], CancelReason::StuckDetector, true)
                .await;
            assert_eq!(duplicate.slots_released, 0);
            assert_eq!(
                std::fs::read_to_string(root.join("dials"))
                    .unwrap()
                    .lines()
                    .count(),
                5
            );
            let restored = BuildHistory::load_from_file(&history_path, 100).unwrap();
            assert_eq!(restored.active_builds().len(), 6);
            assert!(restored.has_terminal_build(build_ids[0]));
            assert!(restored.has_terminal_build(build_ids[1]));
            ctx.pool.add_worker(config.clone()).await;
            assert_eq!(ctx.pool.get(&config.id).await.unwrap().used_slots(), 6);
            std::fs::write(root.join("child-completed"), "ok").unwrap();
            return;
        }
        run_admin_cancel_fixture(
            "cancellation::tests::historical_endpoint_probes_bound_failures_and_restore_owned_progress",
        ).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_worker_many_owned_cancellations_wait_for_one_health_recovery() {
        if let Some(root) =
            std::env::var_os("RCH_ADMIN_CANCEL_TEST_ROOT").map(std::path::PathBuf::from)
        {
            let pool = WorkerPool::new();
            let config = rch_common::WorkerConfig {
                id: WorkerId::new("offline-owned-builds"),
                host: "owned.example".into(),
                total_slots: 32,
                ..rch_common::WorkerConfig::default()
            };
            let id = config.id.clone();
            pool.add_worker(config.clone()).await;
            let worker = pool.get(&id).await.unwrap();
            assert!(worker.reserve_slots(16).await);
            let history_path = root.join("many-history.jsonl");
            let history = BuildHistory::new(100).with_persistence(history_path.clone());
            let mut build_ids = Vec::new();
            for index in 0..16 {
                let build = history
                    .try_start_active_build_with_waiter(
                        format!("owned-{index}"),
                        id.to_string(),
                        "cargo test".into(),
                        0,
                        None,
                        1,
                        rch_common::BuildLocation::Remote,
                        None,
                        crate::disk_pressure::DiskHeadroomAdmission::default(),
                        Some(worker.endpoint_snapshot().await),
                    )
                    .unwrap()
                    .unwrap();
                history
                    .record_build_heartbeat(rch_common::BuildHeartbeatRequest {
                        build_id: build.id,
                        worker_id: id.clone(),
                        hook_pid: None,
                        local_wrapper_id: None,
                        remote_pgid_file: Some(format!("/owned/{index}.pgid")),
                        room_held: false,
                        phase: rch_common::BuildHeartbeatPhase::Execute,
                        detail: None,
                        progress_counter: Some(1),
                        progress_percent: None,
                    })
                    .unwrap();
                build_ids.push(build.id);
            }
            // Restored snapshots have no process-local incarnation, but the
            // same dial coordinates are still covered by current down evidence.
            let history = Arc::new(BuildHistory::load_from_file(&history_path, 100).unwrap());
            let ctx = make_test_context(pool, history.clone());
            let orch = CancellationOrchestrator::new(
                CancellationConfig {
                    remote_kill_timeout: Duration::from_secs(10),
                    cleanup_timeout: Duration::from_secs(15),
                    ..test_config()
                },
                test_events(),
            );
            let circuit = rch_common::CircuitBreakerConfig {
                failure_threshold: 3,
                open_cooldown_secs: 900,
                ..Default::default()
            };
            let heartbeat = Duration::from_secs(30);
            for _ in 0..circuit.failure_threshold {
                worker
                    .record_transport_result(false, heartbeat, &circuit)
                    .await;
            }
            assert!(worker.transport_is_down().await);
            std::fs::write(root.join("mode"), "confirmed").unwrap();
            std::fs::write(root.join("build-id"), build_ids[0].to_string()).unwrap();
            // Exercise the actual transport under real time before freezing
            // the outage clock. On the unfixed implementation this produces
            // an SSH receipt and wrongly finalizes the first offline build.
            let initial = orch
                .cancel_build(&ctx, build_ids[0], CancelReason::StuckDetector, true)
                .await;
            assert_eq!(
                initial.status,
                "deferred",
                "{initial:?}; dials={:?}",
                std::fs::read_to_string(root.join("dials"))
            );

            tokio::time::pause();
            // Rotate stale builds at the real observer cadence. Per-build
            // backoff alone would let this worker receive one SSH every 5 s.
            for tick in 0..180 {
                tokio::time::advance(Duration::from_secs(5)).await;
                let build_id = build_ids[tick % build_ids.len()];
                std::fs::write(root.join("build-id"), build_id.to_string()).unwrap();
                let response = orch
                    .cancel_build(&ctx, build_id, CancelReason::StuckDetector, true)
                    .await;
                assert_eq!(response.status, "deferred");
                assert_eq!(response.slots_released, 0);
                assert_eq!(worker.used_slots(), 16);
                if tick < 179 {
                    assert!(
                        worker
                            .health_probe_permit(heartbeat, &circuit)
                            .await
                            .is_none()
                    );
                }
            }
            assert!(!root.join("dials").exists());
            assert_eq!(history.active_builds().len(), 16);
            assert!(orch.worker_stats.read().await.is_empty());
            let health = worker
                .health_probe_permit(heartbeat, &circuit)
                .await
                .unwrap();
            assert!(health.isolated);
            assert!(
                worker
                    .health_probe_permit(heartbeat, &circuit)
                    .await
                    .is_none()
            );
            worker
                .record_transport_result(true, heartbeat, &circuit)
                .await;
            drop(health);
            tokio::time::resume();

            // Keep actual SSH work on a fresh real-time runtime after the
            // paused recovery-cadence assertions, retaining the same owned
            // state and every admission assertion.
            tokio::task::spawn_blocking(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async move {
                        std::fs::write(root.join("build-id"), build_ids[0].to_string()).unwrap();
                        let response = orch
                            .cancel_build(&ctx, build_ids[0], CancelReason::StuckDetector, true)
                            .await;
                        assert_eq!(response.status, "cancelled", "{response:?}");
                        assert_eq!(response.slots_released, 1);
                        assert_eq!(worker.used_slots(), 15);
                        assert_eq!(
                            std::fs::read_to_string(root.join("dials"))
                                .unwrap()
                                .lines()
                                .count(),
                            1
                        );

                        // Current transport evidence cannot strand a different historical
                        // endpoint, nor an owned endpoint absent from today's inventory.
                        worker
                            .update_config(rch_common::WorkerConfig {
                                host: "different-down.example".into(),
                                ..config
                            })
                            .await;
                        for _ in 0..circuit.failure_threshold {
                            worker
                                .record_transport_result(false, heartbeat, &circuit)
                                .await;
                        }
                        assert!(worker.transport_is_down().await);
                        std::fs::write(root.join("build-id"), build_ids[1].to_string()).unwrap();
                        let response = orch
                            .cancel_build(&ctx, build_ids[1], CancelReason::StuckDetector, true)
                            .await;
                        assert_eq!(response.status, "cancelled", "{response:?}");
                        assert_eq!(worker.used_slots(), 14);
                        let argv = std::fs::read_to_string(root.join("ssh-argv")).unwrap();
                        assert!(argv.contains("@owned.example"));
                        assert!(!argv.contains("different-down.example"));
                        assert!(ctx.pool.remove_worker(&id).await);
                        std::fs::write(root.join("build-id"), build_ids[2].to_string()).unwrap();
                        let response = orch
                            .cancel_build(&ctx, build_ids[2], CancelReason::StuckDetector, true)
                            .await;
                        assert_eq!(response.status, "cancelled", "{response:?}");
                        assert_eq!(response.slots_released, 1);
                        assert_eq!(history.active_builds().len(), 13);
                        assert_eq!(
                            std::fs::read_to_string(root.join("dials"))
                                .unwrap()
                                .lines()
                                .count(),
                            3
                        );
                        std::fs::write(root.join("child-completed"), "ok").unwrap();
                    });
            })
            .await
            .unwrap();
            return;
        }
        run_admin_cancel_fixture(
            "cancellation::tests::offline_worker_many_owned_cancellations_wait_for_one_health_recovery",
        ).await;
    }

    #[tokio::test]
    async fn offline_worker_disabled_abandoned_local_reservation_needs_no_network_permission() {
        let root = tempfile::tempdir().unwrap();
        let mut store =
            rch_common::bypass_record::AdminDisableStore::with_path(root.path().join("admin.json"));
        store
            .upsert(rch_common::bypass_record::AdminDisableRecord {
                worker_id: "w1".into(),
                reason: Some("operator".into()),
                disabled_unix_ms: 1,
                expires_unix_ms: None,
            })
            .unwrap();
        let mut ctx = make_test_context(WorkerPool::new(), Arc::new(BuildHistory::new(10)));
        ctx.admin_disable_store = Some(Arc::new(tokio::sync::Mutex::new(store)));
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        let mut record = test_record(CancellationState::Requested, 0, false);
        record.hook_pid = 0;
        record.reason = CancelReason::StuckDetector;
        record.abandoned_unlaunched = true;
        record.remote_pgid_file = None;
        assert!(
            orch.execute_cancellation_with_recovery_admission(&ctx, &mut record, false)
                .await
        );
        assert_eq!(record.state, CancellationState::Completed);
        assert!(!record.remote_kill_attempted);
    }

    async fn wait_for_cancellation_attempts(orch: &CancellationOrchestrator, expected: usize) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while orch.active_cancellations().await.len() != expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("cancellation attempt ownership did not settle");
    }

    #[tokio::test]
    async fn cancellation_ownership_dropped_waiter_preserves_reservations_and_retryability() {
        for force in [false, true] {
            for budget in [Duration::ZERO, Duration::from_millis(40)] {
                let pool = WorkerPool::new();
                let config = rch_common::WorkerConfig::default();
                let id = config.id.clone();
                pool.add_worker(config).await;
                let worker = pool.get(&id).await.unwrap();
                assert!(worker.reserve_slots(3).await);
                let history = Arc::new(BuildHistory::new(100));
                let build = history.start_active_build(
                    "abandoned-waiter".to_owned(),
                    id.to_string(),
                    "cargo test".to_owned(),
                    0,
                    1,
                    rch_common::BuildLocation::Remote,
                );
                let ctx = make_test_context(pool, history.clone());
                let mut orch = CancellationOrchestrator::new(
                    CancellationConfig {
                        cleanup_timeout: budget,
                        ..test_config()
                    },
                    test_events(),
                );
                // Legacy ownership has no admitted remote address. It fails
                // closed, then blocks only while capturing diagnostic health.
                let lock = worker.config.write().await;
                let caller_owner = orch.clone();
                let caller_context = ctx.clone();
                let caller = tokio::spawn(async move {
                    caller_owner
                        .cancel_build(&caller_context, build.id, CancelReason::User, force)
                        .await
                });
                wait_for_cancellation_attempts(&orch, 1).await;
                caller.abort();
                assert!(caller.await.unwrap_err().is_cancelled());
                let duplicate = orch
                    .cancel_build(&ctx, build.id, CancelReason::User, force)
                    .await;
                assert_eq!(duplicate.status, "cancelling");
                assert_eq!(duplicate.slots_released, 0);
                // Keep cleanup pending past the termination budget so a
                // caller's cancellation cannot abandon the owned attempt.
                tokio::time::sleep(budget + Duration::from_millis(30)).await;
                drop(lock);
                wait_for_cancellation_attempts(&orch, 0).await;
                assert_eq!(worker.used_slots(), 3);
                assert!(history.active_build(build.id).is_some());
                assert!(history.recent(10).is_empty());
                // Retry uses the same shared admission map, without SSH.
                orch.config.cleanup_timeout = Duration::ZERO;
                let retry = orch
                    .cancel_build(&ctx, build.id, CancelReason::User, force)
                    .await;
                assert_eq!(retry.status, "failed", "abandoned attempt blocked a retry");
                assert_eq!(worker.used_slots(), 3);
                assert!(orch.active_cancellations().await.is_empty());
                assert_eq!(
                    orch.worker_stats.read().await[id.as_str()]
                        .recent_cancellations
                        .len(),
                    1,
                    "a dropped wait and its retry still describe one build incident"
                );
            }
        }
    }

    #[tokio::test]
    async fn cancellation_ownership_guard_releases_only_its_claim_on_abort_and_unwind() {
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        for unwind in [false, true] {
            {
                let mut active = orch.active.lock().unwrap();
                active.insert(42, test_record(CancellationState::Requested, 0, false));
                let mut other = test_record(CancellationState::Requested, 0, false);
                other.build_id = 43;
                active.insert(43, other);
            }
            let attempt = CancellationAttempt {
                build_id: 42,
                active: Arc::clone(&orch.active),
            };
            let task = tokio::spawn(async move {
                let _attempt = attempt;
                assert!(!unwind, "injected cancellation task unwind");
                std::future::pending::<()>().await;
            });
            if !unwind {
                task.abort();
            }
            let error = task.await.unwrap_err();
            assert_eq!(error.is_panic(), unwind);
            let active = orch.active_cancellations().await;
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].build_id, 43);
        }
    }

    struct CancellationOwnedChild(std::process::Child);

    impl Drop for CancellationOwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cancellation_ownership_termination_and_history_finish_after_waiter_abort() {
        let root = tempfile::tempdir().unwrap().keep();
        let ready = root.join("hook-ready");
        let child = CancellationOwnedChild(
            std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    "trap '' TERM; printf ready > \"$1\"; exec /bin/sleep 60",
                    "owned-cancel-hook",
                ])
                .arg(&ready)
                .spawn()
                .unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while std::fs::read(&ready).ok().as_deref() != Some(b"ready") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let history = Arc::new(BuildHistory::new(100));
        let build = history.start_active_build(
            "owned-hook".to_owned(),
            "no-remote-work".to_owned(),
            "fixture".to_owned(),
            child.0.id(),
            0,
            rch_common::BuildLocation::Remote,
        );
        let ctx = make_test_context(WorkerPool::new(), history.clone());
        let orch = CancellationOrchestrator::new(
            CancellationConfig {
                kill_timeout: Duration::from_secs(1),
                ..test_config()
            },
            test_events(),
        );
        let caller_owner = orch.clone();
        let caller = tokio::spawn(async move {
            caller_owner
                .cancel_build(&ctx, build.id, CancelReason::User, false)
                .await
        });
        wait_for_cancellation_attempts(&orch, 1).await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        wait_for_cancellation_attempts(&orch, 0).await;
        assert!(
            !is_process_alive(child.0.id()),
            "caller abort abandoned the owned hook"
        );
        assert!(history.active_build(build.id).is_none());
        let recent = history.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].id, build.id);
        assert_eq!(
            recent[0].cancellation.as_ref().unwrap().final_state,
            "completed"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancellation_ownership_completed_before_dispatch_does_not_signal_stale_hook() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        let child = CancellationOwnedChild(
            std::process::Command::new("/bin/sleep")
                .arg("60")
                .spawn()
                .unwrap(),
        );
        let history = Arc::new(BuildHistory::new(100));
        let build = history.start_active_build(
            "completion-race".to_owned(),
            "no-remote-work".to_owned(),
            "fixture".to_owned(),
            child.0.id(),
            0,
            rch_common::BuildLocation::Remote,
        );
        let ctx = make_test_context(WorkerPool::new(), history.clone());
        let orch = CancellationOrchestrator::new(test_config(), test_events());
        let mut request = Box::pin(orch.cancel_build(&ctx, build.id, CancelReason::User, true));
        // Poll admission without yielding to the newly spawned owner task.
        poll_fn(|cx| {
            assert!(request.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(
            history
                .finish_active_build(build.id, 0, None, None, None)
                .is_some()
        );
        let response = request.await;
        assert_eq!(response.status, "error");
        assert_eq!(response.slots_released, 0);
        assert!(
            is_process_alive(child.0.id()),
            "signalled a completed build's stale hook"
        );
        assert!(orch.active_cancellations().await.is_empty());
        assert!(
            history
                .recent(10)
                .iter()
                .all(|record| record.cancellation.is_none())
        );
    }

    #[tokio::test]
    async fn worker_zero_bytes_free_detects_exhausted_mounts_only() {
        let pool = WorkerPool::new();
        let worker_id = rch_common::WorkerId::new("enospc-worker");
        pool.add_worker(rch_common::WorkerConfig {
            id: worker_id.clone(),
            total_slots: 2,
            ..Default::default()
        })
        .await;
        assert!(!worker_zero_bytes_free(&pool, "unknown-worker").await);
        assert!(!worker_zero_bytes_free(&pool, worker_id.as_str()).await);

        let worker = pool.get(&worker_id).await.unwrap();
        let mut caps = rch_common::WorkerCapabilities {
            disk_free_gb: Some(10.0),
            build_disk_free_gb: Some(10.0),
            tmp_disk_free_gb: Some(2.0),
            ..Default::default()
        };
        worker.set_capabilities(caps.clone()).await;
        assert!(!worker_zero_bytes_free(&pool, worker_id.as_str()).await);

        caps.build_disk_free_gb = Some(0.0);
        worker.set_capabilities(caps.clone()).await;
        assert!(worker_zero_bytes_free(&pool, worker_id.as_str()).await);

        caps.build_disk_free_gb = Some(5.0);
        caps.tmp_disk_free_gb = Some(0.0);
        worker.set_capabilities(caps.clone()).await;
        assert!(worker_zero_bytes_free(&pool, worker_id.as_str()).await);

        caps.tmp_disk_free_gb = Some(f64::NAN);
        worker.set_capabilities(caps).await;
        assert!(!worker_zero_bytes_free(&pool, worker_id.as_str()).await);
    }
}
