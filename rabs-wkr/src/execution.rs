//! Session-owned blocking execution and monotonic cancellation (S5/G008).
//!
//! The worker's Asupersync reactor must remain available while a compiler
//! runs. One owned thread performs blocking sandbox/process/drain work;
//! completion wakes the reactor. Dropping its owner requests cancellation
//! and JOINS, never detaches a compiler that may still mutate its workspace.
//! The executor must cooperate through `ExecutionControl::reason`.

mod preview;
pub use preview::{OUTPUT_PREVIEW_VERSION, output_preview_reply};
use rabs_asupersync::stream_drain::preview::LiveOutputPreview;
use rabs_protocol::lease_semantics::{RequestExecutionLease, RequestExecutionLeaseIdentity};
use std::future::poll_fn;
use std::io;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::artifacts::{ArtifactPlan, CapturedArtifacts};
use crate::output::CapturedOutputs;
use crate::result_spool::RetentionTarget;
use crate::session::ExecResult;

/// Default worker-local upper bound; a request may shorten, never extend it.
pub const DEFAULT_EXECUTION_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Why an execution stopped other than by the compiler's natural exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StopReason {
    /// Explicit cancellation of this request, not of another request's PID.
    Cancelled = 1,
    /// The worker's monotonic execution budget expired.
    DeadlineExceeded = 2,
    /// The session owner disappeared or the coordinator connection failed.
    SessionLost = 3,
    /// The request's worker-local execution lease expired without renewal.
    LeaseExpired = 4,
}

impl StopReason {
    /// Stable wire label; these are never deterministic compiler failures.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::DeadlineExceeded => "deadline-exceeded",
            Self::SessionLost => "session-lost",
            Self::LeaseExpired => "lease-expired",
        }
    }

    /// Non-success compatibility exit. The typed reason is authoritative;
    /// even a compiler trapping TERM and exiting zero remains interrupted.
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Cancelled => 130,
            Self::DeadlineExceeded => 124,
            Self::SessionLost => 125,
            Self::LeaseExpired => 125,
        }
    }

    fn from_state(state: u8) -> Option<Self> {
        match state & !FINISHED {
            1 => Some(Self::Cancelled),
            2 => Some(Self::DeadlineExceeded),
            3 => Some(Self::SessionLost),
            4 => Some(Self::LeaseExpired),
            _ => None,
        }
    }
}

const RUNNING: u8 = 0;
// Completion is independent of the stop reason. A cancelled execution must
// become just as immutable as a naturally completed one, without erasing why
// it stopped. The high bit leaves every typed stop reason independently intact.
const FINISHED: u8 = 0x80;

const EXECUTION_UNTRACKED: u8 = 0;
const EXECUTION_PREPARING: u8 = 1;
const EXECUTION_POSSIBLY_STARTED: u8 = 2;
const EXECUTION_PROVEN_UNSTARTED: u8 = 3;

/// Local evidence that this exact admitted request never started its workload.
/// Only a failed constructor or a joined native execution owner can issue it;
/// a wire field, exit code or `executed: false` is not equivalent evidence.
#[derive(Debug)]
pub struct UnstartedExecution {
    request_id: u64,
}

impl UnstartedExecution {
    #[must_use]
    pub fn matches(&self, request_id: u64) -> bool {
        self.request_id == request_id
    }
}

#[derive(Debug)]
struct UnstartedLaunch {
    request_id: u64,
    error: io::Error,
}

impl std::fmt::Display for UnstartedLaunch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, formatter)
    }
}

impl std::error::Error for UnstartedLaunch {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

fn unstarted_launch(request_id: u64, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), UnstartedLaunch { request_id, error })
}

/// Inspect only the constructor's private error type, never error text or an
/// OS error code. The caller must bind the proof to its current admission.
#[must_use]
pub fn unstarted_launch_proof(error: &io::Error) -> Option<UnstartedExecution> {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<UnstartedLaunch>())
        .map(|failure| UnstartedExecution {
            request_id: failure.request_id,
        })
}

/// One exclusive native invocation. Preparation errors remain uncertain:
/// helpers may have started processes even though the workload did not start.
pub(crate) struct NativeExecution<'a> {
    phase: &'a AtomicU8,
    exclusive: bool,
}

impl NativeExecution<'_> {
    pub(crate) fn admitted(&self) -> bool {
        self.exclusive
    }

    /// Call only before helpers run, or at an explicit cancellation boundary
    /// after every preparation helper has successfully settled. The joined
    /// task additionally proves all remaining local owners have been dropped.
    pub(crate) fn refuse_unstarted(&self) {
        if self.exclusive {
            let _ = self.phase.compare_exchange(
                EXECUTION_PREPARING,
                EXECUTION_PROVEN_UNSTARTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }

    /// Cross the uncertain boundary BEFORE attempting process creation. Even
    /// a failed spawn can have created a child; only its supervisor may prove
    /// cleanup after this point.
    pub(crate) fn spawning(&self) {
        self.phase
            .store(EXECUTION_POSSIBLY_STARTED, Ordering::Release);
    }
}

#[derive(Debug, Default)]
struct OutputCapture {
    requested: bool,
    result: Option<Result<CapturedOutputs, String>>,
}

#[derive(Debug, Default)]
struct ArtifactCapture {
    plan: Option<ArtifactPlan>,
    result: Option<Result<CapturedArtifacts, String>>,
}

#[derive(Debug)]
struct ExecutionLease {
    origin: Instant,
    lease: RequestExecutionLease,
}

impl ExecutionLease {
    fn own_millis(&self, now: Instant) -> Option<u64> {
        u64::try_from(now.checked_duration_since(self.origin)?.as_millis()).ok()
    }

    fn live(&mut self, now: Instant) -> bool {
        self.own_millis(now)
            .is_some_and(|millis| self.lease.live(millis).is_ok())
    }
}

/// Per-execution control, with no PID or other process-global authority.
/// The first stop reason wins; completion fences all later cancellation.
#[derive(Debug, Clone)]
pub struct ExecutionControl {
    state: Arc<AtomicU8>,
    execution_phase: Arc<AtomicU8>,
    deadline: Instant,
    lease: Arc<Mutex<Option<ExecutionLease>>>,
    output: Arc<Mutex<OutputCapture>>,
    artifacts: Arc<Mutex<ArtifactCapture>>,
    target_seed: Arc<Mutex<Option<crate::target_cache::PendingTargetSeed>>>,
    artifact_input_cache: Arc<Mutex<Option<crate::source_transfer::SourceCache>>>,
    preview: Arc<LiveOutputPreview>,
    pub(crate) metadata_prefetch: Arc<crate::metadata_prefetch::MetadataPrefetch>,
}

impl ExecutionControl {
    /// Start a finite local budget. Wall-clock jumps cannot extend it.
    pub fn new(timeout: Duration) -> io::Result<Self> {
        Self::new_at(timeout, None, Instant::now())
    }

    /// Arm the exact admitted request's lease before its executor thread starts.
    /// Renewals extend only this lease; the hard execution timeout stays fixed.
    pub fn new_with_lease(
        timeout: Duration,
        identity: RequestExecutionLeaseIdentity,
        ttl_ms: u64,
    ) -> io::Result<Self> {
        Self::new_at(timeout, Some((identity, ttl_ms)), Instant::now())
    }

    fn new_at(
        timeout: Duration,
        lease: Option<(RequestExecutionLeaseIdentity, u64)>,
        now: Instant,
    ) -> io::Result<Self> {
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero execution timeout",
            ));
        }
        let deadline = now.checked_add(timeout).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "execution timeout overflow")
        })?;
        let lease = lease
            .map(|(identity, ttl_ms)| {
                RequestExecutionLease::new(identity, ttl_ms, 0)
                    .map(|lease| ExecutionLease { origin: now, lease })
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("execution lease: {error:?}"),
                        )
                    })
            })
            .transpose()?;
        Ok(Self {
            state: Arc::new(AtomicU8::new(RUNNING)),
            execution_phase: Arc::new(AtomicU8::new(EXECUTION_UNTRACKED)),
            deadline,
            lease: Arc::new(Mutex::new(lease)),
            output: Arc::new(Mutex::new(OutputCapture::default())),
            artifacts: Arc::new(Mutex::new(ArtifactCapture::default())),
            target_seed: Arc::new(Mutex::new(None)),
            artifact_input_cache: Arc::new(Mutex::new(None)),
            preview: Arc::new(LiveOutputPreview::default()),
            metadata_prefetch: Arc::new(crate::metadata_prefetch::MetadataPrefetch::default()),
        })
    }

    pub(crate) fn native_execution(&self) -> NativeExecution<'_> {
        let exclusive = self.state.load(Ordering::Acquire) & FINISHED == 0
            && self
                .execution_phase
                .compare_exchange(
                    EXECUTION_UNTRACKED,
                    EXECUTION_PREPARING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok();
        if !exclusive {
            // A reused or concurrent execution context cannot borrow evidence
            // from the earlier invocation, including an earlier refusal.
            self.execution_phase
                .store(EXECUTION_POSSIBLY_STARTED, Ordering::Release);
        }
        NativeExecution {
            phase: &self.execution_phase,
            exclusive,
        }
    }

    /// Request a stop. False means another stop or completion already won.
    pub fn cancel(&self, reason: StopReason) -> bool {
        let mut lease = self.lease.lock().unwrap_or_else(|e| e.into_inner());
        let accepted = self
            .state
            .compare_exchange(RUNNING, reason as u8, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if accepted && let Some(lease) = lease.as_mut() {
            let _ = lease.lease.close();
        }
        accepted
    }

    /// Observe cancellation, recording expiry on the first expired poll.
    #[must_use]
    pub fn reason(&self) -> Option<StopReason> {
        let mut lease = self.lease.lock().unwrap_or_else(|e| e.into_inner());
        self.observe_reason(&mut lease, Instant::now())
    }

    fn observe_reason(
        &self,
        lease: &mut Option<ExecutionLease>,
        now: Instant,
    ) -> Option<StopReason> {
        if self.state.load(Ordering::Acquire) == RUNNING {
            let reason = if now >= self.deadline {
                Some(StopReason::DeadlineExceeded)
            } else if lease.as_mut().is_some_and(|lease| !lease.live(now)) {
                Some(StopReason::LeaseExpired)
            } else {
                None
            };
            if let Some(reason) = reason {
                self.state.store(reason as u8, Ordering::Release);
                if let Some(lease) = lease.as_mut() {
                    let _ = lease.lease.close();
                }
            }
        }
        StopReason::from_state(self.state.load(Ordering::Acquire))
    }

    /// Renew only the existing request-bound lease. A stale sequence, terminal
    /// execution, expired lease, or elapsed hard timeout can never be revived.
    pub fn renew_execution_lease(&self, sequence: u64) -> bool {
        let mut lease = self.lease.lock().unwrap_or_else(|e| e.into_inner());
        self.renew_lease_at(&mut lease, sequence, Instant::now())
    }

    fn renew_lease_at(
        &self,
        lease: &mut Option<ExecutionLease>,
        sequence: u64,
        now: Instant,
    ) -> bool {
        if self.observe_reason(lease, now).is_some()
            || self.state.load(Ordering::Acquire) != RUNNING
        {
            return false;
        }
        let Some(lease) = lease.as_mut() else {
            return false;
        };
        let identity = *lease.lease.identity();
        let renewed = lease
            .own_millis(now)
            .is_some_and(|millis| lease.lease.renew(&identity, sequence, millis).is_ok());
        if !renewed && lease.lease.is_closed() {
            self.state
                .store(StopReason::LeaseExpired as u8, Ordering::Release);
        }
        renewed
    }

    /// Enable complete output capture before invoking the executor. Digest-only
    /// callers do not pay for the additional disk snapshots. This is local
    /// execution configuration, not authority to open an arbitrary remote path.
    /// Requests after the frozen result frontier have no effect.
    pub fn request_output_capture(&self) {
        let mut output = self.output.lock().unwrap_or_else(|e| e.into_inner());
        if self.state.load(Ordering::Acquire) & FINISHED == 0 {
            output.requested = true;
        }
    }

    /// Select optional private metadata prefetch before invoking the executor.
    /// This cannot authorize artifact publication or a Cargo notification.
    pub fn request_metadata_prefetch(&self) {
        if self.state.load(Ordering::Acquire) == RUNNING {
            self.metadata_prefetch.select();
        }
    }

    /// Whether the owner requested readable output as well as digests.
    #[must_use]
    pub fn output_capture_requested(&self) -> bool {
        self.output
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .requested
    }

    /// Attach a complete capture (or a precise capture failure) exactly once.
    /// Interrupted executions may still attach their pre-kill diagnostics,
    /// but only BEFORE the owner freezes the result frontier.
    /// The task validates the captured digests against its final ExecResult.
    pub fn retain_outputs(&self, capture: Result<CapturedOutputs, String>) -> io::Result<()> {
        let mut output = self.output.lock().unwrap_or_else(|e| e.into_inner());
        if output.result.is_some() || self.state.load(Ordering::Acquire) & FINISHED != 0 {
            return Err(io::Error::other("output capture already completed"));
        }
        output.requested = true;
        output.result = Some(capture);
        Ok(())
    }

    fn take_outputs(&self) -> Option<Result<CapturedOutputs, String>> {
        self.output
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .result
            .take()
    }

    /// Configure the exact artifact declaration before the executor starts.
    /// A second configuration cannot silently replace the first contract.
    fn request_artifacts(&self, plan: ArtifactPlan) -> io::Result<()> {
        let mut artifacts = self.artifacts.lock().unwrap_or_else(|e| e.into_inner());
        if artifacts.plan.is_some() || self.state.load(Ordering::Acquire) != RUNNING {
            return Err(io::Error::other("artifact declaration already fixed"));
        }
        artifacts.plan = Some(plan);
        Ok(())
    }

    /// The validated contract used to construct the canonical output mount.
    #[must_use]
    pub fn artifact_plan(&self) -> Option<ArtifactPlan> {
        self.artifacts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .plan
            .clone()
    }

    /// Retain a complete offer or its capture failure, bound to this execution's
    /// declaration. The result frontier independently rejects missing artifacts.
    pub fn retain_artifacts(&self, capture: Result<CapturedArtifacts, String>) -> io::Result<()> {
        let mut artifacts = self.artifacts.lock().unwrap_or_else(|e| e.into_inner());
        if artifacts.plan.is_none()
            || artifacts.result.is_some()
            || self.state.load(Ordering::Acquire) & FINISHED != 0
        {
            return Err(io::Error::other(
                "artifact capture not requested or already completed",
            ));
        }
        if capture
            .as_ref()
            .is_ok_and(|bundle| Some(bundle.plan()) != artifacts.plan.as_ref())
        {
            return Err(io::Error::other(
                "artifact capture does not match declaration",
            ));
        }
        artifacts.result = Some(capture);
        Ok(())
    }

    /// Keep optional hot state private until completion validates cleanup,
    /// diagnostics, artifacts and the frozen interruption frontier together.
    pub(crate) fn retain_target_seed(
        &self,
        seed: crate::target_cache::PendingTargetSeed,
    ) -> io::Result<()> {
        let mut pending = self
            .target_seed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if pending.is_some() || self.state.load(Ordering::Acquire) & FINISHED != 0 {
            return Err(io::Error::other("target state already completed"));
        }
        *pending = Some(seed);
        Ok(())
    }

    /// Select the admitted source owner's optional byte cache. This retains
    /// no output yet: complete_result must first validate the frozen successful
    /// result, including its diagnostics, exact artifacts and process cleanup.
    pub(crate) fn retain_artifact_input_cache(
        &self,
        cache: crate::source_transfer::SourceCache,
    ) -> io::Result<()> {
        let mut selected = self
            .artifact_input_cache
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if selected.is_some() || self.state.load(Ordering::Acquire) != RUNNING {
            return Err(io::Error::other(
                "artifact input reuse already fixed or completed",
            ));
        }
        *selected = Some(cache);
        Ok(())
    }

    /// Freeze the result frontier, including interrupted executions. Retain
    /// the first stop reason while rejecting all later capture writes. Taking
    /// the capture locks in one fixed order makes the freeze atomic relative
    /// to their check-and-attach operations, not just to cancellation.
    pub(crate) fn finish(&self) -> Option<StopReason> {
        let _output = self.output.lock().unwrap_or_else(|e| e.into_inner());
        let _artifacts = self.artifacts.lock().unwrap_or_else(|e| e.into_inner());
        let _target_seed = self.target_seed.lock().unwrap_or_else(|e| e.into_inner());
        let _artifact_input_cache = self
            .artifact_input_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut lease = self.lease.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.observe_reason(&mut lease, Instant::now());
        if let Some(lease) = lease.as_mut() {
            let _ = lease.lease.close();
        }
        StopReason::from_state(self.state.fetch_or(FINISHED, Ordering::AcqRel))
    }
}

/// Completion is available only after the executor's process/drain cleanup.
#[derive(Debug)]
pub struct ExecutionCompletion {
    /// The real captured result, with a nonzero exit on interrupted work.
    pub result: ExecResult,
    /// Typed interruption, independent of the compiler's exit-code convention.
    pub stop_reason: Option<StopReason>,
    /// Complete readable streams when capture was requested and execution ran.
    /// Ownership transfers to the session, not to process-global path names.
    pub outputs: Option<CapturedOutputs>,
    /// Exact declared artifacts of a successful, uninterrupted, cleaned execution.
    /// Failed/cancelled work never returns partial artifact offers.
    pub artifacts: Option<CapturedArtifacts>,
}

fn complete_result(
    control: &ExecutionControl,
    mut result: ExecResult,
    stop_reason: Option<StopReason>,
) -> Result<ExecutionCompletion, String> {
    // Taking ownership immediately also releases the reservation on every
    // error/early return. Only the seed's exact normal native exit can publish;
    // interruptions and invalid completions cannot retain private hot state.
    let target_seed = control
        .target_seed
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take();
    let artifact_input_cache = control
        .artifact_input_cache
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take();
    // Process cleanup is a prerequisite for EVERY completion, including
    // digest-only requests, compiler failures and interrupted executions.
    // Otherwise a resumable result can outlive children that still mutate
    // the supposedly finished workspace. This check precedes retention.
    if result.residual_group_members != 0 {
        return Err("execution cleanup left residual process-group members".to_owned());
    }
    if result.executed && !(0..=255).contains(&result.exit_code) {
        return Err("executor returned an invalid exit status".to_owned());
    }
    if !result.executed && result.exit_code == 0 {
        return Err("unexecuted request cannot report successful completion".to_owned());
    }
    if let Some(reason) = stop_reason {
        result.exit_code = reason.exit_code();
    }
    let outputs = match control.take_outputs() {
        Some(Ok(outputs))
            if outputs.stdout.sha256() == result.stdout_sha256
                && outputs.stderr.sha256() == result.stderr_sha256 =>
        {
            Some(outputs)
        }
        Some(Ok(_)) => return Err("output capture does not match result digests".to_owned()),
        Some(Err(error)) => return Err(format!("output capture failed: {error}")),
        None if control.output_capture_requested() && result.executed => {
            return Err("executor omitted requested output capture".to_owned());
        }
        None => None,
    };
    let mut capture = control.artifacts.lock().unwrap_or_else(|e| e.into_inner());
    let captured = capture.result.take();
    let mut artifacts = if capture.plan.is_some()
        && result.executed
        && result.exit_code == 0
        && stop_reason.is_none()
    {
        match captured {
            Some(Ok(artifacts)) if Some(artifacts.plan()) == capture.plan.as_ref() => {
                Some(artifacts)
            }
            Some(Ok(_)) => return Err("artifact capture does not match declaration".to_owned()),
            Some(Err(error)) => return Err(format!("artifact capture failed: {error}")),
            None => return Err("executor omitted requested artifact capture".to_owned()),
        }
    } else {
        // Do not offer partially compiled objects even if an executor attached
        // them before cancellation won. Diagnostics remain available separately.
        None
    };
    drop(capture);
    if result.executed
        && result.exit_code == 0
        && stop_reason.is_none()
        && control.state.load(Ordering::Acquire) == FINISHED
        && let (Some(cache), Some(artifacts)) = (artifact_input_cache, artifacts.as_mut())
    {
        // This runs on the existing blocking execution owner, after freezing
        // cancellation and all successful-result checks. Cache failure remains
        // optional: the original captured result is still delivered normally.
        // A short optional-I/O budget, capped by the original execution
        // deadline, bounds retention before the original result is delivered.
        match artifacts.seed_source_cache(&cache, control.deadline) {
            Ok(stored) if stored != 0 => eprintln!(
                "{}",
                serde_json::json!({"kind":"worker-artifact-inputs-retained",
                    "request_id":result.request_id, "objects":stored}),
            ),
            Ok(_) => {}
            Err(error) => eprintln!(
                "{}",
                serde_json::json!({"kind":"worker-artifact-input-reuse-refused",
                    "request_id":result.request_id, "error":error.to_string()}),
            ),
        }
    }
    if result.executed
        && stop_reason.is_none()
        && control.state.load(Ordering::Acquire) == FINISHED
        && let Some(seed) = target_seed
        && seed.matches_completion(result.request_id, result.exit_code, artifacts.is_some())
    {
        seed.publish();
    }
    Ok(ExecutionCompletion {
        result,
        stop_reason,
        outputs,
        artifacts,
    })
}

#[derive(Default)]
struct CompletionState {
    result: Option<Result<ExecutionCompletion, String>>,
    unstarted: bool,
    retained_result_digest: Option<String>,
    waker: Option<Waker>,
}

/// One non-clone owner for a running sandbox execution. Session admission
/// permits only one at a time; no unbounded queue or detached work is hidden here.
pub struct ExecutionTask {
    request_id: u64,
    control: ExecutionControl,
    state: Arc<Mutex<CompletionState>>,
    thread: Option<JoinHandle<()>>,
    completed: bool,
    unstarted: bool,
}

impl ExecutionTask {
    /// One bounded prefetched chunk from this still-running execution. The
    /// session polls completion and incoming controls before this optional lane.
    pub fn poll_metadata_prefetch(&self, cx: &mut Context<'_>) -> Poll<serde_json::Value> {
        if self.control.reason().is_some() || self.control.state.load(Ordering::Acquire) != RUNNING
        {
            return Poll::Pending;
        }
        self.control
            .metadata_prefetch
            .poll_chunk(self.request_id, cx)
    }

    /// Spawn a cooperating blocking executor. Thread creation failures do not
    /// admit work. Panics become typed execution errors, never successful offers.
    pub fn spawn(
        request_id: u64,
        timeout: Duration,
        execute: impl FnOnce(ExecutionControl) -> ExecResult + Send + 'static,
    ) -> io::Result<Self> {
        let control =
            ExecutionControl::new(timeout).map_err(|error| unstarted_launch(request_id, error))?;
        Self::spawn_controlled(request_id, control, None, execute)
    }

    /// Fix the artifact contract BEFORE spawning, so even a very fast executor
    /// cannot finish before its output requirements are registered.
    pub fn spawn_with_artifacts(
        request_id: u64,
        timeout: Duration,
        artifacts: ArtifactPlan,
        execute: impl FnOnce(ExecutionControl) -> ExecResult + Send + 'static,
    ) -> io::Result<Self> {
        let control =
            ExecutionControl::new(timeout).map_err(|error| unstarted_launch(request_id, error))?;
        control
            .request_artifacts(artifacts)
            .map_err(|error| unstarted_launch(request_id, error))?;
        Self::spawn_controlled(request_id, control, None, execute)
    }

    /// Production delivery with an optional durable result sink. Sealing runs on
    /// the SAME blocking owner after process cleanup, never on the control loop.
    /// A seal failure cannot become a successful or resumable completion.
    pub fn spawn_for_delivery(
        request_id: u64,
        timeout: Duration,
        artifacts: Option<ArtifactPlan>,
        retention: Option<RetentionTarget>,
        execute: impl FnOnce(ExecutionControl) -> ExecResult + Send + 'static,
    ) -> io::Result<Self> {
        Self::spawn_for_delivery_with_lease(
            request_id, timeout, artifacts, retention, None, execute,
        )
    }

    /// Production delivery with the authenticated session's exact execution
    /// lease. It is validated and armed before any executor thread can run.
    pub fn spawn_for_delivery_with_lease(
        request_id: u64,
        timeout: Duration,
        artifacts: Option<ArtifactPlan>,
        retention: Option<RetentionTarget>,
        lease: Option<(RequestExecutionLeaseIdentity, u64)>,
        execute: impl FnOnce(ExecutionControl) -> ExecResult + Send + 'static,
    ) -> io::Result<Self> {
        let prepared = (|| {
            let control = match lease {
                Some((identity, ttl_ms)) => {
                    if identity.request_id != request_id {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "execution lease request differs from task",
                        ));
                    }
                    ExecutionControl::new_with_lease(timeout, identity, ttl_ms)?
                }
                None => ExecutionControl::new(timeout)?,
            };
            if let Some(plan) = artifacts {
                control.request_artifacts(plan)?;
            }
            if retention.is_some() {
                control.request_output_capture();
            }
            Ok(control)
        })();
        let control = prepared.map_err(|error| unstarted_launch(request_id, error))?;
        Self::spawn_controlled(request_id, control, retention, execute)
    }

    /// Construct the admitted journal's retention sink before starting any
    /// executor. A storage refusal here carries the same no-execution proof as
    /// thread creation failure; callers cannot supply an arbitrary preparation
    /// callback that might itself have started work.
    pub fn spawn_for_journaled_delivery(
        request_id: u64,
        timeout: Duration,
        artifacts: Option<ArtifactPlan>,
        retention: Option<(&std::path::Path, crate::result_spool::ResultRecipient)>,
        lease: Option<(RequestExecutionLeaseIdentity, u64)>,
        execute: impl FnOnce(ExecutionControl) -> ExecResult + Send + 'static,
    ) -> io::Result<Self> {
        let retention = retention
            .map(|(root, recipient)| RetentionTarget::from_admitted(root, request_id, recipient))
            .transpose()
            .map_err(|error| unstarted_launch(request_id, error))?;
        Self::spawn_for_delivery_with_lease(
            request_id, timeout, artifacts, retention, lease, execute,
        )
    }

    fn spawn_controlled(
        request_id: u64,
        control: ExecutionControl,
        retention: Option<RetentionTarget>,
        execute: impl FnOnce(ExecutionControl) -> ExecResult + Send + 'static,
    ) -> io::Result<Self> {
        let state = Arc::new(Mutex::new(CompletionState::default()));
        let worker_control = control.clone();
        let worker_state = Arc::clone(&state);
        let thread = std::thread::Builder::new()
            .name(format!("rabs-exec-{request_id}"))
            .spawn(move || {
                let mut returned_unstarted = false;
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let result = execute(worker_control.clone());
                    let stop_reason = worker_control.finish();
                    if result.request_id != request_id {
                        return Err("executor returned a different request identity".to_owned());
                    }
                    returned_unstarted = !result.executed
                        && result.exit_code != 0
                        && result.residual_group_members == 0
                        && worker_control.execution_phase.load(Ordering::Acquire)
                            == EXECUTION_PROVEN_UNSTARTED;
                    let mut completion = complete_result(&worker_control, result, stop_reason)?;
                    let retained = match retention {
                        Some(target) if completion.result.executed => Some(
                            target
                                .seal(&mut completion)
                                .map_err(|error| format!("result retention failed: {error}"))?,
                        ),
                        _ => None,
                    };
                    Ok((completion, retained))
                }));
                let _ = worker_control.finish();
                let unstarted = outcome.is_ok()
                    && returned_unstarted
                    && worker_control.execution_phase.load(Ordering::Acquire)
                        == EXECUTION_PROVEN_UNSTARTED;
                let (result, retained_result_digest) = match outcome {
                    Ok(Ok((completion, retained))) => (Ok(completion), retained),
                    Ok(Err(error)) => (Err(error), None),
                    Err(_) => (Err("execution thread panicked".to_owned()), None),
                };
                let waker = {
                    let mut state = worker_state.lock().unwrap_or_else(|e| e.into_inner());
                    state.result = Some(result);
                    state.unstarted = unstarted;
                    state.retained_result_digest = retained_result_digest;
                    state.waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            })
            .map_err(|error| unstarted_launch(request_id, error))?;
        Ok(Self {
            request_id,
            control,
            state,
            thread: Some(thread),
            completed: false,
            unstarted: false,
        })
    }

    /// Session-scoped identity; cancellations must match this exactly.
    #[must_use]
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Available only after the actual executor thread joined successfully.
    /// Generic executors, panics, reused controls and all spawn attempts remain
    /// uncertain unless their ordinary process/drain completion proves cleanup.
    #[must_use]
    pub fn unstarted_execution(&self) -> Option<UnstartedExecution> {
        (self.completed
            && self.unstarted
            && self.control.execution_phase.load(Ordering::Acquire) == EXECUTION_PROVEN_UNSTARTED)
            .then_some(UnstartedExecution {
                request_id: self.request_id,
            })
    }

    /// Present only after complete bytes and their seal are durably stored.
    /// The session must commit this digest to its journal before sending output.
    #[must_use]
    pub fn retained_result_digest(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retained_result_digest
            .clone()
    }

    /// Request cancellation without blocking the reactor on process cleanup.
    pub fn cancel(&self, reason: StopReason) -> bool {
        self.control.cancel(reason)
    }

    /// The session validates the incoming lease identity before calling this
    /// method. The control retains that identity and enforces sequence/expiry.
    pub fn renew_execution_lease(&self, sequence: u64) -> bool {
        self.control.renew_execution_lease(sequence)
    }

    /// Poll completion alongside incoming control frames. Registers the waker
    /// under the same mutex as publication, so no completion wakeup is lost.
    pub fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ExecutionCompletion, String>> {
        if self.completed {
            return Poll::Ready(Err("execution completion already consumed".to_owned()));
        }
        let (result, unstarted) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(result) = state.result.take() {
                (result, state.unstarted)
            } else {
                state.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        };
        self.completed = true;
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            return Poll::Ready(Err("execution owner thread failed".to_owned()));
        }
        self.unstarted = unstarted;
        Poll::Ready(result)
    }

    /// Await cleanup without monopolizing the async runtime thread.
    pub async fn wait(&mut self) -> Result<ExecutionCompletion, String> {
        poll_fn(|cx| self.poll_completion(cx)).await
    }
}

impl Drop for ExecutionTask {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            // Exceptional future-drop/shutdown path. Normal disconnect handling
            // calls cancel + wait asynchronously before reaching this guard.
            self.control.cancel(StopReason::SessionLost);
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::task::Wake;

    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    fn wait(task: &mut ExecutionTask) -> Result<ExecutionCompletion, String> {
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match task.poll_completion(&mut cx) {
                Poll::Ready(result) => return result,
                Poll::Pending => {
                    assert!(Instant::now() < deadline, "execution test timed out");
                    std::thread::park_timeout(Duration::from_millis(100));
                }
            }
        }
    }

    fn result(request_id: u64) -> ExecResult {
        ExecResult {
            request_id,
            exit_code: 0,
            stdout_sha256: crate::session::sha256_hex(b"output"),
            stderr_sha256: crate::session::sha256_hex(b""),
            executed: true,
            residual_group_members: 0,
            stdout_spill_bytes: 0,
            stderr_spill_bytes: 0,
            stdout_spill_path: None,
            stderr_spill_path: None,
        }
    }

    #[test]
    fn unstarted_launch_proof_binds_constructor_and_retention_failures() {
        use std::os::unix::fs::PermissionsExt;
        let error = ExecutionTask::spawn(301, Duration::ZERO, |_| {
            panic!("a refused constructor must not run the executor")
        })
        .err()
        .expect("zero budget refuses before thread creation");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let proof = unstarted_launch_proof(&error).expect("trusted constructor proof");
        assert!(proof.matches(301));
        assert!(!proof.matches(302));
        assert!(
            unstarted_launch_proof(&io::Error::new(error.kind(), error.to_string())).is_none(),
            "matching text and error kind are not cleanup evidence"
        );

        // Retention setup refuses a non-private root before it reads the
        // journal; do not inherit privacy from the host umask.
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let error = ExecutionTask::spawn_for_journaled_delivery(
            302,
            Duration::from_secs(5),
            None,
            Some((
                root.path(),
                crate::result_spool::ResultRecipient::TlsSpki([7; 32]),
            )),
            None,
            |_| panic!("missing admitted retention state must not run the executor"),
        )
        .err()
        .expect("retention setup reads a real missing journal");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let proof = unstarted_launch_proof(&error).expect("trusted retention proof");
        assert!(proof.matches(302));
        assert!(!proof.matches(301));
    }

    #[test]
    fn unstarted_task_proof_requires_explicit_native_boundary_and_join() {
        for (index, scenario) in [
            "safe",
            "generic",
            "preparation-error",
            "spawn-attempted",
            "reused-context",
            "panic",
            "wrong-result-id",
        ]
        .into_iter()
        .enumerate()
        {
            let request_id = 310 + index as u64;
            let mut task =
                ExecutionTask::spawn(request_id, Duration::from_secs(5), move |control| {
                    if scenario != "generic" {
                        let execution = control.native_execution();
                        assert!(execution.admitted());
                        match scenario {
                            "safe" | "wrong-result-id" => execution.refuse_unstarted(),
                            "preparation-error" => {
                                control
                                    .retain_outputs(Err("helper cleanup is uncertain".to_owned()))
                                    .unwrap();
                            }
                            "spawn-attempted" => {
                                execution.spawning();
                                execution.refuse_unstarted();
                            }
                            "reused-context" => {
                                execution.refuse_unstarted();
                                let reused = control.native_execution();
                                assert!(!reused.admitted());
                                reused.refuse_unstarted();
                            }
                            "panic" => {
                                execution.refuse_unstarted();
                                panic!("an unwind cannot attest completed preparation cleanup");
                            }
                            _ => unreachable!(),
                        }
                    }
                    let mut failed = result(if scenario == "wrong-result-id" {
                        request_id + 1
                    } else {
                        request_id
                    });
                    failed.executed = false;
                    failed.exit_code = -1;
                    failed
                })
                .unwrap();
            assert!(task.unstarted_execution().is_none(), "{scenario}");
            let completed = wait(&mut task);
            if scenario == "safe" {
                assert!(!completed.unwrap().result.executed);
                let proof = task.unstarted_execution().expect("joined native refusal");
                assert!(proof.matches(request_id));
                assert!(!proof.matches(request_id + 1));
            } else {
                assert!(task.unstarted_execution().is_none(), "{scenario}");
                if matches!(scenario, "preparation-error" | "panic" | "wrong-result-id") {
                    assert!(completed.is_err(), "{scenario}");
                }
            }
        }
    }

    fn lease_identity(request_id: u64) -> RequestExecutionLeaseIdentity {
        RequestExecutionLeaseIdentity {
            session_id: 11,
            lease_id: 12,
            request_id,
            request_sha256: [3; 32],
            boot_generation: 4,
            incarnation: 5,
        }
    }

    fn observe_at(control: &ExecutionControl, now: Instant) -> Option<StopReason> {
        let mut lease = control.lease.lock().unwrap();
        control.observe_reason(&mut lease, now)
    }

    fn renew_at(control: &ExecutionControl, sequence: u64, now: Instant) -> bool {
        let mut lease = control.lease.lock().unwrap();
        control.renew_lease_at(&mut lease, sequence, now)
    }

    #[test]
    fn execution_lease_renews_before_boundary_but_replay_and_expiry_never_rearm() {
        let origin = Instant::now();
        let control = ExecutionControl::new_at(
            Duration::from_secs(10),
            Some((lease_identity(40), 1_000)),
            origin,
        )
        .unwrap();
        assert_eq!(
            observe_at(&control, origin + Duration::from_millis(999)),
            None
        );
        assert!(!renew_at(&control, 0, origin + Duration::from_millis(999)));
        assert!(renew_at(&control, 1, origin + Duration::from_millis(999)));
        assert_eq!(
            observe_at(&control, origin + Duration::from_millis(1_998)),
            None
        );
        assert!(!renew_at(
            &control,
            1,
            origin + Duration::from_millis(1_998)
        ));
        assert!(!renew_at(
            &control,
            0,
            origin + Duration::from_millis(1_998)
        ));
        assert!(!renew_at(
            &control,
            2,
            origin + Duration::from_millis(1_999)
        ));
        assert_eq!(control.reason(), Some(StopReason::LeaseExpired));
        assert!(!renew_at(&control, 3, origin + Duration::from_secs(5)));
        assert_eq!(control.finish(), Some(StopReason::LeaseExpired));
        assert_eq!(control.finish(), Some(StopReason::LeaseExpired));
        assert_eq!(
            control.state.load(Ordering::Acquire),
            FINISHED | StopReason::LeaseExpired as u8
        );
    }

    #[test]
    fn lease_renewals_cannot_extend_the_hard_timeout_or_recover_a_clock_regression() {
        let origin = Instant::now();
        let bounded = ExecutionControl::new_at(
            Duration::from_millis(1_500),
            Some((lease_identity(41), 1_000)),
            origin,
        )
        .unwrap();
        assert!(renew_at(&bounded, 1, origin + Duration::from_millis(900)));
        assert!(!renew_at(
            &bounded,
            2,
            origin + Duration::from_millis(1_500)
        ));
        assert_eq!(bounded.reason(), Some(StopReason::DeadlineExceeded));

        let regressed = ExecutionControl::new_at(
            Duration::from_secs(10),
            Some((lease_identity(42), 1_000)),
            origin,
        )
        .unwrap();
        assert_eq!(
            observe_at(&regressed, origin + Duration::from_millis(500)),
            None
        );
        assert!(!renew_at(
            &regressed,
            1,
            origin + Duration::from_millis(499)
        ));
        assert_eq!(regressed.reason(), Some(StopReason::LeaseExpired));
        assert!(!renew_at(
            &regressed,
            2,
            origin + Duration::from_millis(600)
        ));
    }

    #[test]
    fn completion_and_cancellation_close_the_lease_without_changing_the_outcome() {
        for reason in [
            None,
            Some(StopReason::Cancelled),
            Some(StopReason::SessionLost),
        ] {
            let control = ExecutionControl::new_with_lease(
                Duration::from_secs(10),
                lease_identity(43),
                1_000,
            )
            .unwrap();
            if let Some(reason) = reason {
                assert!(control.cancel(reason));
                assert!(!control.renew_execution_lease(1));
            }
            assert_eq!(control.finish(), reason);
            assert!(!control.renew_execution_lease(2));
            assert_eq!(
                observe_at(&control, control.deadline + Duration::from_secs(1)),
                reason
            );
            assert_eq!(control.finish(), reason);
            assert!(
                control
                    .lease
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .lease
                    .is_closed()
            );
        }
        let unleased = ExecutionControl::new(Duration::from_secs(10)).unwrap();
        assert!(!unleased.renew_execution_lease(1));
        assert_eq!(unleased.reason(), None);
    }

    #[test]
    fn renewal_racing_completion_cannot_reopen_the_frozen_execution() {
        use std::sync::Barrier;
        for _ in 0..32 {
            let control = ExecutionControl::new_with_lease(
                Duration::from_secs(10),
                lease_identity(44),
                1_000,
            )
            .unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let renew_control = control.clone();
            let renew_barrier = Arc::clone(&barrier);
            let renewal = std::thread::spawn(move || {
                renew_barrier.wait();
                renew_control.renew_execution_lease(1)
            });
            barrier.wait();
            assert_eq!(control.finish(), None);
            let accepted = renewal.join().unwrap();
            let lease = control.lease.lock().unwrap();
            let lease = &lease.as_ref().unwrap().lease;
            assert_eq!(lease.renewal_seq(), u64::from(accepted));
            assert!(lease.is_closed());
            assert_eq!(control.state.load(Ordering::Acquire), FINISHED);
        }
    }

    #[test]
    fn invalid_or_foreign_lease_is_refused_before_the_executor_starts() {
        for (id, ttl) in [(45, 999), (45, 60_001), (46, 1_000)] {
            let started = Arc::new(AtomicBool::new(false));
            let execute_started = Arc::clone(&started);
            let task = ExecutionTask::spawn_for_delivery_with_lease(
                45,
                Duration::from_secs(10),
                None,
                None,
                Some((lease_identity(id), ttl)),
                move |_| {
                    execute_started.store(true, Ordering::Release);
                    result(45)
                },
            );
            assert!(task.is_err());
            assert!(!started.load(Ordering::Acquire));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn expired_lease_stops_a_real_process_tree_and_preserves_diagnostics() {
        use rabs_asupersync::process_groups::{
            ManagedProcessGroup, ProcessGroupSpec, members_from_proc,
        };
        use rabs_asupersync::stream_drain::DrainLimits;
        use std::process::Stdio;
        use std::sync::atomic::AtomicU32;

        let root = tempfile::tempdir().unwrap();
        let spill = root.path().join("spill");
        let pgid = Arc::new(AtomicU32::new(0));
        let worker_pgid = Arc::clone(&pgid);
        let mut task = ExecutionTask::spawn_for_delivery_with_lease(
            47,
            Duration::from_secs(5),
            None,
            None,
            Some((lease_identity(47), 1_000)),
            move |control| {
                assert_eq!(
                    control.reason(),
                    None,
                    "lease must be armed before executor invocation"
                );
                let spec = ProcessGroupSpec::new(
                    "sh",
                    [
                        "-c".to_owned(),
                        "printf prefix; printf diagnostic >&2; sleep 30 & wait".to_owned(),
                    ],
                );
                let group = ManagedProcessGroup::spawn_with(&spec, |command| {
                    command
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                })
                .unwrap();
                worker_pgid.store(group.pgid(), Ordering::Release);
                let output = group
                    .wait_with_bounded_drain_controlled(
                        &DrainLimits {
                            resident_bound: 64,
                            spill_dir: spill,
                        },
                        || control.reason().is_some(),
                    )
                    .unwrap();
                let capture = CapturedOutputs::from_lanes(&output.stdout, &output.stderr).unwrap();
                let mut observed = result(47);
                observed.stdout_sha256 = capture.stdout.sha256().to_owned();
                observed.stderr_sha256 = capture.stderr.sha256().to_owned();
                observed.residual_group_members = output.residual_group_members;
                // Even a nominal zero result cannot turn expired ownership into success.
                control.retain_outputs(Ok(capture)).unwrap();
                observed
            },
        )
        .unwrap();
        let mut completed = wait(&mut task).unwrap();
        assert_eq!(completed.stop_reason, Some(StopReason::LeaseExpired));
        assert_eq!(completed.result.exit_code, 125);
        assert_eq!(completed.result.residual_group_members, 0);
        assert!(completed.artifacts.is_none());
        let outputs = completed.outputs.as_mut().unwrap();
        assert_eq!(outputs.stdout.read_chunk(0, 64).unwrap(), b"prefix");
        assert_eq!(outputs.stderr.read_chunk(0, 64).unwrap(), b"diagnostic");
        let pgid = pgid.load(Ordering::Acquire);
        assert_ne!(pgid, 0);
        assert!(
            members_from_proc(pgid)
                .expect("verified process-group census")
                .is_empty()
        );
        assert!(!std::path::Path::new(&format!("/proc/{pgid}")).exists());
        assert!(!task.renew_execution_lease(1));
    }

    #[test]
    fn first_stop_wins_and_completion_fences_late_cancellation() {
        let control = ExecutionControl::new(Duration::from_secs(10)).unwrap();
        assert!(control.cancel(StopReason::Cancelled));
        assert!(!control.cancel(StopReason::SessionLost));
        assert_eq!(control.finish(), Some(StopReason::Cancelled));
        let completed = ExecutionControl::new(Duration::from_secs(10)).unwrap();
        assert_eq!(completed.finish(), None);
        assert!(!completed.cancel(StopReason::Cancelled));
        assert_eq!(completed.reason(), None);
        assert!(ExecutionControl::new(Duration::ZERO).is_err());
    }

    #[test]
    fn deadline_cannot_be_reported_as_success_even_if_executor_exits_zero() {
        let mut task = ExecutionTask::spawn(7, Duration::from_millis(30), |control| {
            while control.reason().is_none() {
                std::thread::sleep(Duration::from_millis(2));
            }
            result(7)
        })
        .unwrap();
        let completed = wait(&mut task).unwrap();
        assert_eq!(completed.stop_reason, Some(StopReason::DeadlineExceeded));
        assert_eq!(completed.result.exit_code, 124);
        assert!(completed.result.executed);
    }

    #[test]
    fn dropping_session_owner_cancels_and_joins_instead_of_detaching() {
        let cleaned = Arc::new(AtomicBool::new(false));
        let worker_cleaned = Arc::clone(&cleaned);
        let task = ExecutionTask::spawn(8, Duration::from_secs(5), move |control| {
            while control.reason().is_none() {
                std::thread::sleep(Duration::from_millis(2));
            }
            worker_cleaned.store(true, Ordering::Release);
            result(8)
        })
        .unwrap();
        drop(task);
        assert!(cleaned.load(Ordering::Acquire));
    }

    #[test]
    fn natural_completion_and_panics_are_distinct() {
        let mut task = ExecutionTask::spawn(9, Duration::from_secs(5), |_| result(9)).unwrap();
        let completion = wait(&mut task).unwrap();
        assert_eq!(completion.stop_reason, None);
        assert_eq!(completion.result.exit_code, 0);
        assert!(!task.cancel(StopReason::Cancelled));
        let mut panicked = ExecutionTask::spawn(10, Duration::from_secs(5), |_| {
            panic!("test executor panic")
        })
        .unwrap();
        assert!(wait(&mut panicked).unwrap_err().contains("panicked"));
        let mut misbound =
            ExecutionTask::spawn(11, Duration::from_secs(5), |_| result(12)).unwrap();
        assert!(wait(&mut misbound).unwrap_err().contains("identity"));
    }

    fn outputs(bytes: &[u8]) -> CapturedOutputs {
        CapturedOutputs {
            stdout: crate::output::CapturedStream::from_reader(bytes, bytes.len() as u64).unwrap(),
            stderr: crate::output::CapturedStream::from_reader(&b""[..], 0).unwrap(),
        }
    }

    #[test]
    fn completion_owns_full_output_even_after_cancellation() {
        let mut task = ExecutionTask::spawn(12, Duration::from_secs(5), |control| {
            control.cancel(StopReason::Cancelled);
            control.retain_outputs(Ok(outputs(b"output"))).unwrap();
            assert!(control.retain_outputs(Ok(outputs(b"second"))).is_err());
            result(12)
        })
        .unwrap();
        let mut completion = wait(&mut task).unwrap();
        assert_eq!(completion.stop_reason, Some(StopReason::Cancelled));
        assert_eq!(completion.result.exit_code, 130);
        assert_eq!(
            completion
                .outputs
                .as_mut()
                .unwrap()
                .stdout
                .read_chunk(0, 64)
                .unwrap(),
            b"output"
        );
    }

    #[test]
    fn missing_failed_and_misbound_captures_never_produce_successful_completion() {
        for case in 0..3 {
            let mut task = ExecutionTask::spawn(13, Duration::from_secs(5), move |control| {
                control.request_output_capture();
                match case {
                    0 => {}
                    1 => control.retain_outputs(Err("disk full".to_owned())).unwrap(),
                    _ => control.retain_outputs(Ok(outputs(b"wrong bytes"))).unwrap(),
                }
                result(13)
            })
            .unwrap();
            assert!(wait(&mut task).unwrap_err().contains("output"));
        }
    }

    fn artifact_plan(name: &str) -> ArtifactPlan {
        ArtifactPlan::new("dep".into(), vec![name.into()]).unwrap()
    }

    fn artifacts(plan: ArtifactPlan) -> CapturedArtifacts {
        let prepared = crate::artifacts::PreparedArtifacts::new(plan).unwrap();
        std::fs::write(prepared.backing().join("a"), b"compiled").unwrap();
        prepared.capture(|| false).unwrap()
    }

    #[cfg(unix)]
    fn produced_input_ready(cache: crate::source_transfer::SourceCache) -> serde_json::Value {
        use crate::source_transfer::{SourceTransferState, hex};
        use rabs_sandbox::source_transfer::{SourceFile, SourceManifest};
        use sha2::{Digest, Sha256};
        let bytes = b"compiled library";
        let manifest = SourceManifest::new(vec![SourceFile {
            path: "dependencies/0000/libleaf.rlib".into(),
            len: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
            executable: false,
        }])
        .unwrap();
        let mut next = SourceTransferState::default().with_cache(Some(cache));
        next.handle(
            &serde_json::json!({
                "kind":"source-begin","request_id":93,"allow_cached_files":true,
                "manifest":{"manifest_sha256":hex(&manifest.digest()),"files":[{
                    "path":manifest.files()[0].path,"bytes":bytes.len(),
                    "sha256":hex(&manifest.files()[0].sha256),"executable":false,
                }]},
            }),
            true,
            false,
        )
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn only_valid_frozen_compiler_success_retains_produced_input_bytes() {
        use crate::source_transfer::SourceCache;
        use std::os::unix::fs::PermissionsExt;
        for case in 0..8 {
            let parent = tempfile::tempdir().unwrap();
            std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            let cache = SourceCache::open(parent.path(), 1024 * 1024).unwrap();
            let selected = cache.clone();
            let mut task = ExecutionTask::spawn_with_artifacts(
                92,
                Duration::from_secs(5),
                artifact_plan("libleaf.rlib"),
                move |control| {
                    control.request_output_capture();
                    control
                        .retain_artifact_input_cache(selected.clone())
                        .unwrap();
                    assert!(control.retain_artifact_input_cache(selected).is_err());
                    control
                        .retain_outputs(Ok(outputs(if case == 4 {
                            b"misbound"
                        } else {
                            b"output"
                        })))
                        .unwrap();
                    if case == 7 {
                        control
                            .retain_artifacts(Err("artifact capture failed".into()))
                            .unwrap();
                    } else if case != 3 {
                        let prepared =
                            crate::artifacts::PreparedArtifacts::new(artifact_plan("libleaf.rlib"))
                                .unwrap();
                        std::fs::write(
                            prepared.backing().join("libleaf.rlib"),
                            b"compiled library",
                        )
                        .unwrap();
                        control
                            .retain_artifacts(Ok(prepared.capture(|| false).unwrap()))
                            .unwrap();
                    }
                    let mut outcome = result(92);
                    if case == 1 {
                        outcome.exit_code = 1;
                    }
                    if case == 2 {
                        control.cancel(StopReason::Cancelled);
                    }
                    if case == 5 {
                        outcome.residual_group_members = 1;
                    }
                    if case == 6 {
                        outcome.executed = false;
                        outcome.exit_code = 1;
                    }
                    outcome
                },
            )
            .unwrap();
            let completed = wait(&mut task);
            match case {
                0 => {
                    let mut completion = completed.unwrap();
                    assert_eq!(completion.result.exit_code, 0);
                    assert_eq!(completion.stop_reason, None);
                    assert_eq!(
                        completion
                            .artifacts
                            .as_mut()
                            .unwrap()
                            .read_chunk("libleaf.rlib", 0, 64)
                            .unwrap(),
                        b"compiled library"
                    );
                }
                1 | 2 | 6 => {
                    let completion = completed.unwrap();
                    assert_ne!(completion.result.exit_code, 0);
                    assert!(completion.artifacts.is_none());
                }
                _ => {
                    assert!(
                        completed.is_err(),
                        "invalid completion case {case} succeeded"
                    );
                }
            }
            let ready = produced_input_ready(cache);
            assert_eq!(ready["sealed"], false);
            assert_eq!(
                ready["source_reused_bytes"],
                if case == 0 {
                    b"compiled library".len()
                } else {
                    0
                },
                "case {case}"
            );
            assert_eq!(
                ready["missing_files"].as_array().unwrap().len(),
                usize::from(case != 0),
                "case {case}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn optional_output_cache_failure_keeps_the_original_completed_result() {
        use crate::source_transfer::SourceCache;
        use std::os::unix::fs::PermissionsExt;
        let parent = tempfile::tempdir().unwrap();
        std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let cache = SourceCache::open(parent.path(), 1024 * 1024).unwrap();
        let foreign = parent.path().join("source-files-v1/foreign");
        let mut task = ExecutionTask::spawn_with_artifacts(
            94,
            Duration::from_secs(5),
            artifact_plan("libleaf.rlib"),
            move |control| {
                control.retain_artifact_input_cache(cache.clone()).unwrap();
                let prepared =
                    crate::artifacts::PreparedArtifacts::new(artifact_plan("libleaf.rlib"))
                        .unwrap();
                std::fs::write(prepared.backing().join("libleaf.rlib"), b"compiled library")
                    .unwrap();
                control
                    .retain_artifacts(Ok(prepared.capture(|| false).unwrap()))
                    .unwrap();
                control.retain_outputs(Ok(outputs(b"output"))).unwrap();
                // The private cache rejects unknown on-disk entries. This is
                // an actual storage refusal, not a synthetic success callback.
                std::fs::write(foreign, b"unexpected").unwrap();
                assert_eq!(control.finish(), None);
                assert!(control.retain_artifact_input_cache(cache).is_err());
                result(94)
            },
        )
        .unwrap();
        let mut completed = wait(&mut task).unwrap();
        assert_eq!(completed.result.exit_code, 0);
        assert_eq!(completed.stop_reason, None);
        assert_eq!(
            completed
                .outputs
                .as_mut()
                .unwrap()
                .stdout
                .read_chunk(0, 64)
                .unwrap(),
            b"output"
        );
        assert_eq!(
            completed
                .artifacts
                .as_mut()
                .unwrap()
                .read_chunk("libleaf.rlib", 0, 64)
                .unwrap(),
            b"compiled library"
        );
    }

    #[test]
    fn artifact_success_requires_the_exact_capture_not_just_exit_zero() {
        for case in 0..4 {
            let mut task = ExecutionTask::spawn_with_artifacts(
                20,
                Duration::from_secs(5),
                artifact_plan("a"),
                move |control| {
                    assert!(control.request_artifacts(artifact_plan("b")).is_err());
                    match case {
                        0 => {}
                        1 => control
                            .retain_artifacts(Err("missing file".into()))
                            .unwrap(),
                        _ => control
                            .retain_artifacts(Ok(artifacts(artifact_plan("a"))))
                            .unwrap(),
                    }
                    let mut result = result(20);
                    if case == 2 {
                        result.residual_group_members = 1;
                    }
                    result
                },
            )
            .unwrap();
            let completion = wait(&mut task);
            if case == 3 {
                let mut completion = completion.unwrap();
                assert_eq!(
                    completion
                        .artifacts
                        .as_mut()
                        .unwrap()
                        .read_chunk("a", 0, 64)
                        .unwrap(),
                    b"compiled"
                );
            } else if case == 2 {
                assert!(
                    completion
                        .unwrap_err()
                        .contains("residual process-group members")
                );
            } else {
                assert!(completion.unwrap_err().contains("artifact"));
            }
        }
        let control = ExecutionControl::new(Duration::from_secs(5)).unwrap();
        control.request_artifacts(artifact_plan("b")).unwrap();
        assert!(
            control
                .retain_artifacts(Ok(artifacts(artifact_plan("a"))))
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cargo_dynamic_outputs_preserve_admitted_plan_through_completion() {
        let request = serde_json::json!({
            "program":"/__rabs/toolchain/bin/cargo",
            "args":["check", "--message-format=json", "--target-dir", "/__rabs/out/cargo"],
            "artifacts":{"unit":"cargo", "tree":"tree-files-v1", "files":[], "cargo":"cargo-json-v1"},
        });
        let plan = crate::artifacts::parse_plan(&request).unwrap().unwrap();
        let expected = plan.clone();
        let mut task = ExecutionTask::spawn_with_artifacts(29, Duration::from_secs(5), plan.clone(), move |control| {
            let prepared = crate::artifacts::PreparedArtifacts::new(plan.clone()).unwrap();
            std::fs::create_dir_all(prepared.backing().join("debug/deps")).unwrap();
            std::fs::write(prepared.backing().join("debug/deps/libapp-123.rmeta"), b"compiled metadata").unwrap();
            std::fs::write(prepared.backing().join("debug/intermediate"), b"retained intermediate").unwrap();
            let stdout = concat!(
                "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"]},",
                "\"filenames\":[\"/__rabs/out/cargo/debug/deps/libapp-123.rmeta\"],\"executable\":null}\n",
                "{\"reason\":\"build-finished\",\"success\":true}\n",
            );
            let captured = prepared.capture_with_cargo_output(None, stdout.as_bytes(), || false).unwrap();
            assert_eq!(captured.plan(), &plan, "output discovery must not change admission identity");
            control.retain_artifacts(Ok(captured)).unwrap();
            result(29)
        }).unwrap();
        let mut completion = wait(&mut task).unwrap();
        let captured = completion.artifacts.as_mut().unwrap();
        assert_eq!(captured.plan(), &expected);
        assert_eq!(captured.manifest()["files"].as_array().unwrap().len(), 2);
        assert_eq!(
            captured
                .read_chunk("debug/deps/libapp-123.rmeta", 0, 64)
                .unwrap(),
            b"compiled metadata"
        );
    }

    #[test]
    fn failed_and_interrupted_executions_retain_diagnostics_but_never_artifacts() {
        for cancelled in [false, true] {
            let mut task = ExecutionTask::spawn_with_artifacts(
                21,
                Duration::from_secs(5),
                artifact_plan("a"),
                move |control| {
                    control.retain_outputs(Ok(outputs(b"output"))).unwrap();
                    control
                        .retain_artifacts(Ok(artifacts(artifact_plan("a"))))
                        .unwrap();
                    let mut result = result(21);
                    if cancelled {
                        control.cancel(StopReason::Cancelled);
                    } else {
                        result.exit_code = 1;
                    }
                    result
                },
            )
            .unwrap();
            let completion = wait(&mut task).unwrap();
            assert!(completion.artifacts.is_none());
            assert!(completion.outputs.is_some());
            assert_ne!(completion.result.exit_code, 0);
        }
    }

    #[test]
    fn every_finished_state_rejects_late_capture_and_keeps_its_stop_reason() {
        for reason in [
            None,
            Some(StopReason::Cancelled),
            Some(StopReason::DeadlineExceeded),
            Some(StopReason::SessionLost),
            Some(StopReason::LeaseExpired),
        ] {
            let control = ExecutionControl::new(Duration::from_secs(5)).unwrap();
            control.request_artifacts(artifact_plan("a")).unwrap();
            if let Some(reason) = reason {
                assert!(control.cancel(reason));
            }
            assert_eq!(control.finish(), reason);
            assert_eq!(control.finish(), reason, "freezing is idempotent");
            assert_eq!(control.reason(), reason);
            assert!(!control.cancel(StopReason::SessionLost));
            assert!(control.retain_outputs(Err("late output".into())).is_err());
            assert!(
                control
                    .retain_artifacts(Err("late artifact".into()))
                    .is_err()
            );
            assert!(control.take_outputs().is_none());
            assert!(control.artifacts.lock().unwrap().result.is_none());
            control.request_output_capture();
            assert!(!control.output_capture_requested());
        }
    }

    #[test]
    fn concurrent_cancel_and_finish_choose_one_immutable_frontier() {
        use std::sync::Barrier;

        for _ in 0..64 {
            let control = ExecutionControl::new(Duration::from_secs(5)).unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let other_control = control.clone();
            let other_barrier = Arc::clone(&barrier);
            let other = std::thread::spawn(move || {
                other_barrier.wait();
                other_control.cancel(StopReason::Cancelled)
            });
            barrier.wait();
            let reason = control.finish();
            let cancellation_won = other.join().unwrap();
            assert_eq!(reason, cancellation_won.then_some(StopReason::Cancelled));
            assert_eq!(control.reason(), reason);
            assert_eq!(control.finish(), reason);
            assert!(control.retain_outputs(Err("late".into())).is_err());
        }
    }

    #[test]
    fn residual_children_refuse_completion_without_an_artifact_contract() {
        for exit_code in [0, 1, 137] {
            for reason in [
                None,
                Some(StopReason::Cancelled),
                Some(StopReason::SessionLost),
            ] {
                let mut task = ExecutionTask::spawn_for_delivery(
                    30,
                    Duration::from_secs(5),
                    None,
                    None,
                    move |control| {
                        if let Some(reason) = reason {
                            control.cancel(reason);
                        }
                        let mut result = result(30);
                        result.exit_code = exit_code;
                        result.residual_group_members = 1;
                        result
                    },
                )
                .unwrap();
                assert!(
                    wait(&mut task)
                        .unwrap_err()
                        .contains("residual process-group members")
                );
                assert!(task.retained_result_digest().is_none());
            }
        }
    }

    #[test]
    fn invalid_status_and_unexecuted_success_never_become_completion() {
        for exit_code in [i32::MIN, -1, 256, i32::MAX] {
            let mut task = ExecutionTask::spawn(31, Duration::from_secs(5), move |_| {
                let mut result = result(31);
                result.exit_code = exit_code;
                result
            })
            .unwrap();
            assert!(wait(&mut task).unwrap_err().contains("invalid exit status"));
        }
        let mut task = ExecutionTask::spawn(32, Duration::from_secs(5), |_| {
            let mut result = result(32);
            result.executed = false;
            result
        })
        .unwrap();
        assert!(wait(&mut task).unwrap_err().contains("unexecuted request"));

        // A real pre-execution refusal is not silently relabelled as a
        // compiler failure or forced to supply nonexistent output captures.
        let mut refused = ExecutionTask::spawn(33, Duration::from_secs(5), |control| {
            control.request_output_capture();
            let mut result = result(33);
            result.executed = false;
            result.exit_code = -1;
            result
        })
        .unwrap();
        let completion = wait(&mut refused).unwrap();
        assert!(!completion.result.executed);
        assert_eq!(completion.result.exit_code, -1);
        assert!(completion.outputs.is_none());
    }
}
