//! `rabs-wkr` — the RABS trusted worker daemon binary (bead S5).
//!
//! Blocking sandbox execution has one session-owned ExecutionTask; control
//! traffic remains responsive. Negotiated diagnostic and artifact ranges retain
//! immutable snapshots until identity-bound ACKs. These are post-execution
//! offers, not publications. Negotiated durable retention seals complete bytes
//! before announcing results and releases them only after both ACKs. Configured fleet
//! connections use mutual TLS and native ATP; plaintext is loopback-fixture only.
//!
//! CLI: rabs-wkr --coordinator <host:port> [--worker-id ID] [--once]
//! `--once` waits for every negotiated output/artifact acceptance before exiting.
//! Otherwise the worker reconnects after session loss without replaying execution.
//! Durable worker/endpoint admission survives restarts. Request-status reconciles
//! outcome metadata; result-resume restores sealed captures without authorizing a rerun.
//! Negotiated source uploads are fully verified before admission and owned by execution.

use asupersync::cx::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use rabs_protocol::lease_semantics::{
    REQUEST_EXECUTION_LEASE_VERSION, RequestExecutionLease, RequestExecutionLeaseIdentity,
};
use rabs_protocol::metadata_prefetch::VERSION as METADATA_PREFETCH_VERSION;
use rabs_protocol::worker_standby::{self, WorkerStandby};
use rabs_sandbox::dependency_context::{
    CANONICAL_DEPENDENCY_CONTEXT_VERSION, CANONICAL_NATIVE_METADATA_CAPABILITY,
    CANONICAL_NATIVE_MODIFIERS_CAPABILITY, CANONICAL_NATIVE_ROOTS_CAPABILITY,
    CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION, CANONICAL_WORKSPACE_CONTEXT_VERSION,
    DEPENDENCY_CONTEXT_VERSION, DependencyExecutionHost, DependencyExecutionMode,
};
use rabs_sandbox::source_transfer::SOURCE_TRANSFER;
use rabs_sandbox::toolchain_transfer::{
    TOOLCHAIN_FILE_REUSE_VERSION, TOOLCHAIN_PREFIX_REUSE_VERSION, TOOLCHAIN_REUSE_VERSION,
    TOOLCHAIN_TRANSFER_VERSION,
};
use rabs_wkr::artifacts::{
    self, ARTIFACT_TRANSFER, ArtifactPlan, ArtifactTransferState, CapturedArtifacts,
};
use rabs_wkr::execution::{
    DEFAULT_EXECUTION_TIMEOUT, ExecutionCompletion, ExecutionTask, OUTPUT_PREVIEW_VERSION,
    StopReason, UnstartedExecution, output_preview_reply, unstarted_launch_proof,
};
use rabs_wkr::host_budget::HostBudget;
use rabs_wkr::output::{CapturedOutputs, MAX_OUTPUT_CHUNK_BYTES, PreparedChunk};
use rabs_wkr::request_journal::{RECOVERY_PROTOCOL, WorkerJournal};
#[cfg(test)]
use rabs_wkr::result_spool::RetentionTarget;
use rabs_wkr::result_spool::{RESULT_RETENTION, ResultRecipient};
use rabs_wkr::session::{
    CanonicalExecRequest, ExecutionResources, PressureSample, UploadedInputs,
    execute_canonical_controlled, execute_uploaded_canonical_controlled, parse_command_context,
    parse_dependency_context, probe_capability,
};
use rabs_wkr::source_task::{SourceReply, SourceTransferTask};
use rabs_wkr::source_transfer::{self, SourceCache, SourceOwner};
use rabs_wkr::toolchain_transfer::{
    self, ToolchainFileCache, ToolchainOwner, ToolchainReply, ToolchainTransferTask,
};
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

mod reconnect;

#[cfg(test)]
mod backpressure_session_tests;
#[cfg(test)]
mod execution_lease_session_tests;
#[cfg(test)]
mod input_deadline_session_tests;
#[cfg(test)]
mod output_preview_session_tests;
#[cfg(test)]
mod toolchain_upload_session_tests;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_FRAME_BYTES: usize = 1 << 20;
const OUTPUT_TRANSFER: &str = "ranges-v1";
const INPUT_DEADLINE_EXCEEDED: &str = "input-upload-deadline-exceeded";
const SESSION_ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
const PRESSURE_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
struct PressureState {
    sample: Option<(Instant, PressureSample)>,
    stopped: bool,
}

#[derive(Default)]
struct SharedPressure {
    state: Mutex<PressureState>,
    stop: Condvar,
}

/// Reactor-side handle: never probes a filesystem or waits for the sampler.
/// One fixed slot retains only the most recent completed observation.
#[derive(Clone, Default)]
struct PressureMonitor {
    shared: Arc<SharedPressure>,
}

impl PressureMonitor {
    fn snapshot(&self) -> PressureSample {
        self.snapshot_at(Instant::now())
    }

    fn snapshot_at(&self, now: Instant) -> PressureSample {
        // Even the sampler's short publication lock must not delay a lease or
        // cancellation. Contention and poisoned state mean unknown pressure.
        let Ok(state) = self.shared.state.try_lock() else {
            return PressureSample::default();
        };
        if state.stopped {
            return PressureSample::default();
        }
        state
            .sample
            .filter(|(started, _)| {
                now.checked_duration_since(*started)
                    .is_some_and(|age| age < worker_standby::LOAD_MAX_AGE)
            })
            .map_or_else(PressureSample::default, |(_, sample)| sample)
    }
}

/// The supervisor retains exactly one sampler across all connections. A slow
/// probe cannot enqueue more work, retain unbounded results, or delay control
/// traffic. Only this owner can stop/join the thread, outside the native reactor
/// after session cleanup. A blocked kernel call can still delay that final join;
/// it is never detached to manufacture a clean shutdown.
struct PressureSampler {
    monitor: PressureMonitor,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl PressureSampler {
    fn spawn(
        mut probe: impl FnMut() -> PressureSample + Send + 'static,
        interval: Duration,
    ) -> io::Result<Self> {
        let monitor = PressureMonitor::default();
        let shared = Arc::clone(&monitor.shared);
        let thread = std::thread::Builder::new()
            .name("rabs-pressure".to_owned())
            .spawn(move || {
                let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if state.stopped {
                        return;
                    }
                    drop(state);
                    // Age from the probe's start, not publication: a stalled
                    // disk query must not refresh an old CPU-load observation.
                    let started = Instant::now();
                    let sampled =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut probe));
                    state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    if state.stopped {
                        return;
                    }
                    match sampled {
                        Ok(sample) => state.sample = Some((started, sample)),
                        Err(_) => {
                            state.sample = None;
                            state.stopped = true;
                            drop(state);
                            eprintln!(
                                "rabs-wkr: pressure sampler panicked; measurements unavailable"
                            );
                            return;
                        }
                    }
                    // Shutdown wakes this wait immediately. No sleeping worker
                    // or queued request survives the supervisor's final join.
                    let (next, _) = shared
                        .stop
                        .wait_timeout_while(state, interval, |state| !state.stopped)
                        .unwrap_or_else(|e| e.into_inner());
                    state = next;
                }
            })?;
        Ok(Self {
            monitor,
            thread: Some(thread),
        })
    }

    fn monitor(&self) -> PressureMonitor {
        self.monitor.clone()
    }
}

impl Drop for PressureSampler {
    fn drop(&mut self) {
        {
            let mut state = self
                .monitor
                .shared
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state.stopped = true;
            state.sample = None;
            self.monitor.shared.stop.notify_one();
        }
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            eprintln!("rabs-wkr: pressure sampler join failed; measurements unavailable");
        }
    }
}

fn worker_cargo_home() -> PathBuf {
    std::env::temp_dir().join(format!("rabs-wkr-ch-{}", std::process::id()))
}

/// A mode alone does not identify the namespace's path semantics. Preserve the
/// exact version selected by authenticated admission until each request has
/// been checked, before accepting input ownership or advancing the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DependencySelection {
    version: &'static str,
    mode: DependencyExecutionMode,
}

/// These are whole-phase limits, never idle timers refreshed by progress.
/// Tests inject short budgets into the production session driver; wire peers
/// cannot select or extend them.
#[derive(Clone, Copy)]
struct InputBudgets {
    source: Duration,
    toolchain: Duration,
    total: Duration,
}

impl Default for InputBudgets {
    fn default() -> Self {
        Self {
            source: Duration::from_secs(5 * 60),
            toolchain: rabs_sandbox::toolchain_transfer::TOOLCHAIN_UPLOAD_BUDGET,
            total: rabs_sandbox::toolchain_transfer::TOOLCHAIN_INPUT_BUDGET,
        }
    }
}

struct InputUploadDeadline {
    request_id: u64,
    source_started: Instant,
    source_sealed: bool,
    toolchain_started: bool,
    pending_toolchain_begin: Option<Instant>,
    until: Instant,
    elapsed: bool,
    wake: Pin<Box<asupersync::time::Sleep>>,
}

/// The control reactor owns this clock independently of the input filesystem
/// tasks. A silent peer and a peer which stops reading ACKs must release the
/// same bounded staging owner as a peer which sends a late next frame.
struct InputDeadline {
    budgets: InputBudgets,
    upload: Option<InputUploadDeadline>,
}

impl InputDeadline {
    fn new(budgets: InputBudgets) -> Self {
        Self {
            budgets,
            upload: None,
        }
    }

    fn timer(until: Instant) -> Pin<Box<asupersync::time::Sleep>> {
        // Capture the runtime epoch before reading the remaining monotonic
        // duration, so constructing/polling this wakeup cannot restart a phase.
        let now = asupersync::time::wall_now();
        Box::pin(asupersync::time::sleep(
            now,
            until.saturating_duration_since(Instant::now()),
        ))
    }

    fn is_armed(&self) -> bool {
        self.upload.is_some()
    }

    fn expired(&self) -> bool {
        self.upload
            .as_ref()
            .is_some_and(|upload| upload.elapsed || Instant::now() >= upload.until)
    }

    fn check(&self) -> Result<(), String> {
        if self.expired() {
            Err(INPUT_DEADLINE_EXCEEDED.to_owned())
        } else {
            Ok(())
        }
    }

    fn poll_expired(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(upload) = self.upload.as_mut() else {
            return false;
        };
        // Retain expiry across the separate monotonic and native clock reads,
        // and never poll a completed Sleep again at an admission boundary.
        upload.elapsed = upload.elapsed
            || Instant::now() >= upload.until
            || upload.wake.as_mut().poll(cx).is_ready();
        upload.elapsed
    }

    fn source_request(&self, request_id: Option<u64>) -> Result<(), String> {
        self.check()?;
        if self
            .upload
            .as_ref()
            .is_some_and(|upload| Some(upload.request_id) != request_id)
        {
            Err("input-upload-request-mismatch".to_owned())
        } else {
            Ok(())
        }
    }

    fn source_submitted(&mut self, request_id: u64, started: Instant) {
        if self.upload.is_none() {
            let until = started + self.budgets.source.min(self.budgets.total);
            self.upload = Some(InputUploadDeadline {
                request_id,
                source_started: started,
                source_sealed: false,
                toolchain_started: false,
                pending_toolchain_begin: None,
                until,
                elapsed: false,
                wake: Self::timer(until),
            });
        }
    }

    fn source_completed(&mut self, completed: &SourceReply) {
        if let Some(upload) = self.upload.as_mut()
            && upload.request_id == completed.request_id
            && completed
                .response
                .as_ref()
                .is_ok_and(|reply| reply["kind"] == "source-ready" && reply["sealed"] == true)
        {
            upload.source_sealed = true;
        }
    }

    fn toolchain_request(&self, request_id: Option<u64>) -> Result<(), String> {
        self.source_request(request_id)?;
        if self
            .upload
            .as_ref()
            .is_none_or(|upload| !upload.source_sealed)
        {
            return Err("toolchain upload requires this request's sealed source".to_owned());
        }
        self.check()
    }

    fn toolchain_submitted(&mut self, begins_toolchain: bool, started: Instant) {
        if let Some(upload) = self.upload.as_mut()
            && !upload.toolchain_started
            && begins_toolchain
        {
            upload.pending_toolchain_begin = Some(started);
        }
    }

    fn toolchain_completed(&mut self, completed: &ToolchainReply) -> Result<(), String> {
        // An expired source phase cannot be revived by a late successful begin.
        self.check()?;
        if let Some(upload) = self.upload.as_mut()
            && upload.request_id == completed.request_id
            && let Some(started) = upload.pending_toolchain_begin.take()
            && completed
                .response
                .as_ref()
                .is_ok_and(|reply| reply["kind"] == "toolchain-ready")
        {
            upload.toolchain_started = true;
            upload.until =
                (started + self.budgets.toolchain).min(upload.source_started + self.budgets.total);
            upload.wake = Self::timer(upload.until);
        }
        self.check()
    }

    fn execution_request(
        &self,
        request: &serde_json::Value,
        toolchain_selected: bool,
    ) -> Result<(), String> {
        self.check()?;
        if let Some(upload) = self.upload.as_ref()
            && (request["request_id"].as_u64() != Some(upload.request_id)
                || request.get("source_manifest").is_none()
                || (toolchain_selected
                    && request["toolchain_transfer"] != TOOLCHAIN_TRANSFER_VERSION))
        {
            return Err("input-upload-request-mismatch".to_owned());
        }
        Ok(())
    }

    fn execution_inputs_consumed(&mut self) {
        self.upload = None;
    }
}

/// A session grant is distinct from the saved executable request. The full
/// original request remains the journal fingerprint and can be recovered after
/// this ephemeral, authenticated connection and its lease have disappeared.
#[derive(Clone, Debug)]
struct ExecutionLeaseGrant {
    identity: RequestExecutionLeaseIdentity,
    ttl_ms: u64,
}

#[derive(Default)]
struct ExecutionLeaseSelection {
    authenticated: bool,
    grant: Option<ExecutionLeaseGrant>,
}

impl ExecutionLeaseSelection {
    fn execution_grant(
        &self,
        request: &serde_json::Value,
    ) -> Result<Option<(RequestExecutionLeaseIdentity, u64)>, String> {
        let Some(grant) = &self.grant else {
            return if self.authenticated {
                Err("authenticated execution requires request-renewal-v1".to_owned())
            } else {
                Ok(None)
            };
        };
        let digest = rabs_wkr::session::sha256_hex(
            &serde_json::to_vec(request).map_err(|error| format!("request encoding: {error}"))?,
        );
        let expected: String = grant
            .identity
            .request_sha256
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if request["request_id"].as_u64() != Some(grant.identity.request_id) || digest != expected {
            return Err("execution lease does not bind this exact request".to_owned());
        }
        Ok(Some((grant.identity, grant.ttl_ms)))
    }

    fn renew(
        &self,
        frame: &serde_json::Value,
        active: Option<&ExecutionTask>,
    ) -> Result<String, String> {
        if frame.as_object().is_none_or(|fields| fields.len() != 5) {
            return Err(
                "execution lease renewal requires exactly its identity and sequence".to_owned(),
            );
        }
        let number = |name: &str| {
            frame[name]
                .as_u64()
                .filter(|value| *value != 0)
                .ok_or_else(|| format!("invalid execution lease renewal {name}"))
        };
        let session_id = number("session_id")?;
        let lease_id = number("lease_id")?;
        let request_id = frame["request_id"]
            .as_u64()
            .ok_or("invalid execution lease renewal request_id")?;
        let renewal_seq = number("renewal_seq")?;
        let accepted = self.grant.as_ref().is_some_and(|grant| {
            grant.identity.session_id == session_id
                && grant.identity.lease_id == lease_id
                && grant.identity.request_id == request_id
                && active.is_some_and(|task| {
                    task.request_id() == request_id && task.renew_execution_lease(renewal_seq)
                })
        });
        Ok(
            serde_json::json!({"kind":"execution-lease-renewed", "session_id":session_id,
            "lease_id":lease_id, "request_id":request_id, "renewal_seq":renewal_seq,
            "accepted":accepted})
            .to_string(),
        )
    }
}

fn execution_lease_selection(
    frame: &str,
    authenticated: bool,
    challenge_session: Option<u64>,
    journal: &WorkerJournal,
) -> Result<ExecutionLeaseSelection, String> {
    let value: serde_json::Value =
        serde_json::from_str(frame).map_err(|error| format!("handshake JSON: {error}"))?;
    let Some(lease) = value.get("execution_lease") else {
        return Ok(ExecutionLeaseSelection {
            authenticated,
            grant: None,
        });
    };
    if lease.as_object().is_none_or(|fields| fields.len() != 8)
        || lease["version"] != REQUEST_EXECUTION_LEASE_VERSION
    {
        return Err("unsupported execution lease selection".to_owned());
    }
    let number = |name: &str| {
        lease[name]
            .as_u64()
            .filter(|number| *number != 0)
            .ok_or_else(|| format!("invalid execution lease {name}"))
    };
    let lower_hex = |name: &str, len: usize| {
        lease[name]
            .as_str()
            .filter(|text| {
                text.len() == len
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .ok_or_else(|| format!("invalid execution lease {name}"))
    };
    let session_id = number("session_id")?;
    if value["session_id"].as_u64() != Some(session_id)
        || challenge_session.is_some_and(|expected| expected != session_id)
    {
        return Err("execution lease session does not match admission".to_owned());
    }
    let mut request_sha256 = [0_u8; 32];
    for (byte, digits) in request_sha256.iter_mut().zip(
        lower_hex("request_sha256", 64)?
            .as_bytes()
            .as_chunks::<2>()
            .0,
    ) {
        let digits = std::str::from_utf8(digits).map_err(|_| "invalid request digest")?;
        *byte = u8::from_str_radix(digits, 16).map_err(|_| "invalid request digest")?;
    }
    let identity = RequestExecutionLeaseIdentity {
        session_id,
        lease_id: number("lease_id")?,
        request_id: lease["request_id"]
            .as_u64()
            .ok_or("invalid execution lease request_id")?,
        request_sha256,
        boot_generation: number("boot_generation")?,
        incarnation: u128::from_str_radix(lower_hex("incarnation", 32)?, 16)
            .map_err(|_| "invalid execution lease incarnation")?,
    };
    if identity.boot_generation != journal.boot_generation().0
        || identity.incarnation != journal.incarnation().0
    {
        return Err("execution lease does not bind this worker boot".to_owned());
    }
    let ttl_ms = number("ttl_ms")?;
    // Validate all bounds now without arming a live lease during source upload.
    // The actual owner uses its own fresh monotonic origin only at dispatch.
    RequestExecutionLease::new(identity, ttl_ms, 0)
        .map_err(|error| format!("invalid execution lease: {error:?}"))?;
    Ok(ExecutionLeaseSelection {
        authenticated,
        grant: Some(ExecutionLeaseGrant { identity, ttl_ms }),
    })
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn worker_state_path(worker: &str, coordinator: &str) -> io::Result<PathBuf> {
    if let Some(path) = std::env::var_os("RABS_WORKER_STATE_DIR") {
        let path = PathBuf::from(path);
        return if path.is_absolute() {
            Ok(path)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RABS_WORKER_STATE_DIR must be absolute",
            ))
        };
    }
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "set RABS_WORKER_STATE_DIR or an absolute HOME/XDG_STATE_HOME",
            )
        })?;
    let binding = serde_json::json!(["rabs.worker-state.v1", worker, coordinator]).to_string();
    Ok(base
        .join("rabs/workers")
        .join(rabs_wkr::session::sha256_hex(binding.as_bytes())))
}

fn target_cache_limit(
    argument: Option<&str>,
    environment: Option<&std::ffi::OsStr>,
) -> Result<u64, String> {
    let (name, value) = match argument {
        Some(value) => ("--target-cache-bytes", value),
        None => match environment {
            Some(value) => (
                "RABS_WORKER_TARGET_CACHE_BYTES",
                value
                    .to_str()
                    .ok_or("RABS_WORKER_TARGET_CACHE_BYTES must be ASCII decimal digits")?,
            ),
            None => return Ok(0),
        },
    };
    if !value.is_empty()
        && value.len() <= 10
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(bytes) = value.parse::<u64>()
        && bytes <= rabs_wkr::target_cache::MAX_TARGET_CACHE_BYTES
    {
        return Ok(bytes);
    }
    Err(format!(
        "{name} requires 1..10 decimal digits representing 0 to 8589934592 bytes"
    ))
}

fn source_cache_limit(
    argument: Option<&str>,
    environment: Option<&std::ffi::OsStr>,
) -> Result<u64, String> {
    let (name, value) = match argument {
        Some(value) => ("--source-cache-bytes", value),
        None => match environment {
            Some(value) => (
                "RABS_WORKER_SOURCE_CACHE_BYTES",
                value
                    .to_str()
                    .ok_or("RABS_WORKER_SOURCE_CACHE_BYTES must be ASCII decimal digits")?,
            ),
            None => return Ok(source_transfer::DEFAULT_SOURCE_CACHE_BYTES),
        },
    };
    if !value.is_empty()
        && value.len() <= 10
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(bytes) = value.parse::<u64>()
        && bytes <= source_transfer::MAX_SOURCE_CACHE_BYTES
    {
        return Ok(bytes);
    }
    Err(format!(
        "{name} requires 1..10 decimal digits representing 0 to 8589934592 bytes"
    ))
}

fn prepare_source_cache(
    journal_root: &std::path::Path,
    directory: Option<&std::ffi::OsStr>,
    bytes: u64,
) -> io::Result<Option<SourceCache>> {
    if bytes == 0 {
        return Ok(None);
    }
    let root = directory.map_or(journal_root, std::path::Path::new);
    SourceCache::open(root, bytes).map(Some)
}

fn toolchain_file_cache_limit(environment: Option<&std::ffi::OsStr>) -> Result<u64, String> {
    let Some(value) = environment else {
        return Ok(0);
    };
    if let Some(value) = value.to_str()
        && !value.is_empty()
        && value.len() <= 11
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(bytes) = value.parse::<u64>()
        && bytes <= toolchain_transfer::MAX_TOOLCHAIN_FILE_CACHE_BYTES
    {
        return Ok(bytes);
    }
    Err(
        "RABS_WORKER_TOOLCHAIN_FILE_CACHE_BYTES requires decimal bytes from 0 to 68719476736"
            .to_owned(),
    )
}

fn target_cache_epoch(
    argument: Option<&str>,
    environment: Option<&std::ffi::OsStr>,
) -> Result<Option<String>, String> {
    let (name, value) = match argument {
        Some(value) => ("--target-cache-epoch", value),
        None => match environment {
            Some(value) => (
                "RABS_WORKER_TARGET_CACHE_EPOCH",
                value
                    .to_str()
                    .ok_or("RABS_WORKER_TARGET_CACHE_EPOCH must be ASCII")?,
            ),
            None => return Ok(None),
        },
    };
    // An explicit empty value restores process-only retention, including when
    // overriding a previously managed durable-cache setting during deployment.
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Ok(Some(value.to_owned()));
    }
    Err(format!(
        "{name} must be empty or 1..128 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit"
    ))
}

/// Drive one top-level future on the worker's owned current-thread runtime.
///
/// # Panics
/// Panics if called from inside an active `asupersync` task (`Cx::current().is_some()`).
pub(crate) fn block_on_worker_runtime<F: Future>(
    runtime: &asupersync::runtime::Runtime,
    future: F,
) -> F::Output {
    assert!(
        Cx::current().is_none(),
        "nested runtime entry is forbidden inside an active asupersync task"
    );
    runtime.block_on(future)
}

fn main() {
    if let Some(info) = rabs_protocol::release_authorization::build_info_for_args(
        "rabs-wkr",
        std::env::args_os().skip(1),
    ) {
        println!("{info}");
        return;
    }
    if let Some(compat) =
        rabs_protocol::compat_doctor::compat_info_for_args("rabs-wkr", std::env::args_os().skip(1))
    {
        println!("{compat}");
        return;
    }
    #[cfg(target_os = "linux")]
    rabs_wkr::root_admission::initialize_worker_launcher();
    // Preserve native path bytes for this operator mode. It owns no worker
    // incarnation or execution journal, and cannot run beside a supervisor
    // holding the configured durable cache's ordinary exclusive lock.
    let mut native_args = std::env::args_os().skip(1);
    if native_args
        .next()
        .is_some_and(|arg| arg == "--warm-toolchain")
    {
        let Some(source) = native_args.next().filter(|_| native_args.next().is_none()) else {
            eprintln!("usage: rabs-wkr --warm-toolchain <absolute-source-directory>");
            std::process::exit(2);
        };
        let started = Instant::now();
        let outcome =
            rabs_wkr::session::ToolchainReuseScope::from_environment().and_then(|scope| {
                scope.warm_toolchain(&PathBuf::from(source), || {
                    started.elapsed() >= rabs_sandbox::toolchain_transfer::TOOLCHAIN_UPLOAD_BUDGET
                })
            });
        match outcome {
            Ok(identity) => println!(
                "{}",
                serde_json::json!({"kind":"worker-toolchain-prewarmed",
                    "sha256":source_transfer::hex(&identity.sha256),
                    "files":identity.files,"bytes":identity.bytes})
            ),
            Err(error) => {
                eprintln!("toolchain warming failed: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") => {
            println!("rabs-wkr {VERSION}");
            return;
        }
        Some("--help") => {
            println!(
                "rabs-wkr {VERSION} — RABS trusted worker daemon\n\
                 USAGE: rabs-wkr --coordinator <host:port> [--worker-id ID] [--once] [--source-cache-bytes N] [--target-cache-bytes N] [--target-cache-epoch NAME]\n\
                 OR: rabs-wkr --warm-toolchain <absolute-source-directory>\n\
                 Warm compiler inputs before startup using explicit RABS_WORKER_TOOLCHAIN_CACHE_DIR and nonzero RABS_WORKER_TOOLCHAIN_CACHE_BYTES; the cache must be unowned.\n\
                 Warming retains full dataset verification, quotas and the existing 30-minute preparation bound; it neither executes a compiler nor caches a build result.\n\
                 Serves canonical-exec requests through the sandbox launcher; offers results, never commits.\n\
                 Reconnects with bounded backoff after session loss; execution is never replayed.\n\
                 --once performs one session only, without reconnecting.\n\
                 --source-cache-bytes or RABS_WORKER_SOURCE_CACHE_BYTES bounds verified input reuse (default 536870912; 0 disables).\n\
                 Source bytes persist below the private worker state directory; RABS_SOURCE_CACHE_DIR selects another private directory.\n\
                 Inputs are reverified and copied into a fresh receiver before every execution.\n\
                 RABS_WORKER_TOOLCHAIN_FILE_CACHE_BYTES retains SDK files and sender-verified prefixes across interrupted uploads (default 0/off; maximum 68719476736).\n\
                 SDK file bytes persist below worker state; each upload also owns bounded private hit snapshots and still verifies the complete SDK.\n\
                 --target-cache-bytes or RABS_WORKER_TARGET_CACHE_BYTES enables bounded private Cargo seeds (default 0/off).\n\
                 --target-cache-epoch or RABS_WORKER_TARGET_CACHE_EPOCH also retains seeds across restarts.\n\
                 Change the epoch before updating host tools, libraries or other runtime inputs.\n\
                 Without an epoch, seeds are process-only. CLI values override environment settings.\n\
                 Compatible inputs may reuse local target state; Cargo still executes every time.\n\
                 RABS_REQUIRE_LANDLOCK=1 requires kernel and /usr/bin/setpriv support for the Landlock filesystem profile.\n\
                 Required workers accept canonical commands only and disable private Cargo target seeds.\n\
                 Leave this worker-only setting unset or use 0 for existing behavior; other values refuse startup.\n\
                 Local rabsd canonical commands are unaffected by this worker setting.\n\
                 Select output_transfer=ranges-v1 and artifact_transfer=files-v1 in session-ok\n\
                 to retrieve diagnostics and declared compiled artifacts.\n\
                 Select source_transfer=source-files-v1 to upload verified source before execution.\n\
                 Select result_retention=durable-result-v1 to retain complete results until acceptance.\n\
                 Authenticated execution requires a request-renewal-v1 lease and timely renewals.\n\
                 Select output_preview=tail-v1 for bounded live diagnostics with explicit gaps.\n\
                 Fleet transport requires RABS_WORKER_TLS_CA, RABS_WORKER_TLS_CERT,\n\
                 RABS_WORKER_TLS_KEY and RABS_WORKER_TLS_SERVER_NAME.\n\
                 Request IDs must increase across restarts; request-status reconciles outcomes.\n\
                 Optional shared-host admission: set RABS_WORKER_HOST_BUDGET_DIR and\n\
                 RABS_WORKER_HOST_SLOTS together on every worker in one local capacity domain.\n\
                 RABS_WORKER_STATE_DIR selects a private durable directory (never reset it to retry work)."
            );
            return;
        }
        _ => {}
    }
    let mut coordinator = None;
    let mut worker_id = std::env::var("RABS_WORKER_ID").unwrap_or_else(|_| {
        std::process::Command::new("hostname")
            .arg("-s")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "worker".to_string())
    });
    let mut once = false;
    let mut target_cache_argument = None;
    let mut target_epoch_argument = None;
    let mut source_cache_argument = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--coordinator" => coordinator = iter.next().cloned(),
            "--worker-id" => {
                if let Some(id) = iter.next() {
                    worker_id = id.clone();
                }
            }
            "--once" => once = true,
            "--target-cache-bytes" | "--target-cache-epoch" | "--source-cache-bytes" => {
                let Some(value) = iter.next() else {
                    eprintln!("rabs-wkr: {arg} requires a value");
                    std::process::exit(2);
                };
                match arg.as_str() {
                    "--target-cache-bytes" => target_cache_argument = Some(value.as_str()),
                    "--target-cache-epoch" => target_epoch_argument = Some(value.as_str()),
                    _ => source_cache_argument = Some(value.as_str()),
                }
            }
            other => {
                eprintln!("rabs-wkr: unknown argument {other:?} (see --help)");
                std::process::exit(2);
            }
        }
    }
    let Some(coordinator) = coordinator else {
        eprintln!("rabs-wkr: --coordinator <host:port> is required");
        std::process::exit(2);
    };
    let require_landlock = match rabs_wkr::session::parse_landlock_requirement(
        std::env::var_os("RABS_REQUIRE_LANDLOCK").as_deref(),
    ) {
        Ok(required) => required,
        Err(error) => {
            eprintln!("rabs-wkr: {error}");
            std::process::exit(2);
        }
    };
    let target_cache_bytes = match target_cache_limit(
        target_cache_argument,
        std::env::var_os("RABS_WORKER_TARGET_CACHE_BYTES").as_deref(),
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("rabs-wkr: {error}");
            std::process::exit(2);
        }
    };
    let target_epoch = match target_cache_epoch(
        target_epoch_argument,
        std::env::var_os("RABS_WORKER_TARGET_CACHE_EPOCH").as_deref(),
    ) {
        Ok(epoch) => epoch,
        Err(error) => {
            eprintln!("rabs-wkr: {error}");
            std::process::exit(2);
        }
    };
    let source_cache_bytes = match source_cache_limit(
        source_cache_argument,
        std::env::var_os("RABS_WORKER_SOURCE_CACHE_BYTES").as_deref(),
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("rabs-wkr: {error}");
            std::process::exit(2);
        }
    };
    let toolchain_file_cache_bytes = match toolchain_file_cache_limit(
        std::env::var_os("RABS_WORKER_TOOLCHAIN_FILE_CACHE_BYTES").as_deref(),
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("rabs-wkr: {error}");
            std::process::exit(2);
        }
    };
    let host_budget = match HostBudget::from_environment() {
        Ok(budget) => budget,
        Err(error) => {
            eprintln!("rabs-wkr: shared host budget configuration: {error}");
            std::process::exit(1);
        }
    };
    let report = match bound_execution_capacity(
        probe_capability(&worker_id),
        host_budget.as_ref().map(|budget| budget.capacity()),
    )
    .with_landlock_requirement(require_landlock)
    {
        Ok(report) => report,
        Err(refusal) => {
            eprintln!("rabs-wkr: {}", refusal.reason());
            std::process::exit(1);
        }
    };
    // Persist ownership before any runtime task or network advertisement. An IO
    // error never falls back to a fresh temporary journal that forgets history.
    let journal = match worker_state_path(&worker_id, &coordinator)
        .and_then(|root| WorkerJournal::open(&root, &worker_id, &coordinator))
    {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("rabs-wkr: durable ownership unavailable: {error}");
            std::process::exit(1);
        }
    };
    let source_cache = match prepare_source_cache(
        journal.storage_root(),
        std::env::var_os("RABS_SOURCE_CACHE_DIR").as_deref(),
        source_cache_bytes,
    ) {
        Ok(cache) => cache,
        Err(error) => {
            eprintln!("rabs-wkr: source cache configuration: {error}");
            std::process::exit(2);
        }
    };
    let toolchain_file_cache = if toolchain_file_cache_bytes == 0 {
        None
    } else {
        match ToolchainFileCache::open(journal.storage_root(), toolchain_file_cache_bytes) {
            Ok(cache) => Some(cache),
            Err(error) => {
                eprintln!("rabs-wkr: toolchain file cache configuration: {error}");
                std::process::exit(2);
            }
        }
    };
    let target_cache = if target_cache_bytes == 0 || require_landlock {
        None
    } else {
        let cache = match target_epoch.as_deref() {
            Some(epoch) => rabs_wkr::target_cache::TargetCache::open_persistent(
                target_cache_bytes,
                &journal.storage_root().join("target-cache"),
                epoch,
            ),
            None => rabs_wkr::target_cache::TargetCache::new(target_cache_bytes),
        };
        match cache {
            Ok(cache) => Some(std::sync::Arc::new(cache)),
            Err(error) => {
                eprintln!("rabs-wkr: target state configuration: {error}");
                std::process::exit(1);
            }
        }
    };
    let runtime_pool = if cfg!(target_os = "linux") {
        match rabs_sandbox::runtime_cohort::RuntimePool::new(
            journal.storage_root(),
            rabs_sandbox::runtime_cohort::MAX_RETAINED_RUNTIMES,
        ) {
            Ok(pool) => Some(std::sync::Arc::new(pool)),
            Err(error) => {
                eprintln!("rabs-wkr: runtime ownership unavailable: {error}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };
    eprintln!(
        "{{\"v\":1,\"kind\":\"rabs-wkr-boot\",\"worker_id\":{},\"canonical\":{},\"slots\":{},\"dependency_execution_modes\":{},\"isolation_capabilities\":{}}}",
        json_string(&report.worker_id),
        report.canonical_namespace,
        report.slots,
        serde_json::json!(
            report
                .dependency_modes
                .iter()
                .map(|mode| mode.as_str())
                .collect::<Vec<_>>()
        ),
        serde_json::json!({
            "cgroup_v2": report.cgroup_v2,
            "cgroup_v2_delegated": report.cgroup_v2_delegated,
            "landlock": report.landlock,
            "landlock_required": report.landlock_required,
            "landlock_profiles": if report.landlock {
                vec![rabs_sandbox::landlock::PROFILE]
            } else {
                Vec::<&str>::new()
            },
            "overlayfs": report.overlayfs,
            "host_runtime_epoch_sha256": report.host_runtime_epoch_sha256,
        }),
    );
    std::process::exit(reconnect::run(
        coordinator,
        report,
        once,
        journal,
        reconnect::RuntimeResources {
            host_budget,
            target_cache,
            source_cache,
            toolchain_file_cache,
            runtime_pool,
        },
    ));
}

/// Advertise the execution capacity the same worker can actually reserve.
/// Isolation measurements and advisory pressure metrics are unchanged.
fn bound_execution_capacity(
    mut report: rabs_wkr::session::CapabilityReport,
    host_capacity: Option<u32>,
) -> rabs_wkr::session::CapabilityReport {
    if let Some(capacity) = host_capacity {
        report.slots = report.slots.min(capacity);
    }
    report
}

/// Partial input and coalesced tails belong to the session, not to a disposable
/// read future. Keep this owner across the admission-to-execution handoff.
#[derive(Default)]
struct FrameReader {
    pending: Vec<u8>,
    scanned: usize,
}

impl FrameReader {
    const READ_BYTES: usize = 16384;
    const READS_PER_YIELD: usize = 8;

    async fn read<R: AsyncRead + Unpin>(&mut self, stream: &mut R) -> io::Result<Option<String>> {
        let mut chunk = [0_u8; Self::READ_BYTES];
        let mut reads = 0;
        loop {
            if let Some(offset) = self.pending[self.scanned..]
                .iter()
                .position(|byte| *byte == b'\n')
            {
                let end = self.scanned + offset;
                if end > MAX_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "frame too large",
                    ));
                }
                let tail = self.pending.split_off(end + 1);
                let mut frame = std::mem::replace(&mut self.pending, tail);
                frame.truncate(end);
                self.scanned = 0;
                return String::from_utf8(frame)
                    .map(Some)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 frame"));
            }
            if self.pending.len() > MAX_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "frame too large",
                ));
            }
            self.scanned = self.pending.len();
            // The extra byte permits a newline exactly at the frame limit.
            // An oversized prefix never causes an unbounded read or allocation.
            let capacity = chunk.len().min(MAX_FRAME_BYTES + 1 - self.pending.len());
            let count = stream.read(&mut chunk[..capacity]).await?;
            if count == 0 {
                return if self.pending.is_empty() {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated frame",
                    ))
                };
            }
            self.pending.extend_from_slice(&chunk[..count]);
            reads += 1;
            if reads == Self::READS_PER_YIELD {
                // A ready stream still yields to next_event's cancellation,
                // absolute input deadlines and filesystem/process completions.
                // All received bytes already belong to this persistent reader.
                let mut yielded = false;
                poll_fn(|cx| {
                    if yielded {
                        Poll::Ready(())
                    } else {
                        yielded = true;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                })
                .await;
                reads = 0;
            }
        }
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(stream: &mut W, line: &str) -> io::Result<()> {
    let mut bytes = line.as_bytes().to_vec();
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.flush().await
}

/// Standby owns only an authenticated transport. Keep its liveness clocks
/// outside the bounded application-admission phase, and retain this exact
/// reader when the coordinator eventually sends a fresh challenge.
#[allow(clippy::too_many_arguments)]
async fn wait_for_worker_admission<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    reader: &mut FrameReader,
    first: String,
    authenticated: bool,
    confirmed_standby_for: &mut Option<Duration>,
    idle_timeout: Duration,
    pong_timeout: Duration,
    pressure: PressureMonitor,
) -> Result<String, String> {
    let mut standby = WorkerStandby::new();
    let mut standby_started = None;
    let mut frame = first;
    loop {
        let value: serde_json::Value = serde_json::from_str(&frame)
            .map_err(|error| format!("worker standby JSON: {error}"))?;
        match value["kind"].as_str() {
            Some("session-challenge") => {
                standby
                    .accept_challenge()
                    .map_err(|error| format!("worker standby challenge: {error}"))?;
                return Ok(frame);
            }
            Some("standby-ready") => {
                if !authenticated {
                    return Err("worker standby requires authenticated transport".to_owned());
                }
                if value.as_object().is_none_or(|object| object.len() != 2) {
                    return Err("invalid worker standby-ready fields".to_owned());
                }
                let version = value["version"]
                    .as_str()
                    .ok_or("invalid worker standby-ready version")?;
                standby
                    .accept_ready(version)
                    .map_err(|error| format!("worker standby selection: {error}"))?;
                standby_started = Some(Instant::now());
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "kind":"worker-standby-ready", "protocol":worker_standby::VERSION,
                    })
                );
            }
            Some("standby-ping") => {
                if !authenticated {
                    return Err("worker standby requires authenticated transport".to_owned());
                }
                let disk_requested =
                    value.get("report_free_disk_mib") == Some(&serde_json::Value::Bool(true));
                let resources_requested = value.get("report_resource_pressure_v1")
                    == Some(&serde_json::Value::Bool(true));
                if value.as_object().is_none_or(|object| {
                    object.len()
                        != 3 + usize::from(disk_requested) + usize::from(resources_requested)
                }) {
                    return Err("invalid worker standby-ping fields".to_owned());
                }
                let version = value["version"]
                    .as_str()
                    .ok_or("invalid worker standby-ping version")?;
                let sequence = value["sequence"]
                    .as_u64()
                    .ok_or("invalid worker standby-ping sequence")?;
                let sequence = standby
                    .accept_ping(version, sequence)
                    .map_err(|error| format!("worker standby ping: {error}"))?;
                let sample = pressure.snapshot();
                let mut pong = serde_json::json!({
                    "kind":"standby-pong", "version":worker_standby::VERSION,
                    "sequence":sequence, "load_x100":sample.load_x100,
                });
                if disk_requested {
                    pong["free_disk_mib"] = serde_json::json!(sample.free_disk_mib);
                }
                if resources_requested {
                    pong["memory_available_mib"] = serde_json::json!(sample.memory_available_mib);
                    pong["memory_psi_permille"] = serde_json::json!(sample.memory_psi_permille);
                    pong["io_psi_permille"] = serde_json::json!(sample.io_psi_permille);
                }
                standby_io(
                    pong_timeout,
                    "pong write",
                    write_frame(stream, &pong.to_string()),
                )
                .await?;
                *confirmed_standby_for = standby_started.map(|start| start.elapsed());
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "kind":"worker-standby-heartbeat", "protocol":worker_standby::VERSION,
                        "sequence":sequence,
                    })
                );
                // An always-ready peer must still yield to shutdown and other
                // runtime tasks. No journal or execution owner exists here.
                let mut yielded = false;
                poll_fn(|cx| {
                    if yielded {
                        Poll::Ready(())
                    } else {
                        yielded = true;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                })
                .await;
            }
            _ if standby_started.is_none() => return Ok(frame),
            _ => return Err("unexpected worker standby frame".to_owned()),
        }
        frame = standby_io(idle_timeout, "idle read", reader.read(stream))
            .await?
            .ok_or("coordinator closed worker standby")?;
    }
}

/// A whole frame (or pong flush) has one absolute budget. A byte trickle cannot
/// extend it, and cancellation wakes the same task even if the peer is silent.
async fn standby_io<T>(
    budget: Duration,
    stage: &str,
    operation: impl Future<Output = io::Result<T>>,
) -> Result<T, String> {
    let mut operation = pin!(asupersync::time::timeout(
        asupersync::time::wall_now(),
        budget,
        operation,
    ));
    poll_fn(|cx| {
        if Cx::current().is_some_and(|cx| cx.checkpoint().is_err()) {
            return Poll::Ready(Err("worker standby cancelled".to_owned()));
        }
        operation.as_mut().poll(cx).map(|result| {
            result
                .map_err(|_| format!("worker standby {stage} deadline exceeded"))?
                .map_err(|error| format!("worker standby {stage}: {error}"))
        })
    })
    .await
}

/// Drain an indivisible outbound record while still applying peer cancellation
/// and lease renewal. Control acknowledgments follow that record; ordinary
/// incoming commands retain their order in the bounded deferred queue.
///
/// Both offsets and partial input belong to this operation/session, not to a
/// disposable future. A timeout or EOF returns to joined session cleanup and
/// never appends another record inside a partially written one.
async fn write_session_frame<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    reader: &mut FrameReader,
    line: &str,
    input_deadline: &mut InputDeadline,
    deferred: &mut DeferredFrames,
    mut control_reply: impl FnMut(&serde_json::Value) -> Option<String>,
    stage: &str,
) -> Result<(), String> {
    let mut bytes = line.as_bytes().to_vec();
    bytes.push(b'\n');
    let mut offset = 0;
    let mut controls = DeferredFrames::default();
    poll_fn(|cx| {
        for _ in 0..FrameReader::READS_PER_YIELD {
            if Cx::current().is_some_and(|cx| cx.checkpoint().is_err()) {
                return Poll::Ready(Err("session cancelled".to_owned()));
            }
            if input_deadline.poll_expired(cx) {
                return Poll::Ready(Err(INPUT_DEADLINE_EXCEEDED.to_owned()));
            }
            // Try both directions on every iteration. Ready short writes must
            // not postpone cancellation or lease renewal until a bulk record
            // finishes, and readable traffic must not starve the writer.
            let mut write_progress = false;
            if offset < bytes.len() {
                match Pin::new(&mut *stream).poll_write(cx, &bytes[offset..]) {
                    Poll::Ready(Ok(count)) => {
                        if count == 0 || count > bytes.len() - offset {
                            return Poll::Ready(Err(format!("{stage}: invalid write progress")));
                        }
                        offset += count;
                        if offset == bytes.len() {
                            // Preserve the completed-record boundary: flush
                            // before interpreting a following EOF or command.
                            continue;
                        }
                        write_progress = true;
                    }
                    Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(format!("{stage}: {error}")));
                    }
                    Poll::Pending => {}
                }
            } else {
                match Pin::new(&mut *stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        let Some(reply) = controls.pop() else {
                            return Poll::Ready(Ok(()));
                        };
                        bytes = reply.into_bytes();
                        bytes.push(b'\n');
                        offset = 0;
                        continue;
                    }
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(format!("{stage}: {error}")));
                    }
                    Poll::Pending => {}
                }
            }

            // FrameReader retains partial and coalesced bytes, so dropping a
            // Pending read here never discards a prefix or advances authority.
            let incoming = {
                let mut read = pin!(reader.read(&mut *stream));
                read.as_mut().poll(cx)
            };
            match incoming {
                Poll::Ready(Ok(Some(frame))) => {
                    if let Some(reply) = serde_json::from_str(&frame)
                        .ok()
                        .and_then(|value| control_reply(&value))
                    {
                        controls
                            .push(reply)
                            .map_err(|_| "control-reply-limit".to_owned())?;
                    } else {
                        deferred.push(frame)?;
                    }
                }
                Poll::Ready(Ok(None)) => {
                    return Poll::Ready(Err(format!("{stage}: peer closed during pending write")));
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(format!("{stage}: frame read: {error}")));
                }
                // A successful short write need not register a waker. Keep
                // draining up to the existing fairness budget when input is
                // quiet; otherwise a ready writer could stall permanently.
                Poll::Pending if write_progress => {}
                Poll::Pending => return Poll::Pending,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

/// The same exact-request cancellation semantics apply in the ordinary reader
/// and while output is backpressured. No transport event grants extra authority.
fn cancellation_reply(
    value: &serde_json::Value,
    active: Option<&ExecutionTask>,
    source: &mut SourceTransferTask,
    toolchain: &mut ToolchainTransferTask,
) -> String {
    let request_id = value.get("request_id").and_then(serde_json::Value::as_u64);
    match (active, request_id) {
        (Some(task), Some(id)) if task.request_id() == id => {
            let accepted = task.cancel(StopReason::Cancelled);
            serde_json::json!({"kind":"cancel-accepted", "request_id":id,
                "accepted":accepted, "cleanup_pending":true})
            .to_string()
        }
        (_, Some(id)) => {
            // One execution can own both inputs. Revoke both even when one
            // has sealed; cancelled input cannot later authorize execution.
            let source = source.cancel(id);
            let toolchain = toolchain.cancel(id);
            if source.is_some() || toolchain.is_some() {
                serde_json::json!({"kind":"cancel-accepted", "request_id":id,
                    "accepted":source.unwrap_or(false) || toolchain.unwrap_or(false),
                    "stage":if toolchain.is_some() { "toolchain-upload" } else { "source-upload" },
                    "cleanup_pending":true})
                .to_string()
            } else {
                request_error(request_id, "unknown-request")
            }
        }
        _ => request_error(request_id, "unknown-request"),
    }
}

fn urgent_control_reply(
    value: &serde_json::Value,
    active: Option<&ExecutionTask>,
    source: &mut SourceTransferTask,
    toolchain: &mut ToolchainTransferTask,
    execution_lease: &ExecutionLeaseSelection,
) -> Option<String> {
    match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("cancel") => Some(cancellation_reply(value, active, source, toolchain)),
        Some("execution-lease-renew") => Some(execution_lease.renew(value, active).unwrap_or_else(
            |reason| {
                request_error(
                    value.get("request_id").and_then(serde_json::Value::as_u64),
                    &reason,
                )
            },
        )),
        // A request received while busy must not gain admission merely because
        // a later urgent cancellation overtakes it in the deferred input queue.
        // This path refuses admission only; all actual execution stays in the
        // normal, fully validated and journaled admission path.
        Some("canonical-exec") => active.map(|task| {
            let request_id = value.get("request_id").and_then(serde_json::Value::as_u64);
            let reason = if request_id.is_some_and(|id| id <= task.request_id()) {
                "stale-request-id"
            } else {
                "worker-busy"
            };
            request_error(request_id, reason)
        }),
        _ => None,
    }
}

enum SessionEvent {
    InputExpired,
    Cancelled,
    Frame(io::Result<Option<String>>),
    // Boxed: an ExecutionCompletion result is ~360 bytes against a 24-byte
    // Frame, and every frame read would otherwise carry the completion's
    // footprint through the session loop.
    Completed {
        request_id: u64,
        result: Box<Result<ExecutionCompletion, String>>,
    },
    SourceCompleted(Box<Result<SourceReply, String>>),
    ToolchainCompleted(Box<Result<ToolchainReply, String>>),
    ResultRangeCompleted(Result<ResultRangeReply, String>),
    MetadataPrefetch(serde_json::Value),
}

/// Input I/O may defer ordered data/admission frames. Keep raw bounded
/// frames, not a second unbounded decoded queue. Ping and cancel bypass this
/// queue while disk work is pending; all other frames retain receive order.
#[derive(Default)]
struct DeferredFrames {
    frames: VecDeque<String>,
    bytes: usize,
}

impl DeferredFrames {
    const MAX_FRAMES: usize = 8;
    const MAX_BYTES: usize = 2 * MAX_FRAME_BYTES;

    fn push(&mut self, frame: String) -> Result<(), String> {
        if self.frames.len() >= Self::MAX_FRAMES
            || frame.len() > MAX_FRAME_BYTES
            || frame.len() > Self::MAX_BYTES.saturating_sub(self.bytes)
        {
            return Err("source-pipeline-limit".to_owned());
        }
        self.bytes += frame.len();
        self.frames.push_back(frame);
        Ok(())
    }

    fn pop(&mut self) -> Option<String> {
        let frame = self.frames.pop_front()?;
        self.bytes -= frame.len();
        Some(frame)
    }
}

#[allow(clippy::too_many_arguments)]
async fn next_event<R: AsyncRead + Unpin>(
    reader: &mut FrameReader,
    stream: &mut R,
    active: &mut Option<ExecutionTask>,
    source: &mut SourceTransferTask,
    toolchain: &mut ToolchainTransferTask,
    deferred: &mut DeferredFrames,
    input_deadline: &mut InputDeadline,
    result_ranges: &mut ResultRangeTask,
) -> SessionEvent {
    let mut read = pin!(reader.read(stream));
    poll_fn(|cx| {
        if Cx::current().is_some_and(|cx| cx.checkpoint().is_err()) {
            return Poll::Ready(SessionEvent::Cancelled);
        }
        // Deadline readiness wins over readable traffic, queued execution and
        // filesystem completion. Neither a flood nor a late seal revives input.
        if input_deadline.poll_expired(cx) {
            return Poll::Ready(SessionEvent::InputExpired);
        }
        // A flood of immediately-readable pings cannot starve completion.
        if let Some(task) = active.as_mut()
            && let Poll::Ready(result) = task.poll_completion(cx)
        {
            return Poll::Ready(SessionEvent::Completed {
                request_id: task.request_id(),
                result: Box::new(result),
            });
        }
        if let Poll::Ready(result) = source.poll_completion(cx) {
            return Poll::Ready(SessionEvent::SourceCompleted(Box::new(result)));
        }
        if let Poll::Ready(result) = toolchain.poll_completion(cx) {
            return Poll::Ready(SessionEvent::ToolchainCompleted(Box::new(result)));
        }
        if let Poll::Ready(result) = result_ranges.poll_completion(cx) {
            return Poll::Ready(SessionEvent::ResultRangeCompleted(result));
        }
        if !source.is_pending()
            && !toolchain.is_pending()
            && !result_ranges.is_pending()
            && let Some(frame) = deferred.pop()
        {
            return Poll::Ready(SessionEvent::Frame(Ok(Some(frame))));
        }
        if let Poll::Ready(frame) = read.as_mut().poll(cx) {
            return Poll::Ready(SessionEvent::Frame(frame));
        }
        // Optional artifact hints never overtake completion or readable
        // cancellation/lease controls. Only one bounded chunk is emitted per
        // loop, and no filesystem read runs on this control reactor.
        if let Some(task) = active.as_ref()
            && let Poll::Ready(frame) = task.poll_metadata_prefetch(cx)
        {
            return Poll::Ready(SessionEvent::MetadataPrefetch(frame));
        }
        Poll::Pending
    })
    .await
}

fn completion_frame(completion: &ExecutionCompletion, retained: Option<&str>) -> String {
    let result = &completion.result;
    let mut frame = serde_json::json!({
        "kind": "exec-result", "request_id": result.request_id, "exit_code": result.exit_code,
        "stdout_sha256": result.stdout_sha256, "stderr_sha256": result.stderr_sha256,
        "executed": result.executed, "residual_group_members": result.residual_group_members,
        "stdout_spill_bytes": result.stdout_spill_bytes, "stderr_spill_bytes": result.stderr_spill_bytes,
        "stdout_spill_path": result.stdout_spill_path, "stderr_spill_path": result.stderr_spill_path,
        "stop_reason": completion.stop_reason.map(StopReason::label),
        "output_transfer": completion.outputs.as_ref().map(|_| OUTPUT_TRANSFER),
        "stdout_bytes": completion.outputs.as_ref().map(|outputs| outputs.stdout.len()),
        "stderr_bytes": completion.outputs.as_ref().map(|outputs| outputs.stderr.len()),
        "output_ack_required": completion.outputs.is_some(),
        "artifact_transfer": completion.artifacts.as_ref().map(|_| ARTIFACT_TRANSFER),
        "artifact_manifest": completion.artifacts.as_ref().map(CapturedArtifacts::manifest),
        "artifact_ack_required": completion.artifacts.is_some(),
    });
    if let Some(digest) = retained {
        frame["result_retention"] = serde_json::json!(RESULT_RETENTION);
        frame["retained_result_sha256"] = serde_json::json!(digest);
    }
    frame.to_string()
}

/// Persist bounded outcome metadata before network delivery, not scratch paths,
/// artifact manifests or transfer promises. Completion remains not publication.
fn journal_completion(
    journal: Option<&mut WorkerJournal>,
    request_id: u64,
    result: &Result<ExecutionCompletion, String>,
    retained: Option<&str>,
    unstarted: Option<&UnstartedExecution>,
) -> Result<(), String> {
    let Some(journal) = journal else {
        return Ok(());
    };
    let proven_unstarted = unstarted.is_some_and(|proof| proof.matches(request_id));
    let (mut receipt, resolved) = match result {
        Ok(completion) => {
            let result = &completion.result;
            if proven_unstarted && (result.executed || result.residual_group_members != 0) {
                return Err("unstarted execution proof conflicts with its completion".to_owned());
            }
            (
                serde_json::json!({
                    "kind": "exec-result", "request_id": result.request_id,
                    "exit_code": result.exit_code, "executed": result.executed,
                    "stdout_sha256": result.stdout_sha256, "stderr_sha256": result.stderr_sha256,
                    "residual_group_members": result.residual_group_members,
                    "stop_reason": completion.stop_reason.map(StopReason::label),
                }),
                proven_unstarted || (result.executed && result.residual_group_members == 0),
            )
        }
        Err(error) => (
            serde_json::json!({
                "kind": "error", "request_id": request_id,
                "reason": "execution-completion-failed", "execution_may_have_run": !proven_unstarted,
                "error_sha256": rabs_wkr::session::sha256_hex(error.as_bytes()),
            }),
            proven_unstarted,
        ),
    };
    if proven_unstarted {
        receipt["executed"] = serde_json::json!(false);
        receipt["execution_may_have_run"] = serde_json::json!(false);
    }
    if let Some(digest) = retained {
        if !resolved || proven_unstarted {
            return Err("unresolved execution cannot advertise a retained result".to_owned());
        }
        receipt["retained_result_sha256"] = serde_json::json!(digest);
    }
    journal
        .finish(request_id, &receipt, resolved)
        .map_err(|error| format!("persist execution outcome: {error}"))
}

fn request_error(request_id: Option<u64>, reason: &str) -> String {
    serde_json::json!({"kind": "error", "request_id": request_id, "reason": reason}).to_string()
}

/// Called only after durable admission and before the launcher can run. Input
/// ownership and its deadline are checked again after journal fsync. A refusal
/// here has certainly launched no process: persist that fact so it does not
/// strand every future request behind an unresolved execution admission.
fn take_execution_inputs(
    request: &serde_json::Value,
    source: &mut SourceTransferTask,
    toolchain: &mut ToolchainTransferTask,
    input_deadline: &InputDeadline,
    journal: Option<&mut WorkerJournal>,
) -> Result<(Option<SourceOwner>, Option<ToolchainOwner>), String> {
    let inputs: Result<_, String> = (|| {
        input_deadline.check()?;
        let source = source
            .take_prepared(request)
            .map_err(|error| format!("source ownership: {error}"))?;
        let toolchain = toolchain
            .take_prepared(request)
            .map_err(|error| format!("toolchain ownership: {error}"))?;
        input_deadline.check()?;
        Ok((source, toolchain))
    })();
    if let Err(reason) = &inputs
        && let Some(journal) = journal
    {
        let id = request["request_id"]
            .as_u64()
            .ok_or("admitted request has no request_id")?;
        journal
            .finish(
                id,
                &serde_json::json!({
                    "kind":"error", "request_id":id, "stage":"execution-admission",
                    "reason":if reason == INPUT_DEADLINE_EXCEEDED { INPUT_DEADLINE_EXCEEDED }
                        else { "execution-inputs-unavailable" },
                    "executed":false, "execution_may_have_run":false,
                    "error_sha256":rabs_wkr::session::sha256_hex(reason.as_bytes()),
                }),
                true,
            )
            .map_err(|error| format!("persist prelaunch input refusal: {error}"))?;
    }
    inputs
}

/// An ACK is the receiver's claim after verification, not proof of publication.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OutputIdentity {
    request_id: u64,
    stdout_sha256: String,
    stderr_sha256: String,
    stdout_bytes: u64,
    stderr_bytes: u64,
}

impl OutputIdentity {
    fn new(request_id: u64, outputs: &CapturedOutputs) -> Self {
        Self {
            request_id,
            stdout_sha256: outputs.stdout.sha256().to_owned(),
            stderr_sha256: outputs.stderr.sha256().to_owned(),
            stdout_bytes: outputs.stdout.len(),
            stderr_bytes: outputs.stderr.len(),
        }
    }
    fn from_ack(value: &serde_json::Value) -> Option<Self> {
        Some(Self {
            request_id: value.get("request_id")?.as_u64()?,
            stdout_sha256: value.get("stdout_sha256")?.as_str()?.to_owned(),
            stderr_sha256: value.get("stderr_sha256")?.as_str()?.to_owned(),
            stdout_bytes: value.get("stdout_bytes")?.as_u64()?,
            stderr_bytes: value.get("stderr_bytes")?.as_u64()?,
        })
    }
}

struct PendingOutput {
    identity: OutputIdentity,
    outputs: CapturedOutputs,
}

impl PendingOutput {
    fn new(request_id: u64, outputs: CapturedOutputs) -> Self {
        Self {
            identity: OutputIdentity::new(request_id, &outputs),
            outputs,
        }
    }
    #[cfg(test)]
    fn read_frame(&mut self, value: &serde_json::Value) -> Result<String, String> {
        let (chunk, frame) = self.prepare_read_frame(value)?;
        chunk
            .read_frame(frame)
            .map_err(|error| format!("output read: {error}"))
    }

    fn prepare_read_frame(
        &self,
        value: &serde_json::Value,
    ) -> Result<(PreparedChunk, serde_json::Value), String> {
        if value.get("request_id").and_then(serde_json::Value::as_u64)
            != Some(self.identity.request_id)
        {
            return Err("unknown-output-request".to_owned());
        }
        if value.get("path").is_some() {
            return Err("output-paths-not-accepted".to_owned());
        }
        let name = value
            .get("stream")
            .and_then(serde_json::Value::as_str)
            .ok_or("output stream must be stdout or stderr")?;
        let stream = match name {
            "stdout" => &self.outputs.stdout,
            "stderr" => &self.outputs.stderr,
            _ => return Err("output stream must be stdout or stderr".to_owned()),
        };
        let offset = value
            .get("offset")
            .and_then(serde_json::Value::as_u64)
            .ok_or("output offset must be an unsigned integer")?;
        let max_bytes = match value.get("max_bytes") {
            None => MAX_OUTPUT_CHUNK_BYTES,
            Some(value) => value
                .as_u64()
                .and_then(|size| usize::try_from(size).ok())
                .filter(|size| *size > 0 && *size <= MAX_OUTPUT_CHUNK_BYTES)
                .ok_or("invalid output chunk size")?,
        };
        let chunk = stream
            .prepare_chunk(offset, max_bytes)
            .map_err(|error| format!("output read: {error}"))?;
        Ok((
            chunk,
            serde_json::json!({
                "kind": "output-chunk", "request_id": self.identity.request_id, "stream": name,
            }),
        ))
    }
}

struct ResultRangeJob {
    request_id: u64,
    chunk: PreparedChunk,
    frame: serde_json::Value,
}

impl ResultRangeJob {
    fn read(self) -> Result<String, String> {
        self.chunk
            .read_frame(self.frame)
            .map_err(|error| format!("result range read: {error}"))
    }
}

struct ResultRangeReply {
    request_id: u64,
    response: Result<String, String>,
}

#[derive(Default)]
struct ResultRangeCompletion {
    result: Option<Result<ResultRangeReply, String>>,
    waker: Option<std::task::Waker>,
}

/// One accepted bounded read and one completion per session. The reactor owns
/// routing and ACK order; this joined worker owns the retained descriptor and
/// all payload reads, hashing and encoding. No filesystem mutex is shared.
#[derive(Default)]
struct ResultRangeTask {
    completion: Arc<Mutex<ResultRangeCompletion>>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
    sender: Option<std::sync::mpsc::SyncSender<ResultRangeJob>>,
    thread: Option<std::thread::JoinHandle<()>>,
    pending: bool,
    failed: bool,
}

impl ResultRangeTask {
    fn start_worker(
        &mut self,
        mut read: impl FnMut(ResultRangeJob) -> Result<String, String> + Send + 'static,
    ) -> io::Result<()> {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<ResultRangeJob>(1);
        let completion = Arc::clone(&self.completion);
        let stopped = Arc::clone(&self.stopped);
        let thread = std::thread::Builder::new()
            .name("rabs-result-io".to_owned())
            .spawn(move || {
                while let Ok(job) = receiver.recv() {
                    let request_id = job.request_id;
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        if stopped.load(std::sync::atomic::Ordering::Acquire) {
                            return Err("result range read cancelled".to_owned());
                        }
                        read(job)
                    }));
                    let fatal = outcome.is_err();
                    let result = match outcome {
                        Ok(response) => Ok(ResultRangeReply {
                            request_id,
                            response,
                        }),
                        Err(_) => Err("result range filesystem worker panicked".to_owned()),
                    };
                    let wake = {
                        let mut shared =
                            completion.lock().unwrap_or_else(|error| error.into_inner());
                        shared.result = Some(result);
                        shared.waker.take()
                    };
                    if let Some(wake) = wake {
                        wake.wake();
                    }
                    if fatal {
                        break;
                    }
                }
            })?;
        self.sender = Some(sender);
        self.thread = Some(thread);
        Ok(())
    }

    fn submit(&mut self, (chunk, frame): (PreparedChunk, serde_json::Value)) -> Result<(), String> {
        if self.pending {
            return Err("result range operation pending".to_owned());
        }
        if self.failed {
            return Err("result range filesystem worker failed".to_owned());
        }
        let request_id = frame["request_id"]
            .as_u64()
            .ok_or("result range lacks request identity")?;
        if self.sender.is_none() {
            self.start_worker(ResultRangeJob::read)
                .map_err(|error| format!("start result range filesystem worker: {error}"))?;
        }
        let job = ResultRangeJob {
            request_id,
            chunk,
            frame,
        };
        match self
            .sender
            .as_ref()
            .expect("range worker started")
            .try_send(job)
        {
            Ok(()) => {
                self.pending = true;
                Ok(())
            }
            Err(_) => {
                self.failed = true;
                Err("result range filesystem worker unavailable".to_owned())
            }
        }
    }

    fn poll_completion(&mut self, cx: &mut Context<'_>) -> Poll<Result<ResultRangeReply, String>> {
        if !self.pending {
            return Poll::Pending;
        }
        let result = {
            let mut shared = self
                .completion
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let result = shared.result.take();
            if result.is_none()
                && shared
                    .waker
                    .as_ref()
                    .is_none_or(|waker| !waker.will_wake(cx.waker()))
            {
                shared.waker = Some(cx.waker().clone());
            }
            result
        };
        match result {
            Some(result) => {
                self.pending = false;
                self.failed |= result.is_err();
                Poll::Ready(result)
            }
            None if self
                .thread
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished) =>
            {
                self.pending = false;
                self.failed = true;
                Poll::Ready(Err("result range filesystem worker exited".to_owned()))
            }
            None => Poll::Pending,
        }
    }

    fn is_pending(&self) -> bool {
        self.pending
    }
}

impl Drop for ResultRangeTask {
    fn drop(&mut self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        drop(self.sender.take());
        if let Some(thread) = self.thread.take() {
            // Kernel filesystem I/O is not cancellable. Keep its descriptor
            // owned until return; never detach a read during session teardown.
            let _ = thread.join();
        }
    }
}

/// Existing execution/output tests select no source capability. The production
/// entry point below always supplies both negotiated selections explicitly.
#[cfg(test)]
async fn drive_session<S, L, H>(
    stream: &mut S,
    report: &rabs_wkr::session::CapabilityReport,
    once: bool,
    journal: Option<&mut WorkerJournal>,
    artifact_transfer_enabled: bool,
    mut launch: L,
    heartbeat: H,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: FnMut(CanonicalExecRequest, Duration, Option<ArtifactPlan>) -> io::Result<ExecutionTask>,
    H: FnMut() -> rabs_wkr::session::PressureSample,
{
    drive_session_with_sources(
        stream,
        report,
        once,
        journal,
        artifact_transfer_enabled,
        false,
        &ExecutionLeaseSelection::default(),
        |request, timeout, artifacts, source, lease| {
            assert!(source.is_none(), "test did not negotiate source transfer");
            assert!(lease.is_none(), "test did not negotiate execution leases");
            launch(request, timeout, artifacts)
        },
        heartbeat,
    )
    .await
}

/// Existing source and lease tests explicitly select no optional live preview.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn drive_session_with_sources<S, L, H>(
    stream: &mut S,
    report: &rabs_wkr::session::CapabilityReport,
    once: bool,
    journal: Option<&mut WorkerJournal>,
    artifact_transfer_enabled: bool,
    source_transfer_enabled: bool,
    execution_lease: &ExecutionLeaseSelection,
    launch: L,
    heartbeat: H,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: FnMut(
        CanonicalExecRequest,
        Duration,
        Option<ArtifactPlan>,
        Option<SourceOwner>,
        Option<(RequestExecutionLeaseIdentity, u64)>,
    ) -> io::Result<ExecutionTask>,
    H: FnMut() -> rabs_wkr::session::PressureSample,
{
    drive_session_with_previews(
        stream,
        report,
        once,
        journal,
        artifact_transfer_enabled,
        source_transfer_enabled,
        false,
        execution_lease,
        launch,
        heartbeat,
    )
    .await
}

/// Existing source/lease/preview fixtures select no optional toolchain transfer.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn drive_session_with_previews<S, L, H>(
    stream: &mut S,
    report: &rabs_wkr::session::CapabilityReport,
    once: bool,
    journal: Option<&mut WorkerJournal>,
    artifact_transfer_enabled: bool,
    source_transfer_enabled: bool,
    output_preview_enabled: bool,
    execution_lease: &ExecutionLeaseSelection,
    mut launch: L,
    heartbeat: H,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: FnMut(
        CanonicalExecRequest,
        Duration,
        Option<ArtifactPlan>,
        Option<SourceOwner>,
        Option<(RequestExecutionLeaseIdentity, u64)>,
    ) -> io::Result<ExecutionTask>,
    H: FnMut() -> rabs_wkr::session::PressureSample,
{
    drive_session_with_inputs(
        stream,
        report,
        once,
        journal,
        artifact_transfer_enabled,
        source_transfer_enabled,
        false,
        output_preview_enabled,
        execution_lease,
        false,
        None,
        |request, timeout, artifacts, source, toolchain, lease| {
            assert!(
                toolchain.is_none(),
                "test did not negotiate toolchain transfer"
            );
            launch(request, timeout, artifacts, source, lease)
        },
        heartbeat,
    )
    .await
}

/// Session fixtures begin after admission and own no buffered handshake bytes.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn drive_session_with_inputs<S, L, H>(
    stream: &mut S,
    report: &rabs_wkr::session::CapabilityReport,
    once: bool,
    journal: Option<&mut WorkerJournal>,
    artifact_transfer_enabled: bool,
    source_transfer_enabled: bool,
    toolchain_transfer_enabled: bool,
    output_preview_enabled: bool,
    execution_lease: &ExecutionLeaseSelection,
    toolchain_reuse_enabled: bool,
    dependency_mode: Option<DependencySelection>,
    launch: L,
    heartbeat: H,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: FnMut(
        CanonicalExecRequest,
        Duration,
        Option<ArtifactPlan>,
        Option<SourceOwner>,
        Option<ToolchainOwner>,
        Option<(RequestExecutionLeaseIdentity, u64)>,
    ) -> io::Result<ExecutionTask>,
    H: FnMut() -> rabs_wkr::session::PressureSample,
{
    drive_session_with_input_budgets(
        stream,
        report,
        once,
        journal,
        artifact_transfer_enabled,
        source_transfer_enabled,
        toolchain_transfer_enabled,
        output_preview_enabled,
        execution_lease,
        toolchain_reuse_enabled,
        dependency_mode,
        InputBudgets::default(),
        launch,
        heartbeat,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn drive_session_with_input_budgets<S, L, H>(
    stream: &mut S,
    report: &rabs_wkr::session::CapabilityReport,
    once: bool,
    journal: Option<&mut WorkerJournal>,
    artifact_transfer_enabled: bool,
    source_transfer_enabled: bool,
    toolchain_transfer_enabled: bool,
    output_preview_enabled: bool,
    execution_lease: &ExecutionLeaseSelection,
    toolchain_reuse_enabled: bool,
    dependency_mode: Option<DependencySelection>,
    input_budgets: InputBudgets,
    launch: L,
    heartbeat: H,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: FnMut(
        CanonicalExecRequest,
        Duration,
        Option<ArtifactPlan>,
        Option<SourceOwner>,
        Option<ToolchainOwner>,
        Option<(RequestExecutionLeaseIdentity, u64)>,
    ) -> io::Result<ExecutionTask>,
    H: FnMut() -> rabs_wkr::session::PressureSample,
{
    drive_session_with_reader(
        stream,
        FrameReader::default(),
        ResultRangeTask::default(),
        report,
        once,
        journal,
        artifact_transfer_enabled,
        source_transfer_enabled,
        toolchain_transfer_enabled,
        output_preview_enabled,
        execution_lease,
        toolchain_reuse_enabled,
        dependency_mode,
        input_budgets,
        None,
        None,
        false,
        launch,
        heartbeat,
    )
    .await
}

/// Production always supplies a durable journal and the admission reader.
/// None is a test seam, never an IO-failure fallback. Input verification
/// precedes durable admission and lease arming. Launch MUST retain both input
/// owners through process and drain cleanup.
#[allow(clippy::too_many_arguments)]
async fn drive_session_with_reader<S, L, H>(
    stream: &mut S,
    mut reader: FrameReader,
    mut result_ranges: ResultRangeTask,
    report: &rabs_wkr::session::CapabilityReport,
    once: bool,
    mut journal: Option<&mut WorkerJournal>,
    artifact_transfer_enabled: bool,
    source_transfer_enabled: bool,
    toolchain_transfer_enabled: bool,
    output_preview_enabled: bool,
    execution_lease: &ExecutionLeaseSelection,
    toolchain_reuse_enabled: bool,
    dependency_mode: Option<DependencySelection>,
    input_budgets: InputBudgets,
    source_cache: Option<SourceCache>,
    toolchain_file_cache: Option<ToolchainFileCache>,
    toolchain_prefix_reuse_enabled: bool,
    mut launch: L,
    mut heartbeat: H,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: FnMut(
        CanonicalExecRequest,
        Duration,
        Option<ArtifactPlan>,
        Option<SourceOwner>,
        Option<ToolchainOwner>,
        Option<(RequestExecutionLeaseIdentity, u64)>,
    ) -> io::Result<ExecutionTask>,
    H: FnMut() -> rabs_wkr::session::PressureSample,
{
    if toolchain_reuse_enabled && !toolchain_transfer_enabled {
        return Err("toolchain reuse requires toolchain transfer".to_owned());
    }
    if toolchain_file_cache.is_some() && !toolchain_transfer_enabled {
        return Err("toolchain file reuse requires toolchain transfer".to_owned());
    }
    if toolchain_prefix_reuse_enabled && toolchain_file_cache.is_none() {
        return Err("toolchain prefix reuse requires selected file reuse".to_owned());
    }
    if dependency_mode.is_some()
        && !(source_transfer_enabled && toolchain_transfer_enabled && artifact_transfer_enabled)
    {
        return Err(
            "dependency execution requires negotiated source, toolchain and artifact transfer"
                .to_owned(),
        );
    }
    if dependency_mode.is_some_and(|selected| !report.dependency_modes.contains(&selected.mode)) {
        return Err("dependency execution mode unavailable".to_owned());
    }
    let mut active: Option<ExecutionTask> = None;
    let mut last_admitted: Option<u64> = None;
    let mut pending_output: Option<PendingOutput> = None;
    let mut last_output_ack: Option<OutputIdentity> = None;
    let mut artifact_transfer = ArtifactTransferState::default();
    let mut source_transfer = SourceTransferTask::with_configuration(
        toolchain_transfer_enabled
            .then_some(rabs_sandbox::toolchain_transfer::TOOLCHAIN_INPUT_BUDGET),
        source_cache,
    );
    let mut toolchain_transfer = ToolchainTransferTask::with_prefix_configuration(
        toolchain_reuse_enabled,
        toolchain_file_cache,
        toolchain_prefix_reuse_enabled,
    );
    let mut input_deadline = InputDeadline::new(input_budgets);
    let mut deferred = DeferredFrames::default();
    let mut retained_result: Option<(u64, String)> = None;
    let outcome = async {
        loop {
            if Cx::current().is_some_and(|cx| cx.checkpoint().is_err()) { return Err("session cancelled".to_owned()); }
            let mut exit_after_reply = false;
            let reply = match next_event(&mut reader, stream, &mut active,
                &mut source_transfer, &mut toolchain_transfer, &mut deferred, &mut input_deadline,
                &mut result_ranges).await
            {
                SessionEvent::InputExpired => return Err(INPUT_DEADLINE_EXCEEDED.to_owned()),
                SessionEvent::Cancelled => return Err("session cancelled".to_owned()),
                SessionEvent::MetadataPrefetch(frame) => {
                    // Apply cancellation and renewal even while this optional
                    // bulk frame is blocked. Its original two-second bound
                    // still ends the session and joins the compiler on expiry.
                    asupersync::time::timeout(
                        asupersync::time::wall_now(), Duration::from_secs(2),
                        write_session_frame(stream, &mut reader, &frame.to_string(),
                            &mut input_deadline, &mut deferred,
                            |value| urgent_control_reply(value, active.as_ref(),
                                &mut source_transfer, &mut toolchain_transfer, execution_lease),
                            "metadata prefetch write"),
                    ).await.map_err(|_| "metadata prefetch write deadline exceeded".to_owned())??;
                    continue;
                }
                SessionEvent::SourceCompleted(result) => {
                    let completed = (*result).map_err(|error| format!("source operation failed: {error}"))?;
                    input_deadline.source_completed(&completed);
                    completed.response.map(|reply| reply.to_string())
                        .unwrap_or_else(|reason| request_error(Some(completed.request_id), &reason))
                }
                SessionEvent::ToolchainCompleted(result) => {
                    let completed = (*result).map_err(|error| format!("toolchain operation failed: {error}"))?;
                    input_deadline.toolchain_completed(&completed)?;
                    completed.response.map(|reply| reply.to_string())
                        .unwrap_or_else(|reason| request_error(Some(completed.request_id), &reason))
                }
                SessionEvent::ResultRangeCompleted(result) => {
                    let completed = result?;
                    completed.response.unwrap_or_else(|reason|
                        request_error(Some(completed.request_id), &reason))
                }
                SessionEvent::Completed { request_id, result } => {
                    let digest = active.as_ref().and_then(ExecutionTask::retained_result_digest);
                    let unstarted = active.as_ref().and_then(ExecutionTask::unstarted_execution);
                    let proven_unstarted = unstarted.as_ref().is_some_and(|proof| proof.matches(request_id));
                    drop(active.take());
                    journal_completion(journal.as_deref_mut(), request_id, &result, digest.as_deref(), unstarted.as_ref())?;
                    let reply = match *result {
                        Ok(mut completion) => {
                            let reply = completion_frame(&completion, digest.as_deref());
                            retained_result = digest.map(|digest| (request_id, digest));
                            pending_output = completion.outputs.take().map(|outputs| PendingOutput::new(request_id, outputs));
                            if let Some(bundle) = completion.artifacts.take() { artifact_transfer.retain(request_id, bundle)?; }
                            reply
                        }
                        Err(reason) => serde_json::json!({
                            "kind": "error", "request_id": request_id, "reason": reason,
                            "execution_may_have_run": !proven_unstarted, "stage": "execution-completion",
                        }).to_string(),
                    };
                    write_session_frame(stream, &mut reader, &reply, &mut input_deadline,
                        &mut deferred, |value| urgent_control_reply(value, active.as_ref(),
                            &mut source_transfer, &mut toolchain_transfer, execution_lease),
                        "result write").await?;
                    if once && pending_output.is_none() && !artifact_transfer.is_pending() { return Ok(()); }
                    continue;
                }
                SessionEvent::Frame(Ok(None)) => return Ok(()),
                SessionEvent::Frame(Err(error)) => return Err(format!("frame read: {error}")),
                SessionEvent::Frame(Ok(Some(frame))) => {
                    let value = match serde_json::from_str::<serde_json::Value>(&frame) {
                        Ok(value) => value,
                        Err(_) => {
                            write_session_frame(stream, &mut reader, &request_error(None, "malformed"),
                                &mut input_deadline, &mut deferred,
                                |value| urgent_control_reply(value, active.as_ref(),
                                    &mut source_transfer, &mut toolchain_transfer, execution_lease),
                                "error write").await?;
                            continue;
                        }
                    };
                    let request_id = value.get("request_id").and_then(serde_json::Value::as_u64);
                    let kind = value.get("kind").and_then(serde_json::Value::as_str);
                    if ((source_transfer.is_pending() || toolchain_transfer.is_pending())
                        && !matches!(kind, Some("ping" | "cancel")))
                        || (result_ranges.is_pending()
                            && !matches!(kind, Some("ping" | "cancel" | "execution-lease-renew" | "request-status")))
                    {
                        // Keep seals, range reads and release ACKs behind their
                        // accepted filesystem operation. Controls stay live; EOF
                        // abandons queued frames instead of executing them in cleanup.
                        deferred.push(frame)?;
                        continue;
                    }
                    match value.get("kind").and_then(|kind| kind.as_str()) {
                        Some("source-begin" | "source-chunk" | "source-seal") => {
                            // Count worker creation and accepted filesystem work
                            // from submission, not from a later ready response.
                            let started = Instant::now();
                            match input_deadline.source_request(request_id).and_then(|()|
                                source_transfer.submit_owned(value, source_transfer_enabled,
                                    active.is_some() || pending_output.is_some() || artifact_transfer.is_pending()))
                            {
                                Ok(()) => {
                                    input_deadline.source_submitted(
                                        request_id.ok_or("submitted source has no request_id")?, started);
                                    continue;
                                }
                                Err(reason) => request_error(request_id, &reason),
                            }
                        }
                        Some("toolchain-begin" | "toolchain-file-manifest" | "toolchain-file-manifest-seal"
                            | "toolchain-entry" | "toolchain-chunk" | "toolchain-seal") => {
                            let started = Instant::now();
                            let begins_toolchain = value["kind"] == "toolchain-begin";
                            let ready = if toolchain_transfer_enabled {
                                input_deadline.toolchain_request(request_id)
                            } else { Err("toolchain transfer not negotiated".to_owned()) };
                            match ready.and_then(|()|
                                toolchain_transfer.submit_owned(value, toolchain_transfer_enabled,
                                    active.is_some() || pending_output.is_some() || artifact_transfer.is_pending()))
                            {
                                Ok(()) => {
                                    input_deadline.toolchain_submitted(begins_toolchain, started);
                                    continue;
                                }
                                Err(reason) => request_error(request_id, &reason),
                            }
                        }
                        Some("ping") => {
                            let pressure = heartbeat();
                            serde_json::json!({
                                "kind": "heartbeat", "worker_id": report.worker_id,
                                "load_x100": pressure.load_x100, "free_disk_mib": pressure.free_disk_mib,
                                "active_request_id": active.as_ref().map(ExecutionTask::request_id),
                                "pending_output_request_id": pending_output.as_ref().map(|output| output.identity.request_id),
                                "pending_artifact_request_id": artifact_transfer.pending_request_id(),
                                "pending_source_request_id": source_transfer.request_id(),
                                "source_operation_pending": source_transfer.is_pending(),
                                "pending_toolchain_request_id": toolchain_transfer.request_id(),
                                "toolchain_operation_pending": toolchain_transfer.is_pending(),
                            }).to_string()
                        }
                        Some("request-status") => match (journal.as_deref(), request_id) {
                            (Some(journal), Some(id)) => {
                                let mut status = journal.status(id);
                                status["active_in_this_session"] = serde_json::json!(active.as_ref().is_some_and(|task| task.request_id() == id));
                                status["output_available_in_this_session"] = serde_json::json!(pending_output.as_ref().is_some_and(|output| output.identity.request_id == id));
                                status["artifacts_available_in_this_session"] = serde_json::json!(artifact_transfer.pending_request_id() == Some(id));
                                status.to_string()
                            }
                            (None, _) => request_error(request_id, "request-journal-unavailable"),
                            (_, None) => request_error(None, "request-status-requires-request-id"),
                        },
                        Some("result-resume") => {
                            // This is not admission or execution. The journal owns
                            // the original request fingerprint, startup-verified
                            // captures and authenticated recipient grant.
                            let recovered = (|| -> Result<_, String> {
                                if active.is_some() || pending_output.is_some() || artifact_transfer.is_pending()
                                    || input_deadline.is_armed()
                                {
                                    return Err("worker-busy-or-result-pending".to_owned());
                                }
                                let id = request_id.ok_or("resume requires request_id")?;
                                let original = value.get("request").ok_or("resume requires original request")?;
                                // Recovery is version-neutral: the journal verifies
                                // the full original fingerprint and recipient before
                                // exposing retained bytes. A newer execution decoder
                                // must not strand a valid result from an older context.
                                if original["kind"] != "canonical-exec"
                                    || original["request_id"].as_u64() != Some(id)
                                {
                                    return Err("resume request identity mismatch".to_owned());
                                }
                                let timeout = parse_timeout(original)?;
                                let journal = journal.as_deref_mut().ok_or("request-journal-unavailable")?;
                                let status = journal.status(id);
                                let digest = status["receipt"]["retained_result_sha256"].as_str()
                                    .ok_or("no retained result for request")?.to_owned();
                                let completion = journal.resume_result(original, timeout, artifact_transfer_enabled)
                                    .map_err(|error| error.to_string())?;
                                Ok((id, digest, completion))
                            })();
                            match recovered {
                                Ok((id, digest, mut completion)) => {
                                    let mut reply: serde_json::Value = serde_json::from_str(
                                        &completion_frame(&completion, Some(&digest)),
                                    ).map_err(|error| format!("encode recovered result: {error}"))?;
                                    reply["resumed"] = serde_json::json!(true);
                                    pending_output = completion.outputs.take().map(|outputs| PendingOutput::new(id, outputs));
                                    if let Some(bundle) = completion.artifacts.take() { artifact_transfer.retain(id, bundle)?; }
                                    retained_result = Some((id, digest));
                                    reply.to_string()
                                }
                                Err(reason) => request_error(request_id, &reason),
                            }
                        }
                        Some("artifact-read") => match artifact_transfer.prepare_read_frame(&value)
                            .and_then(|range| result_ranges.submit(range))
                        {
                            Ok(()) => continue,
                            Err(reason) => request_error(request_id, &reason),
                        },
                        Some("artifact-ack") => match artifact_transfer.acknowledge(&value) {
                            Ok(reply) => {
                                exit_after_reply = once && pending_output.is_none() && !artifact_transfer.is_pending();
                                reply
                            }
                            Err(reason) => request_error(request_id, &reason),
                        },
                        Some("output-read") => match pending_output.as_ref()
                            .ok_or_else(|| "unknown-output-request".to_owned())
                            .and_then(|output| output.prepare_read_frame(&value))
                            .and_then(|range| result_ranges.submit(range))
                        {
                            Ok(()) => continue,
                            Err(reason) => request_error(request_id, &reason),
                        },
                        Some("output-ack") => match OutputIdentity::from_ack(&value) {
                            Some(ack) if pending_output.as_ref().is_some_and(|output| output.identity == ack) => {
                                drop(pending_output.take()); last_output_ack = Some(ack);
                                exit_after_reply = once && !artifact_transfer.is_pending();
                                serde_json::json!({"kind": "output-acknowledged", "request_id": request_id, "already_released": false}).to_string()
                            }
                            Some(ack) if last_output_ack.as_ref() == Some(&ack) => {
                                serde_json::json!({"kind": "output-acknowledged", "request_id": request_id, "already_released": true}).to_string()
                            }
                            _ => request_error(request_id, "output-ack-mismatch"),
                        },
                        Some("cancel") => cancellation_reply(&value, active.as_ref(),
                            &mut source_transfer, &mut toolchain_transfer),
                        Some("execution-lease-renew") => execution_lease.renew(&value, active.as_ref())
                            .unwrap_or_else(|reason| request_error(request_id, &reason)),
                        Some("output-preview") => {
                            if !output_preview_enabled {
                                request_error(request_id, "output preview not negotiated")
                            } else {
                                // Reads only the bounded observer owned by this
                                // exact invocation. A late inactive reply is not
                                // completion and never reads a retained spool.
                                output_preview_reply(&value, active.as_ref(), last_admitted)
                                    .map(|reply| reply.to_string())
                                    .unwrap_or_else(|reason| request_error(request_id, &reason))
                            }
                        }
                        Some("canonical-exec") => {
                            let parsed = (|| {
                                let request = parse_exec_request(&value)?;
                                validate_execution_selection(&request, report, dependency_mode)?;
                                if let Some(slots) = rabs_sandbox::cargo_artifacts::nextest::fresh_execution_slots(&value)
                                    .map_err(|error| error.to_string())?
                                    && slots > report.slots
                                {
                                    return Err(format!("nextest execution requires {slots} slots but worker capacity is {}", report.slots));
                                }
                                if let Some(execution) = rabs_sandbox::cargo_artifacts::test_threads::requested(&value)
                                    .map_err(|error| error.to_string())?
                                {
                                    execution.execution_slots(report.slots).map_err(|error| error.to_string())?;
                                }
                                Ok(request)
                            })().and_then(|mut request| {
                                // A different request or a worker-local execute
                                // cannot orphan the staged owner and its clock.
                                input_deadline.execution_request(&value, toolchain_transfer_enabled)?;
                                // The lease authenticates the ORIGINAL serialized
                                // request, before any private source-path projection
                                // and before durable execution ownership is acquired.
                                let lease = execution_lease.execution_grant(&value)?;
                                let timeout = parse_timeout(&value)?;
                                let artifacts = artifacts::parse_plan(&value)?;
                                if artifacts.is_some() && !artifact_transfer_enabled {
                                    return Err("artifact transfer not negotiated".to_owned());
                                }
                                if request.dependency_context.is_some() && artifacts.is_none() {
                                    return Err("dependency execution requires declared artifacts".to_owned());
                                }
                                if let Some(path) = source_transfer.prepared_path(&value, source_transfer_enabled)? {
                                    request.workspace_backing = path;
                                }
                                if let Some(path) = toolchain_transfer.prepared_path(&value, toolchain_transfer_enabled)? {
                                    request.toolchain_backing = path;
                                }
                                Ok((request, timeout, artifacts, lease))
                            });
                            match parsed {
                                Err(reason) => request_error(request_id, &reason),
                                Ok((request, _, _, _)) if last_admitted.is_some_and(|last| request.request_id <= last) => request_error(Some(request.request_id), "stale-request-id"),
                                Ok((request, _, _, _)) if active.is_some() => request_error(Some(request.request_id), "worker-busy"),
                                Ok((request, _, _, _)) if pending_output.is_some() => request_error(Some(request.request_id), "output-unacknowledged"),
                                Ok((request, _, _, _)) if artifact_transfer.is_pending() => request_error(Some(request.request_id), "artifacts-unacknowledged"),
                                Ok((request, timeout, artifacts, lease)) => {
                                    let id = request.request_id;
                                    input_deadline.check()?;
                                    let refusal = match journal.as_deref_mut() {
                                        // Fingerprint the ORIGINAL request, not the
                                        // execution projection's private staging path.
                                        Some(journal) => journal.admit(&value, timeout)
                                            .map_err(|error| format!("persist execution admission: {error}"))?,
                                        None => None,
                                    };
                                    if let Some(reason) = refusal {
                                        request_error(Some(id), reason)
                                    } else {
                                        let (source, toolchain) = take_execution_inputs(&value,
                                            &mut source_transfer, &mut toolchain_transfer, &input_deadline,
                                            journal.as_deref_mut())?;
                                        match launch(request, timeout, artifacts, source, toolchain, lease) {
                                            Ok(task) => {
                                                // Both input owners now belong to
                                                // process/drain lifetime. Only the
                                                // execution timeout/lease applies.
                                                input_deadline.execution_inputs_consumed();
                                                last_admitted = Some(id); active = Some(task); continue;
                                            }
                                            Err(error) => {
                                                let proven_unstarted = unstarted_launch_proof(&error)
                                                    .is_some_and(|proof| proof.matches(id));
                                                if let Some(journal) = journal.as_deref_mut() {
                                                    journal.finish(id, &serde_json::json!({
                                                        "kind": "error", "request_id": id,
                                                        "reason": "execution-start-failed", "execution_may_have_run": !proven_unstarted,
                                                    }), proven_unstarted).map_err(|error| format!("persist launch failure: {error}"))?;
                                                }
                                                if proven_unstarted {
                                                    // The constructor consumed and dropped both
                                                    // staged owners without starting an executor.
                                                    // Do not keep their old upload clock armed.
                                                    input_deadline.execution_inputs_consumed();
                                                }
                                                request_error(Some(id), &format!("execution start: {error}"))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => request_error(request_id, "unknown-frame"),
                    }
                }
            };
            // ACKs describe verified receipt identities. Do not reclaim either
            // stream while the other owner is still pending, and commit their
            // joint acceptance BEFORE sending the final acknowledgment reply.
            if pending_output.is_none() && !artifact_transfer.is_pending()
                && let Some((id, digest)) = retained_result.as_ref()
            {
                let journal = journal.as_deref_mut().ok_or("retained result has no journal owner")?;
                if journal.status(*id)["receipt"]["retained_result_sha256"].as_str() != Some(digest.as_str()) {
                    return Err("retained result changed before receiver acceptance".to_owned());
                }
                journal.release_retained_result(*id)
                    .map_err(|error| format!("persist result acceptance: {error}"))?;
                retained_result = None;
            }
            write_session_frame(stream, &mut reader, &reply, &mut input_deadline,
                &mut deferred, |value| urgent_control_reply(value, active.as_ref(),
                    &mut source_transfer, &mut toolchain_transfer, execution_lease),
                "control write").await?;
            if exit_after_reply { return Ok(()); }
        }
    }.await;
    // Revoke both owners before any joined teardown. In-flight filesystem work
    // can finish, but neither a late seal nor a blocked ACK becomes authority.
    if let Some(id) = source_transfer.request_id() {
        source_transfer.cancel(id);
    }
    if let Some(id) = toolchain_transfer.request_id() {
        toolchain_transfer.cancel(id);
    }
    // All transport failure/EOF paths cancel and await the single owned process.
    // Anonymous snapshots disappear on disconnect; sealed retained bytes and
    // their journal pointer survive until complete receiver acceptance.
    if let Some(mut task) = active.take() {
        task.cancel(StopReason::SessionLost);
        let request_id = task.request_id();
        let cleanup = task.wait().await;
        journal_completion(
            journal,
            request_id,
            &cleanup,
            task.retained_result_digest().as_deref(),
            task.unstarted_execution().as_ref(),
        )?;
        if outcome.is_ok() {
            cleanup.map_err(|e| format!("session cleanup: {e}"))?;
        }
    }
    // Join the bounded range read before releasing its original output owners.
    // The retained journal is unchanged; disconnect never acknowledges data.
    drop(result_ranges);
    drop(pending_output);
    drop(artifact_transfer);
    // Closing the task joins its single accepted filesystem operation before
    // staged source can be removed. This is not cancellable kernel I/O; a
    // stuck filesystem can still delay teardown, but no worker is detached.
    drop(source_transfer);
    drop(toolchain_transfer);
    outcome
}

fn worker_hello(
    report: &rabs_wkr::session::CapabilityReport,
    journal: &WorkerJournal,
    toolchain_file_cache_enabled: bool,
    load_x100: Option<u64>,
) -> String {
    serde_json::json!({
        "kind": "worker-hello", "worker_id": report.worker_id,
        "canonical": report.canonical_namespace, "slots": report.slots, "token_id": 1,
        "load_x100": load_x100,
        "output_transfers": [OUTPUT_TRANSFER], "artifact_transfers": [ARTIFACT_TRANSFER],
        "output_previews": [OUTPUT_PREVIEW_VERSION],
        "metadata_prefetches": if cfg!(target_os = "linux") { vec![METADATA_PREFETCH_VERSION] } else { Vec::<&str>::new() },
        "source_transfers": [SOURCE_TRANSFER],
        "captured_stdin_versions": if cfg!(target_os = "linux") { vec![rabs_sandbox::captured_stdin::CAPTURED_STDIN_VERSION] } else { Vec::<&str>::new() },
        "toolchain_transfers": [TOOLCHAIN_TRANSFER_VERSION],
        "toolchain_reuses": [TOOLCHAIN_REUSE_VERSION],
        "toolchain_file_reuses": if toolchain_file_cache_enabled { vec![TOOLCHAIN_FILE_REUSE_VERSION] } else { Vec::<&str>::new() },
        "toolchain_prefix_reuses": if toolchain_file_cache_enabled { vec![TOOLCHAIN_PREFIX_REUSE_VERSION] } else { Vec::<&str>::new() },
        "execution_leases": [REQUEST_EXECUTION_LEASE_VERSION],
        "command_contexts": [rabs_sandbox::process_context::COMMAND_CONTEXT_VERSION],
        "nextest_admission_versions": [rabs_sandbox::cargo_artifacts::nextest::RUNTIME_ADMISSION_VERSION],
        "cargo_test_admission_versions": [rabs_sandbox::cargo_artifacts::test_threads::RUNTIME_ADMISSION_VERSION],
        "dependency_contexts": if report.landlock_required {
            Vec::<&str>::new()
        } else {
            vec![DEPENDENCY_CONTEXT_VERSION, CANONICAL_DEPENDENCY_CONTEXT_VERSION,
                CANONICAL_WORKSPACE_CONTEXT_VERSION, CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION]
        },
        "dependency_native_inputs": [CANONICAL_NATIVE_METADATA_CAPABILITY, CANONICAL_NATIVE_ROOTS_CAPABILITY, CANONICAL_NATIVE_MODIFIERS_CAPABILITY],
        "dependency_execution_modes": report.dependency_modes.iter()
            .map(|mode| mode.as_str()).collect::<Vec<_>>(),
        "dependency_execution_hosts": DependencyExecutionHost::native().into_iter()
            .map(DependencyExecutionHost::as_str).collect::<Vec<_>>(),
        "toolchain_datasets": [rabs_sandbox::toolchain_dataset::TOOLCHAIN_DATASET_VERSION],
        "recovery_protocols": [RECOVERY_PROTOCOL],
        "result_retentions": [RESULT_RETENTION],
        "boot_generation": journal.boot_generation().0,
        "incarnation": format!("{:032x}", journal.incarnation().0),
        "request_high_water": journal.high_water(),
        "retained_result_available": journal.has_retained_result(),
        "request_id_policy": "worker-endpoint-monotonic",
        "isolation_capabilities": {
            "cgroup_v2": report.cgroup_v2,
            "cgroup_v2_delegated": report.cgroup_v2_delegated,
            "landlock": report.landlock,
            "landlock_required": report.landlock_required,
            "landlock_profiles": if report.landlock {
                vec![rabs_sandbox::landlock::PROFILE]
            } else {
                Vec::<&str>::new()
            },
            "overlayfs": report.overlayfs,
            "host_runtime_epoch_sha256": report.host_runtime_epoch_sha256,
        },
    })
    .to_string()
}

/// Preserve the worker's process-lifetime runtime roots across reconnects.
/// Diagnostic retention may still own files beneath them after a session ends;
/// creating a session-scoped TempDir here would discard those files too early.
/// New Unix roots are private from creation, independent of a permissive umask.
/// Existing roots are checked without changing permissions or adopting aliases.
fn prepare_runtime_directory(path: &std::path::Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "worker runtime root must be a real directory, not a symlink or file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "worker runtime root must not be writable by group or other users",
            ));
        }
        #[cfg(target_os = "linux")]
        if metadata.uid() != rustix::process::geteuid().as_raw() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "worker runtime root must be owned by the worker",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn session_loop(
    cx: &Cx,
    coordinator: &str,
    report: &rabs_wkr::session::CapabilityReport,
    once: bool,
    journal: &mut WorkerJournal,
    health: &mut reconnect::SessionHealth,
    resources: reconnect::RuntimeResources,
    pressure: PressureMonitor,
) -> Result<(), String> {
    let mut stream = rabs_asupersync::worker_transport::connect_worker(coordinator).await?;
    cx.trace("rabs-wkr connected to coordinator");
    let local_identity = stream.local_identity();
    // The recipient is the key TLS actually authenticated, never a hello or
    // request field. A plaintext fixture cannot recover a TLS-bound result.
    let recipient = match &stream {
        rabs_asupersync::worker_transport::WorkerConnection::Authenticated { peer, .. } => {
            ResultRecipient::TlsSpki(peer.identity.fingerprint)
        }
        rabs_asupersync::worker_transport::WorkerConnection::LoopbackFixture(_) => {
            ResultRecipient::LoopbackFixture
        }
    };
    let target_scope =
        rabs_wkr::target_cache::TargetCacheScope::new(&report.worker_id, coordinator, &recipient);
    let mut reader = FrameReader::default();
    let first = asupersync::time::timeout(
        asupersync::time::wall_now(),
        SESSION_ADMISSION_TIMEOUT,
        async {
            // Extend, rather than replace, the journal/artifact hello: transport
            // authentication does not replace durable execution ownership.
            let sample = pressure.snapshot();
            let mut hello: serde_json::Value = serde_json::from_str(&worker_hello(
                report,
                journal,
                resources.toolchain_file_cache.is_some(),
                sample.load_x100,
            ))
            .map_err(|e| format!("local worker hello: {e}"))?;
            if let Some(identity) = local_identity {
                hello["peer_id"] = serde_json::json!(
                    identity
                        .peer_id
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                );
                let transport_version = rabs_asupersync::worker_transport::ATP_WIRE_VERSION;
                hello["transport"] = serde_json::json!({
                    "minimum_compatible":transport_version,"current":transport_version,
                });
                hello["application"] = serde_json::json!({"minimum_compatible":1,"current":1});
                hello["standby_protocols"] = serde_json::json!([worker_standby::VERSION]);
                // Only send extended pongs when an upgraded coordinator asks.
                hello["standby_disk_pressure_v1"] = serde_json::json!(true);
                hello["standby_resource_pressure_v1"] = serde_json::json!(true);
                hello["free_disk_mib"] = serde_json::json!(sample.free_disk_mib);
                hello["memory_available_mib"] = serde_json::json!(sample.memory_available_mib);
                hello["memory_psi_permille"] = serde_json::json!(sample.memory_psi_permille);
                hello["io_psi_permille"] = serde_json::json!(sample.io_psi_permille);
                hello
                    .as_object_mut()
                    .ok_or("local worker hello is not an object")?
                    .remove("token_id");
            }
            write_frame(&mut stream, &hello.to_string())
                .await
                .map_err(|e| format!("hello write: {e}"))?;
            reader
                .read(&mut stream)
                .await
                .map_err(|e| format!("handshake read: {e}"))?
                .ok_or_else(|| "no worker session admission".to_owned())
        },
    )
    .await
    .map_err(|_| "worker initial admission deadline exceeded".to_owned())??;
    let first = wait_for_worker_admission(
        &mut stream,
        &mut reader,
        first,
        local_identity.is_some(),
        &mut health.confirmed_standby_for,
        worker_standby::IDLE_TIMEOUT,
        worker_standby::PONG_TIMEOUT,
        pressure.clone(),
    )
    .await?;
    let (
        capture_output,
        capture_artifacts,
        retain_result,
        receive_sources,
        receive_toolchain,
        reuse_toolchain,
        reuse_toolchain_files,
        reuse_toolchain_prefixes,
        output_preview,
        metadata_prefetch,
        execution_lease,
        dependency_context,
    ) = asupersync::time::timeout(
        asupersync::time::wall_now(),
        SESSION_ADMISSION_TIMEOUT,
        async {
            let mut challenge_session = None;
            let ack =
                match local_identity {
                    Some(identity) => {
                        let challenge: serde_json::Value = serde_json::from_str(&first)
                            .map_err(|e| format!("worker challenge JSON: {e}"))?;
                        let positive = |key: &str| -> Result<u64, String> {
                            challenge
                                .get(key)
                                .and_then(serde_json::Value::as_u64)
                                .filter(|value| *value != 0)
                                .ok_or_else(|| format!("invalid worker challenge {key}"))
                        };
                        let session = positive("session_id")?;
                        challenge_session = Some(session);
                        let operation = positive("operation_id")?;
                        let token = positive("token_id")?;
                        let peer_id: String = identity
                            .peer_id
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect();
                        let scope = format!("canonical-probes:{peer_id}");
                        if challenge["kind"] != "session-challenge"
                            || challenge["capability"].as_u64() != Some(3)
                            || challenge["scope"].as_str() != Some(scope.as_str())
                            || positive("expires_seq")? <= 1
                        {
                            return Err("unexpected authenticated worker capability".to_owned());
                        }
                        write_frame(&mut stream, &serde_json::json!({
                        "kind":"worker-auth", "session_id":session, "operation_id":operation,
                        "token_id":token, "peer_id":peer_id,
                    }).to_string()).await.map_err(|e| format!("worker auth write: {e}"))?;
                        let ack = reader
                            .read(&mut stream)
                            .await
                            .map_err(|e| format!("worker auth response: {e}"))?
                            .ok_or("no authenticated session-ok")?;
                        let value: serde_json::Value = serde_json::from_str(&ack)
                            .map_err(|e| format!("worker session JSON: {e}"))?;
                        validate_authenticated_session_versions(&value)?;
                        if value["session_id"].as_u64() != Some(session)
                            || value["publication"] != "disabled"
                            || value["resume"] != "unsupported"
                        {
                            return Err(
                                "worker session grant does not match its challenge".to_owned()
                            );
                        }
                        ack
                    }
                    None => first,
                };
            if !session_ack_accepted(&ack) {
                return Err(format!("handshake refused: {ack}"));
            }
            let output = output_transfer_requested(&ack)?;
            let artifacts = artifacts::transfer_requested(&ack)?;
            validate_recovery_selection(&ack)?;
            let retain = result_retention_requested(&ack)?;
            let source = source_transfer::selected(&ack)?;
            let toolchain = toolchain_transfer::selected(&ack, local_identity.is_some(), source)?;
            let reuse =
                toolchain_transfer::selected_reuse(&ack, local_identity.is_some(), toolchain)?;
            let file_reuse = toolchain_transfer::selected_file_reuse(
                &ack,
                local_identity.is_some(),
                toolchain,
                resources.toolchain_file_cache.is_some(),
            )?;
            let prefix_reuse = toolchain_transfer::selected_prefix_reuse(
                &ack,
                local_identity.is_some(),
                file_reuse,
            )?;
            let preview = output_preview_requested(&ack)?;
            let prefetch = metadata_prefetch_requested(&ack)?;
            let dependency_context = dependency_context_selection(
                &ack,
                &report.dependency_modes,
                local_identity.is_some(),
                output,
                artifacts,
                source,
                toolchain,
            )?;
            let lease = execution_lease_selection(
                &ack,
                local_identity.is_some(),
                challenge_session,
                journal,
            )?;
            if local_identity.is_some() && !output {
                return Err("authenticated worker requires complete output retrieval".to_owned());
            }
            Ok::<_, String>((
                output,
                artifacts,
                retain,
                source,
                toolchain,
                reuse,
                file_reuse,
                prefix_reuse,
                preview,
                prefetch,
                lease,
                dependency_context,
            ))
        },
    )
    .await
    .map_err(|_| "worker session admission deadline exceeded".to_owned())??;
    let cargo_home = worker_cargo_home();
    let home = std::env::temp_dir().join(format!("rabs-wkr-home-{}", std::process::id()));
    let spills = std::env::temp_dir().join(format!("rabs-wkr-spill-{}", std::process::id()));
    for path in [&cargo_home, &home, &spills] {
        if let Some(cache) = &resources.source_cache {
            cache
                .validate_runtime_root(path)
                .map_err(|error| error.to_string())?;
        }
        if let Some(cache) = &resources.toolchain_file_cache {
            cache
                .validate_runtime_root(path)
                .map_err(|error| error.to_string())?;
        }
        prepare_runtime_directory(path).map_err(|e| format!("prepare {}: {e}", path.display()))?;
    }
    let journal_root = journal.storage_root().to_path_buf();
    journal.clear_result_recipient();
    if retain_result {
        journal.authorize_result_recipient(recipient.clone());
    }
    if let Err(refusal) = stream.check_record_zero_rtt_admission("canonical-exec") {
        return Err(refusal.to_string());
    }
    health.admitted_at = Some(std::time::Instant::now());
    let outcome = drive_session_with_reader(
        &mut stream,
        reader,
        ResultRangeTask::default(),
        report,
        once,
        Some(&mut *journal),
        capture_artifacts,
        receive_sources,
        receive_toolchain,
        output_preview,
        &execution_lease,
        reuse_toolchain,
        dependency_context,
        InputBudgets::default(),
        resources.source_cache.clone(),
        resources
            .toolchain_file_cache
            .clone()
            .filter(|_| reuse_toolchain_files),
        reuse_toolchain_prefixes,
        |request, timeout, artifacts, source, toolchain, lease| {
            let cargo_home = cargo_home.clone();
            let home = home.clone();
            let spills = spills.clone();
            let slots = report.slots;
            let require_landlock = report.landlock_required;
            let host_budget = resources.host_budget.clone();
            let source_cache = resources.source_cache.clone();
            let toolchain_file_cache = resources.toolchain_file_cache.clone();
            let target_cache = resources.target_cache.clone();
            let runtime_pool = resources.runtime_pool.clone();
            let id = request.request_id;
            let retention = retain_result.then(|| (journal_root.as_path(), recipient.clone()));
            let execute = move |control: rabs_wkr::execution::ExecutionControl| {
                // Ownership is inside the blocking executor, not the read future.
                // Cancellation/disconnect cannot remove source before process drain.
                if capture_output {
                    control.request_output_capture();
                }
                if metadata_prefetch {
                    control.request_metadata_prefetch();
                }
                let resources = ExecutionResources {
                    slots,
                    require_landlock,
                    host_budget: host_budget.as_deref(),
                    source_cache: source_cache.as_ref(),
                    toolchain_file_cache: toolchain_file_cache.as_ref(),
                    runtime_pool: runtime_pool.as_deref(),
                    target_cache: target_cache.as_ref().map(|cache| (cache, target_scope)),
                };
                match source.as_ref() {
                    Some(source) => execute_uploaded_canonical_controlled(
                        &request,
                        &cargo_home,
                        &home,
                        resources,
                        &spills,
                        &control,
                        UploadedInputs { source, toolchain },
                    ),
                    None => {
                        // Admission excludes transferred toolchains without
                        // source, but retain any input owner through cleanup
                        // even if a future caller violates that selection.
                        let _toolchain_owner = toolchain;
                        execute_canonical_controlled(
                            &request,
                            &cargo_home,
                            &home,
                            resources,
                            &spills,
                            &control,
                        )
                    }
                }
            };
            ExecutionTask::spawn_for_journaled_delivery(
                id, timeout, artifacts, retention, lease, execute,
            )
        },
        || pressure.snapshot(),
    )
    .await;
    journal.clear_result_recipient();
    outcome
}

fn validate_authenticated_session_versions(value: &serde_json::Value) -> Result<(), String> {
    let transport = u64::from(rabs_asupersync::worker_transport::ATP_WIRE_VERSION);
    if value["transport"].as_u64() != Some(transport) || value["application"].as_u64() != Some(1) {
        return Err(
            "worker session selected unsupported transport or application version".to_owned(),
        );
    }
    Ok(())
}

fn session_ack_accepted(frame: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(frame)
        .ok()
        .and_then(|value| {
            value
                .get("kind")
                .and_then(|kind| kind.as_str())
                .map(|kind| kind == "session-ok")
        })
        .unwrap_or(false)
}

fn validate_recovery_selection(frame: &str) -> Result<(), String> {
    let value: serde_json::Value =
        serde_json::from_str(frame).map_err(|e| format!("handshake JSON: {e}"))?;
    match value.get("recovery_protocol") {
        None => Ok(()), // Admission remains durable without status negotiation.
        Some(value) if value.as_str() == Some(RECOVERY_PROTOCOL) => Ok(()),
        Some(_) => Err("unsupported recovery_protocol selection".to_owned()),
    }
}

fn output_transfer_requested(frame: &str) -> Result<bool, String> {
    let value: serde_json::Value =
        serde_json::from_str(frame).map_err(|e| format!("handshake JSON: {e}"))?;
    match value.get("output_transfer") {
        None => Ok(false),
        Some(value) if value.as_str() == Some(OUTPUT_TRANSFER) => Ok(true),
        Some(_) => Err("unsupported output_transfer selection".to_owned()),
    }
}

fn output_preview_requested(frame: &str) -> Result<bool, String> {
    let value: serde_json::Value =
        serde_json::from_str(frame).map_err(|error| format!("handshake JSON: {error}"))?;
    match value.get("output_preview") {
        None => Ok(false),
        Some(value) if value.as_str() == Some(OUTPUT_PREVIEW_VERSION) => Ok(true),
        Some(_) => Err("unsupported output_preview selection".to_owned()),
    }
}

fn metadata_prefetch_requested(frame: &str) -> Result<bool, String> {
    let value: serde_json::Value =
        serde_json::from_str(frame).map_err(|error| format!("handshake JSON: {error}"))?;
    match value.get("metadata_prefetch") {
        None => Ok(false),
        Some(value) if value.as_str() == Some(METADATA_PREFETCH_VERSION) => {
            if !cfg!(target_os = "linux")
                || !output_transfer_requested(frame)?
                || !artifacts::transfer_requested(frame)?
            {
                return Err(
                    "metadata prefetch requires complete Linux output/artifact delivery".into(),
                );
            }
            Ok(true)
        }
        Some(_) => Err("unsupported metadata_prefetch selection".into()),
    }
}

fn result_retention_requested(frame: &str) -> Result<bool, String> {
    let value: serde_json::Value =
        serde_json::from_str(frame).map_err(|e| format!("handshake JSON: {e}"))?;
    match value.get("result_retention") {
        None => Ok(false),
        Some(value) if value.as_str() == Some(RESULT_RETENTION) => {
            if !output_transfer_requested(frame)? {
                return Err("durable result retention requires complete output transfer".to_owned());
            }
            Ok(true)
        }
        Some(_) => Err("unsupported result_retention selection".to_owned()),
    }
}

/// This extension can only run with authenticated input and complete result
/// transfer. Selection is explicit: a malformed or unknown grant cannot be
/// ignored and an old peer cannot silently execute different path semantics.
fn dependency_context_selection(
    frame: &str,
    supported: &[DependencyExecutionMode],
    authenticated: bool,
    output: bool,
    artifacts: bool,
    source: bool,
    toolchain: bool,
) -> Result<Option<DependencySelection>, String> {
    let value: serde_json::Value =
        serde_json::from_str(frame).map_err(|error| error.to_string())?;
    match value.get("dependency_context") {
        None if value.get("dependency_execution_mode").is_none() => Ok(None),
        None => Err("dependency execution mode requires a versioned context".to_owned()),
        Some(selected)
            if matches!(
                selected.as_str(),
                Some(
                    DEPENDENCY_CONTEXT_VERSION
                        | CANONICAL_DEPENDENCY_CONTEXT_VERSION
                        | CANONICAL_WORKSPACE_CONTEXT_VERSION
                        | CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION
                )
            ) =>
        {
            let version =
                if selected.as_str() == Some(CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION) {
                    CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION
                } else if selected.as_str() == Some(CANONICAL_WORKSPACE_CONTEXT_VERSION) {
                    CANONICAL_WORKSPACE_CONTEXT_VERSION
                } else if selected.as_str() == Some(CANONICAL_DEPENDENCY_CONTEXT_VERSION) {
                    CANONICAL_DEPENDENCY_CONTEXT_VERSION
                } else {
                    DEPENDENCY_CONTEXT_VERSION
                };
            let mode = match value
                .get("dependency_execution_mode")
                .and_then(serde_json::Value::as_str)
            {
                Some("metadata") => DependencyExecutionMode::Metadata,
                Some("rlib") => DependencyExecutionMode::Rlib,
                Some("closed-metadata") => DependencyExecutionMode::ClosedMetadata,
                _ => return Err("unsupported dependency_execution_mode selection".to_owned()),
            };
            if (mode == DependencyExecutionMode::ClosedMetadata)
                != (version == CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION)
            {
                return Err("closed metadata requires its exact workspace context and mode".into());
            }
            if !supported.contains(&mode) {
                return Err("dependency execution mode unavailable".to_owned());
            }
            if !(authenticated && output && artifacts && source && toolchain) {
                return Err(
                    "dependency context requires authenticated input and complete result transfer"
                        .to_owned(),
                );
            }
            Ok(Some(DependencySelection { version, mode }))
        }
        Some(_) => Err("unsupported dependency_context selection".to_owned()),
    }
}

/// Bind every new execution to its selected and measured namespace before
/// durable admission. A recovery session may retrieve sealed results without
/// selecting any execution profile; it cannot use that to launch a command.
fn validate_execution_selection(
    request: &CanonicalExecRequest,
    report: &rabs_wkr::session::CapabilityReport,
    selected: Option<DependencySelection>,
) -> Result<(), String> {
    rabs_wkr::session::admit_landlock_execution(
        report.landlock_required,
        report.landlock,
        request.dependency_context.is_some(),
    )
    .map_err(|refusal| refusal.reason().to_owned())?;
    match (request.dependency_context.as_ref(), selected) {
        (Some(context), Some(selected)) if context.version() != selected.version => {
            Err("dependency context version does not match negotiation".to_owned())
        }
        (Some(context), Some(selected))
            if context.execution_mode() == selected.mode
                && report.dependency_modes.contains(&selected.mode) =>
        {
            Ok(())
        }
        (Some(_), None) => Err("dependency context not negotiated".to_owned()),
        (Some(_), Some(_)) => {
            Err("dependency execution mode does not match negotiation".to_owned())
        }
        (None, Some(_)) => {
            Err("dependency session requires its negotiated execution context".to_owned())
        }
        (None, None) if report.canonical_namespace => Ok(()),
        (None, None) => Err("canonical namespace unavailable".to_owned()),
    }
}

fn parse_timeout(value: &serde_json::Value) -> Result<Duration, String> {
    match value.get("timeout_ms") {
        None => Ok(DEFAULT_EXECUTION_TIMEOUT),
        Some(value) => {
            let millis = value
                .as_u64()
                .filter(|millis| *millis != 0)
                .ok_or("timeout_ms must be a positive integer")?;
            Ok(Duration::from_millis(millis).min(DEFAULT_EXECUTION_TIMEOUT))
        }
    }
}

fn parse_exec_request(value: &serde_json::Value) -> Result<CanonicalExecRequest, String> {
    if value.get("toolchain_source").is_some() {
        return Err(
            "toolchain_source is local preparation input, not an execution field".to_owned(),
        );
    }
    let text = |name: &str| -> Result<String, String> {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty() && !text.contains('\0'))
            .map(str::to_owned)
            .ok_or_else(|| format!("exec request missing or invalid {name}"))
    };
    let args = match value.get("args") {
        None => Vec::new(),
        Some(value) => value
            .as_array()
            .ok_or("args must be an array")?
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|arg| !arg.contains('\0'))
                    .map(str::to_owned)
                    .ok_or_else(|| "every argument must be a NUL-free string".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    let jobserver_grant = match value.get("jobserver_grant") {
        None => None,
        Some(value) => Some(
            u32::try_from(
                value
                    .as_u64()
                    .ok_or("jobserver_grant must be an unsigned integer")?,
            )
            .unwrap_or(u32::MAX),
        ),
    };
    let dependency_context = parse_dependency_context(value)?;
    // Validate new executions before staged-input adoption or durable journal
    // admission. Sealed-result recovery keeps its original opaque request and
    // does not pass through this decoder or require this newer capability.
    if dependency_context.is_some() {
        let required = value
            .get("dependency_execution_host")
            .and_then(serde_json::Value::as_str)
            .and_then(DependencyExecutionHost::parse)
            .ok_or("dependency execution requires a supported compiler host capability")?;
        if Some(required) != DependencyExecutionHost::native() {
            return Err("worker cannot execute the required compiler host ISA".to_owned());
        }
    } else if value.get("dependency_execution_host").is_some() {
        return Err("compiler host capability requires a dependency execution context".to_owned());
    }
    let program = text("program")?;
    let source_manifest = source_transfer::request_manifest(value)?;
    let captured_stdin =
        rabs_sandbox::captured_stdin::validate_request(value, source_manifest.as_ref())
            .map_err(|error| error.to_string())?;
    let transferred_toolchain = toolchain_transfer::request_identity(value)?;
    let toolchain_identity = rabs_wkr::session::parse_toolchain_identity(value)?;
    if let Some(context) = &dependency_context
        && (program != context.compiler()
            || source_manifest.is_none()
            || transferred_toolchain.is_none()
            || toolchain_identity.is_none()
            || value.get("cargo_home").is_some())
    {
        return Err(
            "dependency execution requires its exact compiler and plain transferred inputs"
                .to_owned(),
        );
    }
    // A source-bearing request has no worker path on the wire. Only the live
    // admission path can fill this slot from the exact sealed source owner.
    let workspace_backing = if source_manifest.is_some() {
        String::new()
    } else {
        text("workspace_backing")?
    };
    let toolchain_backing = if transferred_toolchain.is_some() {
        String::new()
    } else {
        text("toolchain_backing")?
    };
    let request = CanonicalExecRequest {
        request_id: value
            .get("request_id")
            .and_then(serde_json::Value::as_u64)
            .ok_or("exec request missing request_id")?,
        program,
        args,
        toolchain_backing,
        toolchain_identity,
        workspace_backing,
        jobserver_grant,
        command_context: parse_command_context(value)?,
        captured_stdin,
        dependency_context,
    };
    if request.dependency_context.is_some() {
        rabs_wkr::session::validate_dependency_execution(
            &request,
            artifacts::parse_plan(value)?.as_ref(),
            source_manifest.as_ref(),
        )?;
    }
    Ok(request)
}

#[cfg(test)]
#[path = "tests"]
mod tests {
    use super::*;
    use asupersync::io::ReadBuf;
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Wake, Waker};
    use std::time::Instant;

    #[path = "../main/tests/dependency_tests.rs"]
    mod dependency_tests;
    #[cfg(unix)]
    mod source_tests;

    #[test]
    fn configured_host_capacity_bounds_execution_slots_without_changing_probe_facts() {
        let measured = report();
        for (capacity, slots) in [(None, 4), (Some(2), 2), (Some(4), 4), (Some(8), 4)] {
            let bounded = bound_execution_capacity(measured.clone(), capacity);
            let mut expected = measured.clone();
            expected.slots = slots;
            assert_eq!(bounded, expected);
        }
    }

    #[test]
    fn pressure_snapshot_expires_from_probe_start_and_preserves_unknown_metrics() {
        let monitor = PressureMonitor::default();
        let started = Instant::now();
        assert_eq!(monitor.snapshot_at(started), PressureSample::default());
        let partial = PressureSample {
            load_x100: Some(0),
            free_disk_mib: None,
            ..PressureSample::default()
        };
        monitor.shared.state.lock().unwrap().sample = Some((started, partial));
        assert_eq!(monitor.snapshot_at(started), partial);
        assert_eq!(
            monitor.snapshot_at(started + worker_standby::LOAD_MAX_AGE),
            PressureSample::default(),
        );
        // A late completion is still aged from the start of its probe. Neither
        // an unknown disk measurement nor a known idle CPU is synthesized.
        monitor.shared.state.lock().unwrap().sample = Some((started, pressure()));
        assert_eq!(
            monitor.snapshot_at(started + worker_standby::LOAD_MAX_AGE),
            PressureSample::default(),
        );
    }

    #[test]
    fn pressure_sampler_stop_wakes_idle_thread_and_invalidates_surviving_handles() {
        let sampler = PressureSampler::spawn(pressure, Duration::from_secs(20)).unwrap();
        let monitor = sampler.monitor();
        let until = Instant::now() + Duration::from_secs(5);
        while monitor.snapshot() != pressure() {
            assert!(
                Instant::now() < until,
                "initial pressure probe did not finish"
            );
            std::thread::yield_now();
        }
        let (done, joined) = std::sync::mpsc::sync_channel(1);
        let shutdown = std::thread::spawn(move || {
            drop(sampler);
            done.send(()).unwrap();
        });
        let completed = joined.recv_timeout(Duration::from_secs(5));
        // Join even on a failed timing assertion, so the test itself does not
        // abandon the owned sampler it is checking.
        shutdown.join().unwrap();
        completed.expect("shutdown waited for the sampler's idle interval");
        assert_eq!(monitor.snapshot(), PressureSample::default());
    }

    #[test]
    fn pressure_sampler_failure_clears_last_sample_without_restarting() {
        let calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = Arc::clone(&calls);
        let (entered, entering) = std::sync::mpsc::sync_channel(1);
        let (release, released) = std::sync::mpsc::sync_channel(1);
        let sampler = PressureSampler::spawn(
            move || {
                if worker_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return pressure();
                }
                entered.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(10)).unwrap();
                panic!("injected pressure probe failure");
            },
            Duration::from_millis(1),
        )
        .unwrap();
        let monitor = sampler.monitor();
        entering.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(monitor.snapshot(), pressure());
        release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while !monitor.shared.state.lock().unwrap().stopped {
            assert!(
                Instant::now() < until,
                "failed pressure sampler did not stop"
            );
            std::thread::yield_now();
        }
        assert_eq!(monitor.snapshot(), PressureSample::default());
        drop(sampler);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn source_cache_settings_enable_bounded_default_and_allow_explicit_disable() {
        use std::ffi::OsStr;
        assert_eq!(source_cache_limit(None, None).unwrap(), 512 * 1024 * 1024);
        assert_eq!(
            source_cache_limit(None, Some(OsStr::new("1073741824"))).unwrap(),
            1 << 30
        );
        assert_eq!(
            source_cache_limit(Some("0"), Some(OsStr::new("invalid"))).unwrap(),
            0
        );
        assert_eq!(
            source_cache_limit(Some("8589934592"), None).unwrap(),
            source_transfer::MAX_SOURCE_CACHE_BYTES
        );
        for value in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1\n",
            "1.5",
            "8589934593",
            "99999999999",
        ] {
            assert!(source_cache_limit(Some(value), None).is_err(), "{value:?}");
            assert!(
                source_cache_limit(None, Some(OsStr::new(value))).is_err(),
                "{value:?}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let invalid = OsStr::from_bytes(b"\xff");
            assert!(source_cache_limit(None, Some(invalid)).is_err());
            assert_eq!(source_cache_limit(Some("0"), Some(invalid)).unwrap(), 0);
        }
    }

    #[test]
    fn sdk_file_recovery_is_opt_in_with_an_independent_bounded_budget() {
        use std::ffi::OsStr;
        assert_eq!(toolchain_file_cache_limit(None).unwrap(), 0);
        assert_eq!(
            toolchain_file_cache_limit(Some(OsStr::new("0"))).unwrap(),
            0
        );
        assert_eq!(
            toolchain_file_cache_limit(Some(OsStr::new("2147483648"))).unwrap(),
            2 * 1024 * 1024 * 1024
        );
        assert_eq!(
            toolchain_file_cache_limit(Some(OsStr::new("68719476736"))).unwrap(),
            toolchain_transfer::MAX_TOOLCHAIN_FILE_CACHE_BYTES
        );
        for invalid in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "68719476737",
            "99999999999999999999",
        ] {
            assert!(
                toolchain_file_cache_limit(Some(OsStr::new(invalid))).is_err(),
                "{invalid:?}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert!(toolchain_file_cache_limit(Some(OsStr::from_bytes(b"\xff"))).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn source_cache_default_directory_reuses_across_sessions_and_disable_omits_it() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        fn exchange(task: &mut SourceTransferTask, frame: &serde_json::Value) -> serde_json::Value {
            task.submit(frame, true, false).unwrap();
            wait(poll_fn(|cx| task.poll_completion(cx)))
                .unwrap()
                .response
                .unwrap()
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let bytes = b"real source bytes";
        let digest = Sha256::digest(bytes).into();
        let manifest = rabs_sandbox::source_transfer::SourceManifest::new(vec![
            rabs_sandbox::source_transfer::SourceFile {
                path: "lib.rs".into(),
                len: bytes.len() as u64,
                sha256: digest,
                executable: false,
            },
        ])
        .unwrap();
        let manifest = serde_json::json!({"manifest_sha256":source_transfer::hex(&manifest.digest()), "files":[{
            "path":"lib.rs", "bytes":bytes.len(), "sha256":source_transfer::hex(&digest), "executable":false,
        }]});
        let begin = serde_json::json!({"kind":"source-begin", "request_id":41, "manifest":manifest, "allow_cached_files":true});
        let seal = serde_json::json!({"kind":"source-seal", "request_id":41, "manifest_sha256":manifest["manifest_sha256"]});
        let capacity = source_cache_limit(None, None).unwrap();
        let mut cold = SourceTransferTask::with_configuration(
            None,
            prepare_source_cache(root.path(), None, capacity).unwrap(),
        );
        assert_eq!(
            exchange(&mut cold, &begin)["missing_files"],
            serde_json::json!(["lib.rs"])
        );
        exchange(
            &mut cold,
            &serde_json::json!({"kind":"source-chunk", "request_id":41,
            "manifest_sha256":manifest["manifest_sha256"], "path":"lib.rs", "offset":0,
            "data_hex":source_transfer::hex(bytes), "chunk_sha256":source_transfer::hex(&digest)}),
        );
        assert_eq!(exchange(&mut cold, &seal)["sealed"], true);
        drop(cold);
        assert!(root.path().join("source-files-v1").is_dir());

        let mut warm = SourceTransferTask::with_configuration(
            None,
            prepare_source_cache(root.path(), None, capacity).unwrap(),
        );
        let reply = exchange(&mut warm, &begin);
        assert_eq!(reply["missing_files"], serde_json::json!([]));
        assert_eq!(reply["source_reused_bytes"], bytes.len());
        assert_eq!(reply["sealed"], false);
        assert_eq!(exchange(&mut warm, &seal)["sealed"], true);
        drop(warm);

        let mut disabled = SourceTransferTask::with_configuration(
            None,
            prepare_source_cache(root.path(), None, 0).unwrap(),
        );
        let reply = exchange(&mut disabled, &begin);
        assert_eq!(reply["missing_files"], serde_json::json!(["lib.rs"]));
        assert_eq!(reply["source_reused_bytes"], 0);
        assert!(
            prepare_source_cache(
                root.path(),
                Some(std::ffi::OsStr::new("relative")),
                capacity
            )
            .is_err()
        );
        assert!(
            prepare_source_cache(root.path(), Some(std::ffi::OsStr::new("relative")), 0)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn target_cache_settings_default_to_off_and_cli_overrides_environment() {
        use std::ffi::OsStr;

        assert_eq!(target_cache_limit(None, None).unwrap(), 0);
        assert_eq!(target_cache_epoch(None, None).unwrap(), None);
        assert_eq!(
            target_cache_limit(None, Some(OsStr::new("1073741824"))).unwrap(),
            1 << 30
        );
        assert_eq!(
            target_cache_limit(Some("0"), Some(OsStr::new("invalid"))).unwrap(),
            0
        );
        assert_eq!(
            target_cache_limit(Some("8589934592"), None).unwrap(),
            rabs_wkr::target_cache::MAX_TARGET_CACHE_BYTES
        );
        assert_eq!(
            target_cache_epoch(None, Some(OsStr::new("image-2026.01_v2"))).unwrap(),
            Some("image-2026.01_v2".to_owned())
        );
        assert_eq!(
            target_cache_epoch(Some("image-v3"), Some(OsStr::new("old/image"))).unwrap(),
            Some("image-v3".to_owned())
        );
        assert_eq!(
            target_cache_epoch(Some(""), Some(OsStr::new("image-v3"))).unwrap(),
            None
        );
        assert_eq!(
            target_cache_epoch(None, Some(OsStr::new(""))).unwrap(),
            None
        );
    }

    #[test]
    fn target_cache_settings_refuse_unbounded_or_ambiguous_values() {
        use std::ffi::OsStr;

        for value in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1\n",
            "1.5",
            "0x100",
            "8589934593",
            "00000000000",
        ] {
            assert!(target_cache_limit(Some(value), None).is_err(), "{value:?}");
            assert!(
                target_cache_limit(None, Some(OsStr::new(value))).is_err(),
                "{value:?}"
            );
        }
        for value in [
            "../image",
            ".image",
            "image/path",
            "a b",
            "v\n2",
            "v$HOST",
            "é",
        ] {
            assert!(target_cache_epoch(Some(value), None).is_err(), "{value:?}");
            assert!(
                target_cache_epoch(None, Some(OsStr::new(value))).is_err(),
                "{value:?}"
            );
        }
        assert!(target_cache_epoch(Some(&"a".repeat(128)), None).is_ok());
        assert!(target_cache_epoch(Some(&"a".repeat(129)), None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn target_cache_settings_refuse_non_utf8_unless_overridden() {
        use std::os::unix::ffi::OsStrExt;

        let invalid = std::ffi::OsStr::from_bytes(&[0xff]);
        assert!(target_cache_limit(None, Some(invalid)).is_err());
        assert!(target_cache_epoch(None, Some(invalid)).is_err());
        assert_eq!(target_cache_limit(Some("0"), Some(invalid)).unwrap(), 0);
        assert_eq!(target_cache_epoch(Some(""), Some(invalid)).unwrap(), None);
    }

    #[derive(Default)]
    struct WireState {
        input: VecDeque<u8>,
        output: Vec<u8>,
        eof: bool,
        fail_write: bool,
        block_write: bool,
        block_flush: bool,
        reader: Option<Waker>,
    }

    /// Fragmented async peer; tests run the production driver and owned threads.
    #[derive(Clone, Default)]
    struct Wire(Arc<Mutex<WireState>>);

    impl Wire {
        fn bytes(&self, bytes: &[u8]) {
            let wake = {
                let mut state = self.0.lock().unwrap();
                state.input.extend(bytes);
                state.reader.take()
            };
            if let Some(waker) = wake {
                waker.wake();
            }
        }
        fn frame(&self, value: serde_json::Value) {
            self.bytes(format!("{value}\n").as_bytes());
        }
        fn close(&self) {
            let wake = {
                let mut state = self.0.lock().unwrap();
                state.eof = true;
                state.reader.take()
            };
            if let Some(waker) = wake {
                waker.wake();
            }
        }
        fn replies(&self) -> Vec<serde_json::Value> {
            let state = self.0.lock().unwrap();
            String::from_utf8(state.output.clone())
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    impl AsyncRead for Wire {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut state = self.0.lock().unwrap();
            if let Some(byte) = state.input.pop_front() {
                buf.put_slice(&[byte]);
                Poll::Ready(Ok(()))
            } else if state.eof {
                Poll::Ready(Ok(()))
            } else {
                state.reader = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
    impl AsyncWrite for Wire {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut state = self.0.lock().unwrap();
            if state.fail_write {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "closed peer",
                )));
            }
            if state.block_write {
                return Poll::Pending;
            }
            state.output.extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.0.lock().unwrap().block_flush {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    fn wait<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Poll::Ready(result) = future.as_mut().poll(&mut cx) {
                return result;
            }
            assert!(Instant::now() < deadline, "session test timed out");
            std::thread::park_timeout(Duration::from_millis(10));
        }
    }
    fn report() -> rabs_wkr::session::CapabilityReport {
        rabs_wkr::session::CapabilityReport {
            worker_id: "session-test".to_owned(),
            canonical_namespace: true,
            dependency_modes: vec![],
            missing: vec![],
            slots: 4,
            ..rabs_wkr::session::CapabilityReport::default()
        }
    }
    fn pressure() -> rabs_wkr::session::PressureSample {
        rabs_wkr::session::PressureSample {
            load_x100: Some(10),
            free_disk_mib: Some(100),
            memory_available_mib: Some(4096),
            memory_psi_permille: Some(120),
            io_psi_permille: Some(30),
        }
    }
    fn result(id: u64) -> rabs_wkr::session::ExecResult {
        rabs_wkr::session::ExecResult {
            request_id: id,
            exit_code: 0,
            stdout_sha256: rabs_wkr::session::sha256_hex(b"output"),
            stderr_sha256: rabs_wkr::session::sha256_hex(b""),
            executed: true,
            residual_group_members: 0,
            stdout_spill_bytes: 0,
            stderr_spill_bytes: 0,
            stdout_spill_path: None,
            stderr_spill_path: None,
        }
    }

    #[cfg(unix)]
    #[test]
    fn required_landlock_refuses_before_launch_or_durable_admission() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut unavailable = report();
        unavailable.landlock_required = true;
        unavailable.landlock = false;
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.frame(request(1));
        peer.frame(serde_json::json!({"kind":"request-status","request_id":1}));
        peer.close();
        wait(drive_session(
            &mut wire,
            &unavailable,
            false,
            Some(&mut journal),
            false,
            |_, _, _| panic!("required isolation refusal must never reach the executor"),
            pressure,
        ))
        .unwrap();
        let replies = peer.replies();
        assert_eq!(replies[0]["kind"], "error");
        assert_eq!(replies[0]["reason"], "required-landlock-unavailable");
        assert_eq!(replies[1]["status"], "unknown");
        assert_eq!(journal.high_water(), None);
    }

    #[cfg(unix)]
    #[test]
    fn required_landlock_hello_describes_only_the_supported_command_profile() {
        let root = private_root();
        let journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut measured = report();
        measured.landlock = true;
        measured.dependency_modes = vec![DependencyExecutionMode::Metadata];
        let required = measured.with_landlock_requirement(true).unwrap();
        let hello: serde_json::Value =
            serde_json::from_str(&worker_hello(&required, &journal, false, None)).unwrap();
        assert_eq!(hello["canonical"], true);
        assert_eq!(hello["isolation_capabilities"]["landlock"], true);
        assert_eq!(hello["isolation_capabilities"]["landlock_required"], true);
        assert_eq!(
            hello["isolation_capabilities"]["landlock_profiles"],
            serde_json::json!([rabs_sandbox::landlock::PROFILE])
        );
        assert_eq!(hello["dependency_contexts"], serde_json::json!([]));
        assert_eq!(hello["dependency_execution_modes"], serde_json::json!([]));
    }

    #[test]
    fn active_execution_handles_ping_exact_cancel_and_busy_without_duplicate_launch() {
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.frame(request(1));
        peer.frame(serde_json::json!({"kind": "ping"}));
        peer.frame(serde_json::json!({"kind": "cancel", "request_id": 999}));
        peer.frame(request(1));
        peer.frame(request(2));
        peer.frame(serde_json::json!({"kind": "cancel", "request_id": 1}));
        let launches = Arc::new(AtomicUsize::new(0));
        let cleaned = Arc::new(AtomicBool::new(false));
        let worker_cleaned = Arc::clone(&cleaned);
        wait(drive_session(
            &mut wire,
            &report(),
            true,
            None,
            false,
            |request, timeout, _| {
                launches.fetch_add(1, Ordering::SeqCst);
                let cleaned = Arc::clone(&worker_cleaned);
                ExecutionTask::spawn(request.request_id, timeout, move |control| {
                    while control.reason().is_none() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    cleaned.store(true, Ordering::Release);
                    result(request.request_id)
                })
            },
            pressure,
        ))
        .unwrap();
        assert_eq!(launches.load(Ordering::SeqCst), 1);
        assert!(cleaned.load(Ordering::Acquire));
        let replies = peer.replies();
        assert_eq!(replies[0]["kind"], "heartbeat");
        assert_eq!(replies[0]["active_request_id"], 1);
        assert_eq!(replies[1]["reason"], "unknown-request");
        assert_eq!(replies[2]["reason"], "stale-request-id");
        assert_eq!(replies[3]["reason"], "worker-busy");
        assert_eq!(replies[4]["kind"], "cancel-accepted");
        assert_eq!(replies[4]["cleanup_pending"], true);
        assert_eq!(replies[5]["kind"], "exec-result");
        assert_eq!(replies[5]["stop_reason"], "cancelled");
        assert_eq!(replies[5]["exit_code"], 130);
    }

    #[test]
    fn disconnect_and_write_failure_wait_for_session_owned_cleanup() {
        for write_failure in [false, true] {
            let mut wire = Wire::default();
            wire.frame(request(1));
            if write_failure {
                wire.frame(serde_json::json!({"kind": "ping"}));
                wire.0.lock().unwrap().fail_write = true;
            } else {
                wire.close();
            }
            let cleaned = Arc::new(AtomicBool::new(false));
            let worker_cleaned = Arc::clone(&cleaned);
            let outcome = wait(drive_session(
                &mut wire,
                &report(),
                false,
                None,
                false,
                |request, timeout, _| {
                    let cleaned = Arc::clone(&worker_cleaned);
                    ExecutionTask::spawn(request.request_id, timeout, move |control| {
                        while control.reason().is_none() {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        assert_eq!(control.reason(), Some(StopReason::SessionLost));
                        cleaned.store(true, Ordering::Release);
                        result(request.request_id)
                    })
                },
                pressure,
            ));
            assert_eq!(outcome.is_err(), write_failure);
            assert!(
                cleaned.load(Ordering::Acquire),
                "session returned before cleanup"
            );
        }
    }

    #[test]
    fn request_budget_expires_without_another_incoming_frame() {
        let mut wire = Wire::default();
        let peer = wire.clone();
        let mut frame = request(7);
        frame["timeout_ms"] = serde_json::json!(15);
        peer.frame(frame);
        wait(drive_session(
            &mut wire,
            &report(),
            true,
            None,
            false,
            |request, timeout, _| {
                assert_eq!(timeout, Duration::from_millis(15));
                ExecutionTask::spawn(request.request_id, timeout, move |control| {
                    while control.reason().is_none() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    result(request.request_id)
                })
            },
            pressure,
        ))
        .unwrap();
        let replies = peer.replies();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0]["stop_reason"], "deadline-exceeded");
        assert_eq!(replies[0]["exit_code"], 124);
    }

    #[test]
    fn completed_request_is_not_rerun_and_newer_work_can_use_the_slot() {
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.frame(request(9));
        let launches = Arc::new(AtomicUsize::new(0));
        let report = report();
        let mut driver = Box::pin(drive_session(
            &mut wire,
            &report,
            false,
            None,
            false,
            |request, timeout, _| {
                launches.fetch_add(1, Ordering::SeqCst);
                ExecutionTask::spawn(request.request_id, timeout, move |_| {
                    result(request.request_id)
                })
            },
            pressure,
        ));
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        let deadline = Instant::now() + Duration::from_secs(5);
        for expected_results in 1..=2 {
            loop {
                assert!(driver.as_mut().poll(&mut cx).is_pending());
                let count = peer
                    .replies()
                    .iter()
                    .filter(|frame| frame["kind"] == "exec-result")
                    .count();
                if count == expected_results {
                    break;
                }
                assert!(Instant::now() < deadline, "completion not delivered");
                std::thread::park_timeout(Duration::from_millis(10));
            }
            if expected_results == 1 {
                peer.frame(request(9));
                peer.frame(request(10));
            }
        }
        peer.close();
        wait(driver).unwrap();
        assert_eq!(launches.load(Ordering::SeqCst), 2);
        let replies = peer.replies();
        assert_eq!(replies[0]["request_id"], 9);
        assert!(replies[0]["stop_reason"].is_null());
        assert_eq!(replies[1]["reason"], "stale-request-id");
        assert_eq!(replies[2]["request_id"], 10);
    }

    #[test]
    fn completion_preserves_a_partially_received_control_frame() {
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.bytes(b"{\"kind\":");
        let release = Arc::new(AtomicBool::new(false));
        let worker_release = Arc::clone(&release);
        let mut active = Some(
            ExecutionTask::spawn(1, Duration::from_secs(5), move |control| {
                while !worker_release.load(Ordering::Acquire) && control.reason().is_none() {
                    std::thread::sleep(Duration::from_millis(1));
                }
                result(1)
            })
            .unwrap(),
        );
        let mut source = SourceTransferTask::default();
        let mut toolchain = ToolchainTransferTask::default();
        let mut deferred = DeferredFrames::default();
        let mut input_deadline = InputDeadline::new(InputBudgets::default());
        let mut reader = FrameReader::default();
        let mut result_ranges = ResultRangeTask::default();
        let mut event = Box::pin(next_event(
            &mut reader,
            &mut wire,
            &mut active,
            &mut source,
            &mut toolchain,
            &mut deferred,
            &mut input_deadline,
            &mut result_ranges,
        ));
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        assert!(
            event
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        release.store(true, Ordering::Release);
        assert!(
            matches!(wait(event), SessionEvent::Completed { request_id: 1, result } if result.is_ok())
        );
        drop(active.take());
        peer.bytes(b"\"ping\"}\n");
        assert_eq!(
            wait(reader.read(&mut wire)).unwrap(),
            Some("{\"kind\":\"ping\"}".to_owned())
        );
    }

    #[test]
    fn malformed_transport_is_not_lossily_decoded_or_treated_as_clean_eof() {
        for (bytes, kind) in [
            (vec![0xff, b'\n'], io::ErrorKind::InvalidData),
            (b"{\"kind\":".to_vec(), io::ErrorKind::UnexpectedEof),
            (vec![b'x'; MAX_FRAME_BYTES + 1], io::ErrorKind::InvalidData),
        ] {
            let mut wire = Wire::default();
            wire.bytes(&bytes);
            wire.close();
            assert_eq!(
                wait(FrameReader::default().read(&mut wire))
                    .unwrap_err()
                    .kind(),
                kind
            );
        }
    }

    mod frame_reader_tests {
        use super::*;

        /// Controlled read fragmentation and counters exercise the real reader
        /// without timing assertions or a throughput claim about this fixture.
        struct BulkWire {
            input: Vec<u8>,
            offset: usize,
            fragment: usize,
            reads: usize,
            largest_read: usize,
            output: Vec<u8>,
            flushes: Arc<AtomicUsize>,
        }

        impl BulkWire {
            fn new(input: Vec<u8>, fragment: usize) -> Self {
                assert!(fragment != 0);
                Self {
                    input,
                    offset: 0,
                    fragment,
                    reads: 0,
                    largest_read: 0,
                    output: Vec::new(),
                    flushes: Arc::new(AtomicUsize::new(0)),
                }
            }
        }

        impl AsyncRead for BulkWire {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buffer: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                this.reads += 1;
                this.largest_read = this.largest_read.max(buffer.remaining());
                let count = buffer
                    .remaining()
                    .min(this.fragment)
                    .min(this.input.len() - this.offset);
                buffer.put_slice(&this.input[this.offset..this.offset + count]);
                this.offset += count;
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for BulkWire {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.get_mut().output.extend_from_slice(bytes);
                Poll::Ready(Ok(bytes.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.flushes.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        #[test]
        fn compiler_chunk_uses_bounded_reads_instead_of_one_poll_per_byte() {
            let frame = serde_json::json!({
                "kind": "toolchain-chunk", "data_hex": "ab".repeat(65_536),
            })
            .to_string();
            let bytes = format!("{frame}\n").into_bytes();
            let expected_reads = bytes.len().div_ceil(FrameReader::READ_BYTES);
            let mut wire = BulkWire::new(bytes, FrameReader::READ_BYTES);
            let mut reader = FrameReader::default();
            assert_eq!(wait(reader.read(&mut wire)).unwrap(), Some(frame));
            assert_eq!(wire.reads, expected_reads);
            assert_eq!(wire.largest_read, FrameReader::READ_BYTES);
            assert!(reader.pending.is_empty());
        }

        #[test]
        fn native_atp_records_are_drained_without_one_tls_flush_per_payload_byte() {
            use asupersync::bytes::BytesMut;
            use asupersync::codec::Encoder;
            use asupersync::net::atp::protocol::codec::AtpFrameCodec;
            use asupersync::net::atp::protocol::frames::{Frame, FrameType, ProtocolVersion};
            use rabs_asupersync::worker_transport::JsonAtpStream;

            let frame = serde_json::json!({
                "kind": "toolchain-chunk", "data_hex": "cd".repeat(65_536),
            })
            .to_string();
            let mut encoded = BytesMut::new();
            AtpFrameCodec::new()
                .encode(
                    Frame::new(
                        ProtocolVersion::CURRENT,
                        FrameType::Control,
                        frame.as_bytes().to_vec(),
                    )
                    .unwrap(),
                    &mut encoded,
                )
                .unwrap();
            let wire = BulkWire::new(encoded.to_vec(), FrameReader::READ_BYTES);
            let flushes = Arc::clone(&wire.flushes);
            let mut transport = JsonAtpStream::new(wire);
            let mut reader = FrameReader::default();
            let expected_reads = (frame.len() + 1).div_ceil(FrameReader::READ_BYTES);
            assert_eq!(wait(reader.read(&mut transport)).unwrap(), Some(frame));
            // The native adapter may yield while decoding the ATP payload.
            // Its underlying flush count must still scale with chunks, not
            // the 131,072 hex digits in this ordinary compiler upload record.
            assert!(flushes.load(Ordering::Relaxed) <= expected_reads + 2);
        }

        #[test]
        fn coalesced_frames_and_fragmented_utf8_preserve_exact_records() {
            let frames = [
                String::new(),
                serde_json::json!({"kind":"ping", "label":"雪🦀\nquoted"}).to_string(),
                "[1,2]".to_owned(),
                "last".to_owned(),
            ];
            let bytes = frames
                .iter()
                .map(|frame| format!("{frame}\n"))
                .collect::<String>()
                .into_bytes();
            for fragment in [1, 7, FrameReader::READ_BYTES] {
                let mut wire = BulkWire::new(bytes.clone(), fragment);
                let mut reader = FrameReader::default();
                for frame in &frames {
                    assert_eq!(wait(reader.read(&mut wire)).unwrap().as_ref(), Some(frame));
                }
                if fragment == FrameReader::READ_BYTES {
                    assert_eq!(wire.reads, 1, "coalesced tails need no further stream read");
                }
                assert_eq!(wait(reader.read(&mut wire)).unwrap(), None);
            }
            for fragment in [1, FrameReader::READ_BYTES] {
                let mut wire = BulkWire::new(vec![0xf0, 0x9f, 0xa6, b'\n'], fragment);
                assert_eq!(
                    wait(FrameReader::default().read(&mut wire))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidData,
                );
            }
        }

        #[test]
        fn exact_frame_limit_accepts_terminator_and_preserves_the_next_frame() {
            let frame = "x".repeat(MAX_FRAME_BYTES);
            let mut wire = BulkWire::new(
                format!("{frame}\nnext\n").into_bytes(),
                FrameReader::READ_BYTES,
            );
            let mut reader = FrameReader::default();
            assert_eq!(wait(reader.read(&mut wire)).unwrap(), Some(frame));
            assert_eq!(wire.offset, MAX_FRAME_BYTES + 1);
            assert_eq!(
                wait(reader.read(&mut wire)).unwrap().as_deref(),
                Some("next")
            );
            assert_eq!(wait(reader.read(&mut wire)).unwrap(), None);

            for terminator in [b"".as_slice(), b"\n".as_slice()] {
                let mut bytes = vec![b'x'; MAX_FRAME_BYTES + 1];
                bytes.extend_from_slice(terminator);
                let mut wire = BulkWire::new(bytes, FrameReader::READ_BYTES);
                let mut reader = FrameReader::default();
                assert_eq!(
                    wait(reader.read(&mut wire)).unwrap_err().kind(),
                    io::ErrorKind::InvalidData,
                );
                assert_eq!(wire.offset, MAX_FRAME_BYTES + 1);
                assert_eq!(reader.pending.len(), MAX_FRAME_BYTES + 1);
            }
            let mut wire = BulkWire::new(vec![b'x'; MAX_FRAME_BYTES], FrameReader::READ_BYTES);
            assert_eq!(
                wait(FrameReader::default().read(&mut wire))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof,
            );
        }

        #[test]
        fn dropping_a_yielded_bulk_read_preserves_its_partial_frame() {
            let frame = "x".repeat(FrameReader::READ_BYTES * FrameReader::READS_PER_YIELD + 137);
            let bytes = format!("{frame}\n").into_bytes();
            let expected_reads = bytes.len().div_ceil(FrameReader::READ_BYTES);
            let mut wire = BulkWire::new(bytes, FrameReader::READ_BYTES);
            let mut reader = FrameReader::default();
            let mut read = Box::pin(reader.read(&mut wire));
            let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(read);
            assert_eq!(wire.reads, FrameReader::READS_PER_YIELD);
            assert!(!reader.pending.is_empty());
            assert_eq!(wait(reader.read(&mut wire)).unwrap(), Some(frame));
            assert_eq!(wire.reads, expected_reads);
        }

        #[test]
        fn standby_preserves_coalesced_challenge_and_admitted_commands() {
            let ready = serde_json::json!({
                "kind":"standby-ready", "version":worker_standby::VERSION,
            });
            let ping = |sequence| {
                serde_json::json!({
                    "kind":"standby-ping", "version":worker_standby::VERSION,
                    "sequence":sequence,
                })
            };
            let challenge =
                serde_json::json!({"kind":"session-challenge", "session_id":7}).to_string();
            let ack = serde_json::json!({"kind":"session-ok", "session_id":7}).to_string();
            let mut wire = BulkWire::new(
                format!(
                    "{ready}\n{}\n{}\n{}\n{}\n{challenge}\n{ack}\n{{\"kind\":\"ping\"}}\n{{\"kind\":\"unknown\",\"request_id\":9}}\n",
                    ping(1),
                    {
                        let mut extended = ping(2);
                        extended["report_free_disk_mib"] = serde_json::json!(true);
                        extended
                    },
                    {
                        let mut extended = ping(3);
                        extended["report_resource_pressure_v1"] = serde_json::json!(true);
                        extended
                    },
                    {
                        let mut extended = ping(4);
                        extended["report_free_disk_mib"] = serde_json::json!(true);
                        extended["report_resource_pressure_v1"] = serde_json::json!(true);
                        extended
                    },
                )
                .into_bytes(),
                FrameReader::READ_BYTES,
            );
            let mut reader = FrameReader::default();
            let first = wait(reader.read(&mut wire)).unwrap().unwrap();
            let mut health = reconnect::SessionHealth::default();
            let monitor = PressureMonitor::default();
            monitor.shared.state.lock().unwrap().sample = Some((Instant::now(), pressure()));
            assert_eq!(
                wait(wait_for_worker_admission(
                    &mut wire,
                    &mut reader,
                    first,
                    true,
                    &mut health.confirmed_standby_for,
                    worker_standby::IDLE_TIMEOUT,
                    worker_standby::PONG_TIMEOUT,
                    monitor,
                ))
                .unwrap(),
                challenge,
            );
            assert!(health.admitted_at.is_none());
            assert!(health.confirmed_standby_for.is_some());
            assert_eq!(wait(reader.read(&mut wire)).unwrap(), Some(ack));
            assert_eq!(wire.reads, 1);
            assert!(!reader.pending.is_empty());
            wait(drive_session_with_reader(
                &mut wire,
                reader,
                ResultRangeTask::default(),
                &report(),
                false,
                None,
                false,
                false,
                false,
                false,
                &ExecutionLeaseSelection::default(),
                false,
                None,
                InputBudgets::default(),
                None,
                None,
                false,
                |_, _, _, _, _, _| panic!("standby and control frames cannot launch execution"),
                pressure,
            ))
            .unwrap();
            let replies: Vec<serde_json::Value> = wire
                .output
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_slice(line).unwrap())
                .collect();
            assert_eq!(replies.len(), 6);
            for (index, reply) in replies[..4].iter().enumerate() {
                assert_eq!(reply["kind"], "standby-pong");
                assert_eq!(reply["version"], worker_standby::VERSION);
                assert_eq!(reply["sequence"], index + 1);
                assert_eq!(
                    reply.get("free_disk_mib").is_some(),
                    index == 1 || index == 3
                );
                assert_eq!(reply["load_x100"], 10);
                for field in [
                    "memory_available_mib",
                    "memory_psi_permille",
                    "io_psi_permille",
                ] {
                    assert_eq!(reply.get(field).is_some(), index >= 2, "{field}");
                }
                if index >= 2 {
                    assert_eq!(reply["memory_available_mib"], 4096);
                    assert_eq!(reply["memory_psi_permille"], 120);
                    assert_eq!(reply["io_psi_permille"], 30);
                }
            }
            assert_eq!(replies[4]["kind"], "heartbeat");
            assert_eq!(replies[5]["kind"], "error");
            assert_eq!(replies[5]["request_id"], 9);
        }

        #[test]
        fn admission_reader_hands_coalesced_commands_to_the_production_driver() {
            let ack = serde_json::json!({"kind":"session-ok", "session_id":7}).to_string();
            let mut wire = BulkWire::new(
                format!(
                    "{ack}\n{{\"kind\":\"ping\"}}\n{{\"kind\":\"unknown\",\"request_id\":9}}\n"
                )
                .into_bytes(),
                FrameReader::READ_BYTES,
            );
            let mut reader = FrameReader::default();
            assert_eq!(
                wait(reader.read(&mut wire)).unwrap().as_deref(),
                Some(ack.as_str())
            );
            assert!(session_ack_accepted(&ack));
            assert_eq!(wire.reads, 1);
            assert_eq!(wire.offset, wire.input.len());
            assert!(!reader.pending.is_empty());
            wait(drive_session_with_reader(
                &mut wire,
                reader,
                ResultRangeTask::default(),
                &report(),
                false,
                None,
                false,
                false,
                false,
                false,
                &ExecutionLeaseSelection::default(),
                false,
                None,
                InputBudgets::default(),
                None,
                None,
                false,
                |_, _, _, _, _, _| panic!("control frames must not launch execution"),
                pressure,
            ))
            .unwrap();
            let replies: Vec<serde_json::Value> = wire
                .output
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_slice(line).unwrap())
                .collect();
            assert_eq!(replies.len(), 2);
            assert_eq!(replies[0]["kind"], "heartbeat");
            assert_eq!(replies[1]["kind"], "error");
            assert_eq!(replies[1]["request_id"], 9);
            assert_eq!(replies[1]["reason"], "unknown-frame");
        }
    }

    mod standby_tests {
        use super::*;
        use asupersync::runtime::RuntimeBuilder;

        fn ready() -> serde_json::Value {
            serde_json::json!({
                "kind":"standby-ready", "version":worker_standby::VERSION,
            })
        }

        fn ping(sequence: serde_json::Value) -> serde_json::Value {
            serde_json::json!({
                "kind":"standby-ping", "version":worker_standby::VERSION,
                "sequence":sequence,
            })
        }

        fn exchange(
            first: serde_json::Value,
            frames: Vec<serde_json::Value>,
            authenticated: bool,
        ) -> (
            Result<String, String>,
            Vec<serde_json::Value>,
            reconnect::SessionHealth,
        ) {
            let mut wire = Wire::default();
            for frame in frames {
                wire.frame(frame);
            }
            wire.close();
            let mut reader = FrameReader::default();
            let mut health = reconnect::SessionHealth::default();
            let outcome = wait(wait_for_worker_admission(
                &mut wire,
                &mut reader,
                first.to_string(),
                authenticated,
                &mut health.confirmed_standby_for,
                worker_standby::IDLE_TIMEOUT,
                worker_standby::PONG_TIMEOUT,
                PressureMonitor::default(),
            ));
            (outcome, wire.replies(), health)
        }

        fn in_runtime(future: impl Future<Output = ()> + Send + 'static) {
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            let handle = runtime.handle();
            block_on_worker_runtime(&runtime, async move { handle.spawn(future).await });
        }

        #[test]
        fn old_coordinator_admission_passes_through_without_standby_authority() {
            for (authenticated, first) in [
                (
                    true,
                    serde_json::json!({"kind":"session-challenge", "session_id":7}),
                ),
                (
                    false,
                    serde_json::json!({"kind":"session-ok", "session_id":7}),
                ),
            ] {
                let (outcome, replies, health) = exchange(first.clone(), vec![], authenticated);
                assert_eq!(outcome.unwrap(), first.to_string());
                assert!(replies.is_empty());
                assert!(health.admitted_at.is_none());
                assert!(health.confirmed_standby_for.is_none());
            }
        }

        #[test]
        fn standby_refuses_plaintext_and_unnegotiated_or_authoritative_frames() {
            let (outcome, replies, health) = exchange(ready(), vec![], false);
            assert!(outcome.unwrap_err().contains("authenticated transport"));
            assert!(replies.is_empty());
            assert!(health.admitted_at.is_none());
            assert!(health.confirmed_standby_for.is_none());

            let (outcome, replies, _) = exchange(ping(1.into()), vec![], true);
            assert!(outcome.unwrap_err().contains("worker standby ping"));
            assert!(replies.is_empty());

            for forbidden in [
                serde_json::json!({"kind":"session-ok", "session_id":7}),
                serde_json::json!({"kind":"canonical-exec", "request_id":7}),
                serde_json::json!({"kind":"source-begin", "request_id":7}),
                serde_json::json!({"kind":"ping"}),
            ] {
                let (outcome, replies, health) = exchange(ready(), vec![forbidden], true);
                assert!(
                    outcome
                        .unwrap_err()
                        .contains("unexpected worker standby frame")
                );
                assert!(replies.is_empty());
                assert!(health.admitted_at.is_none());
                assert!(health.confirmed_standby_for.is_none());
            }

            let mut extra_authority = ready();
            extra_authority["token_id"] = 3.into();
            let (outcome, replies, _) = exchange(extra_authority, vec![], true);
            assert!(outcome.unwrap_err().contains("standby-ready fields"));
            assert!(replies.is_empty());
            let mut extra_authority = ping(1.into());
            extra_authority["execution_lease"] = serde_json::json!({"request_id":7});
            let (outcome, replies, _) = exchange(ready(), vec![extra_authority], true);
            assert!(outcome.unwrap_err().contains("standby-ping fields"));
            assert!(replies.is_empty());
        }

        #[test]
        fn standby_json_enforces_version_sequence_and_single_ready() {
            for version in [
                serde_json::Value::Null,
                1.into(),
                "worker-standby-v99".into(),
            ] {
                let mut wrong = ready();
                wrong["version"] = version.clone();
                let (outcome, replies, _) = exchange(wrong, vec![], true);
                assert!(outcome.is_err(), "accepted standby-ready version {version}");
                assert!(replies.is_empty());
                let mut wrong = ping(1.into());
                wrong["version"] = version;
                let (outcome, replies, _) = exchange(ready(), vec![wrong], true);
                assert!(outcome.is_err());
                assert!(replies.is_empty());
            }
            let (outcome, replies, health) = exchange(ready(), vec![ready()], true);
            assert!(outcome.unwrap_err().contains("worker standby selection"));
            assert!(replies.is_empty());
            assert!(health.confirmed_standby_for.is_none());
            for sequence in [
                serde_json::Value::Null,
                0.into(),
                (-1).into(),
                2.into(),
                "1".into(),
                serde_json::json!(1.5),
            ] {
                let (outcome, replies, _) = exchange(ready(), vec![ping(sequence.clone())], true);
                assert!(
                    outcome.is_err(),
                    "accepted standby-ping sequence {sequence}"
                );
                assert!(replies.is_empty());
            }
            let (outcome, replies, health) =
                exchange(ready(), vec![ping(1.into()), ping(1.into())], true);
            assert!(outcome.unwrap_err().contains("worker standby ping"));
            assert_eq!(replies.len(), 1, "replayed ping must not earn another pong");
            assert_eq!(replies[0]["sequence"], 1);
            assert!(health.admitted_at.is_none());
            assert!(health.confirmed_standby_for.is_some());
        }

        #[test]
        fn standby_disconnect_returns_without_admission_or_confirmed_health() {
            let (outcome, replies, health) = exchange(ready(), vec![], true);
            assert_eq!(outcome.unwrap_err(), "coordinator closed worker standby");
            assert!(replies.is_empty());
            assert!(health.admitted_at.is_none());
            assert!(health.confirmed_standby_for.is_none());
        }

        #[test]
        fn native_standby_bounds_silent_partial_and_nonreading_peers() {
            in_runtime(async {
                for stage in ["silent", "partial", "write", "flush"] {
                    let mut wire = Wire::default();
                    if stage == "partial" {
                        wire.bytes(b"{\"kind\":\"standby-ping\"");
                    }
                    if matches!(stage, "write" | "flush") {
                        wire.frame(ping(1.into()));
                        let mut state = wire.0.lock().unwrap();
                        state.block_write = stage == "write";
                        state.block_flush = stage == "flush";
                    }
                    let mut reader = FrameReader::default();
                    let mut health = reconnect::SessionHealth::default();
                    let outcome = asupersync::time::timeout(
                        asupersync::time::wall_now(),
                        Duration::from_secs(3),
                        wait_for_worker_admission(
                            &mut wire,
                            &mut reader,
                            ready().to_string(),
                            true,
                            &mut health.confirmed_standby_for,
                            Duration::from_millis(20),
                            Duration::from_millis(20),
                            PressureMonitor::default(),
                        ),
                    )
                    .await
                    .expect("standby must wake for its own deadline");
                    let expected = if matches!(stage, "write" | "flush") {
                        "worker standby pong write deadline exceeded"
                    } else {
                        "worker standby idle read deadline exceeded"
                    };
                    assert_eq!(outcome.unwrap_err(), expected, "{stage}");
                    assert!(health.admitted_at.is_none());
                    assert!(health.confirmed_standby_for.is_none());
                }
            });
        }

        #[test]
        fn native_shutdown_interrupts_standby_without_waiting_for_idle_deadline() {
            in_runtime(async {
                let mut wire = Wire::default();
                let mut reader = FrameReader::default();
                let mut confirmed_standby_for = None;
                let mut standby = pin!(wait_for_worker_admission(
                    &mut wire,
                    &mut reader,
                    ready().to_string(),
                    true,
                    &mut confirmed_standby_for,
                    worker_standby::IDLE_TIMEOUT,
                    worker_standby::PONG_TIMEOUT,
                    PressureMonitor::default(),
                ));
                poll_fn(|task| {
                    assert!(standby.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                Cx::current().unwrap().cancel_with(
                    asupersync::types::CancelKind::User,
                    Some("standby shutdown test"),
                );
                assert_eq!(standby.await.unwrap_err(), "worker standby cancelled");
            });
        }
    }

    #[test]
    fn authenticated_worker_accepts_only_native_atp_zero_and_rabs_one() {
        let valid = serde_json::json!({
            "kind":"session-ok", "transport":0, "application":1,
        });
        assert!(validate_authenticated_session_versions(&valid).is_ok());
        for (transport, application) in [(1, 1), (0, 0), (0, 2)] {
            let grant = serde_json::json!({
                "kind":"session-ok", "transport":transport, "application":application,
            });
            assert!(
                validate_authenticated_session_versions(&grant).is_err(),
                "{grant}"
            );
        }
    }

    #[test]
    fn authenticated_worker_refuses_missing_or_malformed_selected_versions() {
        let valid = serde_json::json!({"transport":0,"application":1});
        for field in ["transport", "application"] {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                validate_authenticated_session_versions(&missing).is_err(),
                "{field}"
            );
            for invalid in [
                serde_json::Value::Null,
                serde_json::json!(-1),
                serde_json::json!(0.5),
                serde_json::json!(u64::MAX),
                serde_json::json!("0"),
                serde_json::json!(false),
                serde_json::json!({"current":0}),
            ] {
                let mut grant = valid.clone();
                grant[field] = invalid;
                assert!(
                    validate_authenticated_session_versions(&grant).is_err(),
                    "{field}: {grant}"
                );
            }
        }
    }

    #[test]
    fn session_ack_requires_success_message_kind() {
        assert!(session_ack_accepted(
            r#"{"kind":"session-ok","session_id":7}"#
        ));
        for frame in [
            r#"{"kind":"error","reason":"session-ok denied"}"#,
            r#"{"reason":"session-ok"}"#,
            r#""session-ok""#,
            r#"{"kind":"session-ok"} trailing"#,
        ] {
            assert!(
                !session_ack_accepted(frame),
                "accepted invalid acknowledgment: {frame}"
            );
        }
    }

    #[test]
    fn live_output_preview_is_optional_and_requires_the_exact_version() {
        assert!(!output_preview_requested(r#"{"kind":"session-ok"}"#).unwrap());
        assert!(
            output_preview_requested(r#"{"kind":"session-ok","output_preview":"tail-v1"}"#)
                .unwrap()
        );
        for selection in [
            serde_json::Value::Null,
            serde_json::json!(true),
            serde_json::json!("tail-v2"),
            serde_json::json!(["tail-v1"]),
        ] {
            assert!(
                output_preview_requested(
                    &serde_json::json!({
                        "kind":"session-ok", "output_preview":selection,
                    })
                    .to_string()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn metadata_prefetch_is_optional_and_requires_exact_complete_delivery_selection() {
        assert!(!metadata_prefetch_requested(r#"{"kind":"session-ok"}"#).unwrap());
        let selected = serde_json::json!({"kind":"session-ok", "metadata_prefetch":METADATA_PREFETCH_VERSION,
            "output_transfer":"ranges-v1", "artifact_transfer":"files-v1"});
        assert_eq!(
            metadata_prefetch_requested(&selected.to_string()).is_ok(),
            cfg!(target_os = "linux")
        );
        for key in ["output_transfer", "artifact_transfer"] {
            let mut frame = selected.clone();
            frame.as_object_mut().unwrap().remove(key);
            assert!(metadata_prefetch_requested(&frame.to_string()).is_err());
        }
        for value in [
            serde_json::Value::Null,
            serde_json::json!(true),
            serde_json::json!("rmeta-prefetch-v2"),
            serde_json::json!([METADATA_PREFETCH_VERSION]),
        ] {
            let mut frame = selected.clone();
            frame["metadata_prefetch"] = value;
            assert!(metadata_prefetch_requested(&frame.to_string()).is_err());
        }
    }

    #[test]
    fn i003_remote_request_carries_no_local_descriptors() {
        let frame = serde_json::json!({
            "kind": "canonical-exec", "request_id": 1, "program": "true", "args": [],
            "toolchain_backing": "/tc", "workspace_backing": "/ws", "jobserver_fds": "3,4",
            "jobserver_auth_fd": 7, "--jobserver-auth": "fifo:/tmp/x", "inherited_fds": [3,4,5],
            "descriptor_socket": "/tmp/ancillary.sock"
        });
        let CanonicalExecRequest {
            request_id,
            program,
            args,
            toolchain_backing,
            toolchain_identity,
            workspace_backing,
            jobserver_grant,
            command_context,
            captured_stdin,
            dependency_context,
        } = parse_exec_request(&frame).expect("parses");
        assert!(captured_stdin.is_none());
        assert!(dependency_context.is_none());
        assert_eq!(toolchain_identity, None);
        assert_eq!(request_id, 1);
        assert_eq!(program, "true");
        assert!(args.is_empty());
        assert_eq!(toolchain_backing, "/tc");
        assert_eq!(workspace_backing, "/ws");
        assert_eq!(jobserver_grant, None);
        assert_eq!(
            command_context,
            rabs_sandbox::process_context::CommandContext::default()
        );
    }

    #[cfg(unix)]
    #[test]
    fn captured_stdin_request_is_bound_before_admission_and_across_restart() {
        use rabs_sandbox::source_transfer::{SourceFile, SourceManifest};
        use serde_json::json;
        use sha2::{Digest, Sha256};
        let bytes = b"\0input\xff";
        let files: Vec<_> = ["input-a.bin", "input-b.bin"]
            .into_iter()
            .map(|path| SourceFile {
                path: path.into(),
                len: bytes.len() as u64,
                sha256: Sha256::digest(bytes).into(),
                executable: false,
            })
            .collect();
        let manifest = SourceManifest::new(files.clone()).unwrap();
        let mut original = json!({
            "kind":"canonical-exec", "request_id":171,
            "program":"/__rabs/toolchain/bin/cargo", "toolchain_backing":"/tc",
            "args":["run", "--message-format=json", "--target-dir=/__rabs/out/cargo"],
            "artifacts":{"unit":"cargo", "tree":"tree-files-v1", "files":[], "cargo":"cargo-run-json-v1"},
            "captured_stdin":{"version":"source-file-stdin-v1", "path":"input-a.bin"},
            "source_manifest":{"manifest_sha256":source_transfer::hex(&manifest.digest()),
                "files":files.iter().map(|file| json!({"path":file.path, "bytes":file.len,
                    "sha256":source_transfer::hex(&file.sha256), "executable":file.executable})).collect::<Vec<_>>()},
        });
        assert_eq!(
            parse_exec_request(&original).unwrap().captured_stdin,
            Some(files[0].clone())
        );
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        assert_eq!(
            journal.admit(&original, DEFAULT_EXECUTION_TIMEOUT).unwrap(),
            None
        );
        journal
            .finish(
                171,
                &json!({"kind":"exec-result", "request_id":171, "exit_code":0}),
                true,
            )
            .unwrap();
        drop(journal);
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        assert_eq!(
            journal.admit(&original, DEFAULT_EXECUTION_TIMEOUT).unwrap(),
            Some("durable-request-already-admitted")
        );
        original["captured_stdin"]["path"] = json!("input-b.bin");
        assert_eq!(
            parse_exec_request(&original).unwrap().captured_stdin,
            Some(files[1].clone())
        );
        assert_eq!(
            journal.admit(&original, DEFAULT_EXECUTION_TIMEOUT).unwrap(),
            Some("durable-request-conflict")
        );
        for selection in [
            json!({"version":"source-file-stdin-v0","path":"input-a.bin"}),
            json!({"version":"source-file-stdin-v1","path":"../input-a.bin"}),
            json!({"version":"source-file-stdin-v1","path":"missing.bin"}),
            serde_json::Value::Null,
        ] {
            original["captured_stdin"] = selection;
            assert!(parse_exec_request(&original).is_err());
        }
    }

    #[test]
    fn i003_grant_field_is_the_only_capacity_channel() {
        let mut frame = request(2);
        frame["jobserver_grant"] = serde_json::json!(65536);
        assert_eq!(
            parse_exec_request(&frame).unwrap().jobserver_grant,
            Some(65536)
        );
        frame["jobserver_grant"] = serde_json::json!(4294967296_u64);
        assert_eq!(
            parse_exec_request(&frame).unwrap().jobserver_grant,
            Some(u32::MAX)
        );
    }

    #[cfg(unix)]
    fn private_root() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        root
    }

    #[cfg(target_os = "linux")]
    mod runtime_directory_tests {
        use super::{prepare_runtime_directory, private_root};
        use std::fs;
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        #[test]
        fn runtime_directory_creation_is_private_and_reconnect_preserves_existing_bytes() {
            let parent = private_root();
            for name in ["cargo-home", "home", "spills"] {
                let path = parent.path().join(name);
                prepare_runtime_directory(&path).unwrap();
                let created = fs::symlink_metadata(&path).unwrap();
                assert_eq!(created.permissions().mode() & 0o777, 0o700);
                assert_eq!(created.uid(), rustix::process::geteuid().as_raw());
                let retained = path.join("retained-output");
                fs::write(&retained, b"output still awaiting acknowledgement\0\xff").unwrap();
                for mode in [0o700, 0o750, 0o755] {
                    // Older workers created 0755 roots with a normal umask.
                    // They remain usable without chmod or new inode ownership.
                    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                    prepare_runtime_directory(&path).unwrap();
                    let after = fs::symlink_metadata(&path).unwrap();
                    assert_eq!((after.dev(), after.ino()), (created.dev(), created.ino()));
                    assert_eq!(after.permissions().mode() & 0o777, mode);
                    assert_eq!(
                        fs::read(&retained).unwrap(),
                        b"output still awaiting acknowledgement\0\xff"
                    );
                }
            }
        }

        #[test]
        fn runtime_directory_refuses_writable_or_redirected_roots_without_mutation() {
            let parent = private_root();
            for mode in [0o770, 0o707, 0o777] {
                let path = parent.path().join(format!("writable-{mode:o}"));
                fs::create_dir(&path).unwrap();
                fs::write(path.join("retained"), b"existing output").unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                let before = fs::symlink_metadata(&path).unwrap();
                assert!(prepare_runtime_directory(&path).is_err());
                let after = fs::symlink_metadata(&path).unwrap();
                assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
                assert_eq!(after.permissions().mode() & 0o777, mode);
                assert_eq!(fs::read(path.join("retained")).unwrap(), b"existing output");
            }
            let real = parent.path().join("real");
            prepare_runtime_directory(&real).unwrap();
            fs::write(real.join("retained"), b"do not adopt this directory").unwrap();
            let alias = parent.path().join("alias");
            symlink(&real, &alias).unwrap();
            assert!(prepare_runtime_directory(&alias).is_err());
            assert!(
                fs::symlink_metadata(&alias)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(
                fs::read(real.join("retained")).unwrap(),
                b"do not adopt this directory"
            );
            let missing = parent.path().join("missing");
            let dangling = parent.path().join("dangling");
            symlink(&missing, &dangling).unwrap();
            assert!(prepare_runtime_directory(&dangling).is_err());
            assert!(!missing.exists());
            assert!(
                fs::symlink_metadata(&dangling)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            let file = parent.path().join("file");
            fs::write(&file, b"keep ordinary file bytes").unwrap();
            assert!(prepare_runtime_directory(&file).is_err());
            assert_eq!(fs::read(file).unwrap(), b"keep ordinary file bytes");
        }

        #[test]
        fn runtime_directory_refuses_foreign_ownership_when_chown_is_available() {
            let parent = private_root();
            let path = parent.path().join("foreign");
            prepare_runtime_directory(&path).unwrap();
            fs::write(path.join("retained"), b"foreign owner output").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            let held = fs::File::open(&path).unwrap();
            let own = rustix::process::geteuid();
            let foreign = rustix::process::Uid::from_raw(if own.is_root() { 1 } else { 0 });
            match rustix::fs::fchown(&held, Some(foreign), None) {
                Ok(()) => {}
                Err(rustix::io::Errno::PERM | rustix::io::Errno::INVAL) => {
                    eprintln!(
                        "foreign-owner runtime fixture needs chown permission and a mapped UID"
                    );
                    return;
                }
                Err(error) => panic!("create foreign-owned runtime fixture: {error}"),
            }
            let refused = prepare_runtime_directory(&path);
            let observed = fs::symlink_metadata(&path).unwrap();
            // Restore only our fixture's ownership after observing the result,
            // so its test owner can reclaim it on hosts with limited UID maps.
            rustix::fs::fchown(&held, Some(own), None).unwrap();
            assert!(refused.is_err());
            assert_eq!(observed.uid(), foreign.as_raw());
            assert_eq!(observed.permissions().mode() & 0o777, 0o755);
            assert_eq!(
                fs::read(path.join("retained")).unwrap(),
                b"foreign owner output"
            );
        }

        #[test]
        fn runtime_directory_supports_real_runtime_capture_without_losing_retained_output() {
            let parent = private_root();
            let toolchain = parent.path().join("toolchain");
            fs::create_dir_all(toolchain.join("bin")).unwrap();
            // A real ELF no-op measures the actual host loader/runtime. It is
            // not a compiler fixture or evidence of a remote compilation.
            let executable = toolchain.join("bin/rustc");
            fs::copy("/usr/bin/true", &executable).unwrap();
            let output = parent.path().join("output");
            let spills = parent.path().join("spills");
            prepare_runtime_directory(&output).unwrap();
            prepare_runtime_directory(&spills).unwrap();
            let transcript = spills.join("completed-stdout");
            fs::write(&transcript, b"completed stream awaiting its recipient").unwrap();
            let retained = rabs_sandbox::runtime_cohort::retain_runtime_cohort(
                &executable,
                &toolchain,
                &[],
                &output,
                &spills,
                || false,
            )
            .unwrap();
            retained.verify(|| false).unwrap();
            drop(retained);
            prepare_runtime_directory(&spills).unwrap();
            assert_eq!(
                fs::read(&transcript).unwrap(),
                b"completed stream awaiting its recipient"
            );
            assert_eq!(fs::read_dir(&spills).unwrap().count(), 1);
        }
    }

    #[cfg(target_os = "linux")]
    fn nextest_request(id: u64, test_threads: Option<u32>, no_run: bool) -> serde_json::Value {
        use rabs_sandbox::cargo_artifacts::nextest::{NextestTree, PROGRAM};
        use rabs_sandbox::cargo_check::CompilationSelection;
        use serde_json::json;

        let contract = NextestTree::new(
            "Cargo.toml".into(),
            CompilationSelection {
                test_threads,
                no_run,
                ..Default::default()
            },
            2,
        )
        .unwrap();
        let mut frame = request(id);
        frame["program"] = json!(PROGRAM);
        frame["args"] = json!(contract.arguments().unwrap());
        frame["jobserver_grant"] = json!(2);
        frame["command_context"] = json!({"version":"env-cwd-v1",
            "cwd":"/__rabs/workspace", "env":{
                "CARGO":"/__rabs/toolchain/bin/cargo",
                "RUSTC":"/__rabs/toolchain/bin/rustc", "CARGO_INCREMENTAL":"0"}});
        frame["artifacts"] = json!({
            "unit":"cargo", "tree":"tree-files-v1", "files":[], "cargo":contract,
        });
        frame
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nextest_runtime_refusals_precede_journal_admission_and_compile_only_still_admits() {
        use serde_json::json;

        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let hello: serde_json::Value =
            serde_json::from_str(&worker_hello(&report(), &journal, false, None)).unwrap();
        assert_eq!(
            hello["nextest_admission_versions"],
            json!([rabs_sandbox::cargo_artifacts::nextest::RUNTIME_ADMISSION_VERSION]),
        );
        let mut wire = Wire::default();
        let peer = wire.clone();
        let mut missing = nextest_request(190, Some(1), false);
        missing.as_object_mut().unwrap().remove("artifacts");
        for frame in [
            nextest_request(190, None, false),
            nextest_request(190, Some(8), false),
            missing,
        ] {
            peer.frame(frame);
        }
        peer.frame(json!({"kind":"request-status", "request_id":190}));
        peer.frame(nextest_request(191, None, true));
        peer.close();
        let launches = AtomicUsize::new(0);
        wait(drive_session(
            &mut wire,
            &report(),
            false,
            Some(&mut journal),
            true,
            |request, _, plan| {
                assert_eq!(request.request_id, 191);
                assert!(plan.is_some());
                launches.fetch_add(1, Ordering::SeqCst);
                ExecutionTask::spawn(request.request_id, Duration::ZERO, |_| {
                    panic!("the constructor must refuse before execution")
                })
            },
            pressure,
        ))
        .unwrap();
        let replies = peer.replies();
        assert_eq!(replies.len(), 5);
        assert!(replies[..3].iter().all(|reply| reply["kind"] == "error"));
        assert_eq!(replies[3]["status"], "unknown");
        assert_eq!(launches.load(Ordering::SeqCst), 1);
        assert_eq!(journal.high_water(), Some(191));
        assert_eq!(
            journal.status(191)["receipt"]["execution_may_have_run"],
            false
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_command_context_is_refused_before_durable_admission() {
        use serde_json::{Value, json};
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        let peer = wire.clone();
        let invalid = [
            Value::Null,
            json!({"version":"env-cwd-v2","cwd":"/__rabs/workspace","env":{}}),
            json!({"version":"env-cwd-v1","cwd":"/__rabs/workspace/../home","env":{}}),
            json!({"version":"env-cwd-v1","cwd":"/__rabs/workspace","env":{"NUM_JOBS":"999"}}),
            json!({"version":"env-cwd-v1","cwd":"/__rabs/workspace","env":{"LABEL":17}}),
        ];
        let count = invalid.len();
        for context in invalid {
            let mut frame = request(160);
            frame["command_context"] = context;
            peer.frame(frame);
        }
        peer.frame(json!({"kind":"request-status","request_id":160}));
        peer.close();
        wait(drive_session(
            &mut wire,
            &report(),
            false,
            Some(&mut journal),
            false,
            |_, _, _| panic!("invalid command context reached the executor"),
            pressure,
        ))
        .unwrap();
        let replies = peer.replies();
        assert_eq!(replies.len(), count + 1);
        assert!(
            replies[..count]
                .iter()
                .all(|reply| reply["kind"] == "error")
        );
        assert_eq!(replies[count]["status"], "unknown");
        assert_eq!(journal.high_water(), None);
    }

    #[cfg(unix)]
    #[test]
    fn admitted_context_reaches_execution_and_fences_changed_context_after_restart() {
        use serde_json::json;
        let root = private_root();
        let mut original = request(170);
        original["command_context"] = json!({"version":"env-cwd-v1",
            "cwd":"/__rabs/workspace/member","env":{"LABEL":"exact\n雪","EMPTY":""}});
        let expected = parse_command_context(&original).unwrap();
        let fingerprint =
            rabs_wkr::request_journal::request_fingerprint(&original, DEFAULT_EXECUTION_TIMEOUT);
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        let peer = wire.clone();
        let report = report();
        peer.frame(original.clone());
        let mut driver = Box::pin(drive_session(
            &mut wire,
            &report,
            false,
            Some(&mut journal),
            false,
            |request, timeout, artifacts| {
                assert_eq!(request.command_context, expected);
                let saved: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(root.path().join("requests.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(saved["last"]["fingerprint"], fingerprint);
                capture_launch(request, timeout, artifacts)
            },
            pressure,
        ));
        pump(driver.as_mut(), &peer, 1);
        peer.close();
        wait(driver).unwrap();
        drop(journal);

        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.frame(original.clone());
        for (field, replacement) in [
            ("env", json!({"LABEL":"changed","EMPTY":""})),
            ("cwd", json!("/__rabs/workspace/other")),
        ] {
            let mut changed = original.clone();
            changed["command_context"][field] = replacement;
            assert_ne!(
                rabs_wkr::request_journal::request_fingerprint(&changed, DEFAULT_EXECUTION_TIMEOUT),
                fingerprint
            );
            peer.frame(changed);
        }
        peer.close();
        wait(drive_session(
            &mut wire,
            &report,
            false,
            Some(&mut journal),
            false,
            |_, _, _| panic!("changed context cannot authorize replay"),
            pressure,
        ))
        .unwrap();
        let replies = peer.replies();
        assert_eq!(replies[0]["reason"], "durable-request-already-admitted");
        assert!(
            replies[1..]
                .iter()
                .all(|reply| reply["reason"] == "durable-request-conflict")
        );
        assert_eq!(journal.high_water(), Some(170));
    }

    fn request(id: u64) -> serde_json::Value {
        serde_json::json!({"kind": "canonical-exec", "request_id": id, "program": "true", "args": [], "toolchain_backing": "/tc", "workspace_backing": "/ws"})
    }

    #[test]
    fn budgets_only_shorten_and_malformed_commands_are_never_rewritten() {
        assert_eq!(
            parse_timeout(&request(1)).unwrap(),
            DEFAULT_EXECUTION_TIMEOUT
        );
        let mut frame = request(1);
        frame["timeout_ms"] = serde_json::json!(25);
        assert_eq!(parse_timeout(&frame).unwrap(), Duration::from_millis(25));
        frame["timeout_ms"] = serde_json::json!(u64::MAX);
        assert_eq!(parse_timeout(&frame).unwrap(), DEFAULT_EXECUTION_TIMEOUT);
        for bad in [
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!("10"),
            serde_json::Value::Null,
        ] {
            frame["timeout_ms"] = bad;
            assert!(parse_timeout(&frame).is_err());
        }
        for bad in [
            serde_json::json!(["safe", 17, "arg"]),
            serde_json::json!("arg"),
            serde_json::json!(["\u{0000}"]),
        ] {
            frame["args"] = bad;
            assert!(parse_exec_request(&frame).is_err());
        }
    }

    fn capture_launch(
        request: CanonicalExecRequest,
        timeout: Duration,
        artifacts: Option<ArtifactPlan>,
    ) -> io::Result<ExecutionTask> {
        assert!(artifacts.is_none());
        ExecutionTask::spawn(request.request_id, timeout, move |control| {
            let outputs = CapturedOutputs {
                stdout: rabs_wkr::output::CapturedStream::from_reader(&b"A\0\xffB"[..], 4).unwrap(),
                stderr: rabs_wkr::output::CapturedStream::from_reader(&b""[..], 0).unwrap(),
            };
            let mut result = result(request.request_id);
            result.stdout_sha256 = outputs.stdout.sha256().to_owned();
            result.stderr_sha256 = outputs.stderr.sha256().to_owned();
            control.retain_outputs(Ok(outputs)).unwrap();
            result
        })
    }
    fn output_read(id: u64, stream: &str, offset: u64, max_bytes: usize) -> serde_json::Value {
        serde_json::json!({"kind": "output-read", "request_id": id, "stream": stream, "offset": offset, "max_bytes": max_bytes})
    }
    fn output_ack(id: u64) -> serde_json::Value {
        serde_json::json!({"kind": "output-ack", "request_id": id, "stdout_sha256": rabs_wkr::session::sha256_hex(b"A\0\xffB"),
            "stderr_sha256": rabs_wkr::session::sha256_hex(b""), "stdout_bytes": 4, "stderr_bytes": 0})
    }

    #[test]
    fn full_output_chunks_keep_exact_wire_bytes_retries_and_empty_streams() {
        let bytes: Vec<u8> = (0..=u8::MAX)
            .cycle()
            .take(2 * MAX_OUTPUT_CHUNK_BYTES + 19)
            .collect();
        let outputs = CapturedOutputs {
            stdout: rabs_wkr::output::CapturedStream::from_reader(
                bytes.as_slice(),
                bytes.len() as u64,
            )
            .unwrap(),
            stderr: rabs_wkr::output::CapturedStream::from_reader(&b""[..], 0).unwrap(),
        };
        let mut pending = PendingOutput::new(42, outputs);
        for (name, payload) in [("stdout", bytes.as_slice()), ("stderr", &b""[..])] {
            let digest = rabs_wkr::session::sha256_hex(payload);
            for offset in [
                0,
                MAX_OUTPUT_CHUNK_BYTES,
                2 * MAX_OUTPUT_CHUNK_BYTES,
                payload.len(),
            ] {
                if offset > payload.len() {
                    continue;
                }
                let request = output_read(42, name, offset as u64, MAX_OUTPUT_CHUNK_BYTES);
                let end = (offset + MAX_OUTPUT_CHUNK_BYTES).min(payload.len());
                let chunk = &payload[offset..end];
                let original_hex: String = chunk.iter().map(|byte| format!("{byte:02x}")).collect();
                let expected = serde_json::json!({
                    "kind":"output-chunk", "request_id":42, "stream":name,
                    "offset":offset, "next_offset":end, "total_bytes":payload.len(),
                    "eof":end == payload.len(), "data_hex":original_hex,
                    "sha256":digest, "chunk_sha256":rabs_wkr::session::sha256_hex(chunk),
                })
                .to_string();
                assert_eq!(pending.read_frame(&request).unwrap(), expected);
                assert_eq!(pending.read_frame(&request).unwrap(), expected);
            }
        }
        assert_eq!(pending.identity, OutputIdentity::new(42, &pending.outputs));
    }

    fn pump<F: Future>(mut driver: Pin<&mut F>, peer: &Wire, count: usize) {
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                driver.as_mut().poll(&mut cx).is_pending(),
                "session exited before output acknowledgement"
            );
            if peer.replies().len() >= count {
                return;
            }
            assert!(Instant::now() < deadline, "output response deadline");
            std::thread::park_timeout(Duration::from_millis(5));
        }
    }

    #[test]
    fn once_retains_binary_output_until_exact_ack_and_does_not_evict_for_new_work() {
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.frame(request(10));
        let report = report();
        let launches = AtomicUsize::new(0);
        let mut driver = Box::pin(drive_session(
            &mut wire,
            &report,
            true,
            None,
            false,
            |request, timeout, artifacts| {
                launches.fetch_add(1, Ordering::SeqCst);
                capture_launch(request, timeout, artifacts)
            },
            pressure,
        ));
        pump(driver.as_mut(), &peer, 1);
        assert_eq!(peer.replies()[0]["output_transfer"], OUTPUT_TRANSFER);
        assert_eq!(peer.replies()[0]["stdout_bytes"], 4);
        peer.frame(output_read(10, "stdout", 0, 2));
        peer.frame(output_read(10, "stdout", 2, 2));
        peer.frame(output_read(10, "stdout", 0, 2));
        peer.frame(output_read(10, "stderr", 0, 1));
        peer.frame(request(11));
        pump(driver.as_mut(), &peer, 6);
        let replies = peer.replies();
        assert_eq!(replies[1]["data_hex"], "4100");
        assert_eq!(replies[2]["data_hex"], "ff42");
        assert_eq!(replies[2]["eof"], true);
        assert_eq!(
            replies[1], replies[3],
            "a range retry changes no stream cursor contract"
        );
        assert_eq!(replies[4]["data_hex"], "");
        assert_eq!(replies[4]["eof"], true);
        assert_eq!(replies[5]["reason"], "output-unacknowledged");
        assert_eq!(launches.load(Ordering::SeqCst), 1);
        let mut wrong_ack = output_ack(10);
        wrong_ack["stdout_bytes"] = serde_json::json!(3);
        peer.frame(wrong_ack);
        peer.frame(serde_json::json!({"kind": "ping"}));
        pump(driver.as_mut(), &peer, 8);
        assert_eq!(peer.replies()[6]["reason"], "output-ack-mismatch");
        assert_eq!(peer.replies()[7]["pending_output_request_id"], 10);
        peer.frame(output_ack(10));
        wait(driver).unwrap();
        assert_eq!(peer.replies()[8]["kind"], "output-acknowledged");
    }

    #[test]
    fn duplicate_ack_cannot_release_new_output_and_disconnect_does_not_expose_it_to_next_session() {
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.frame(request(20));
        let report = report();
        let mut driver = Box::pin(drive_session(
            &mut wire,
            &report,
            false,
            None,
            false,
            capture_launch,
            pressure,
        ));
        pump(driver.as_mut(), &peer, 1);
        peer.frame(output_ack(20));
        peer.frame(request(21));
        pump(driver.as_mut(), &peer, 3);
        peer.frame(output_ack(20));
        peer.frame(output_read(21, "stdout", 0, 64));
        pump(driver.as_mut(), &peer, 5);
        assert_eq!(peer.replies()[3]["already_released"], true);
        assert_eq!(peer.replies()[4]["data_hex"], "4100ff42");
        peer.close();
        wait(driver).unwrap();
        let mut next = Wire::default();
        let next_peer = next.clone();
        next.frame(output_read(21, "stdout", 0, 64));
        next.close();
        wait(drive_session(
            &mut next,
            &report,
            false,
            None,
            false,
            capture_launch,
            pressure,
        ))
        .unwrap();
        assert_eq!(next_peer.replies()[0]["reason"], "unknown-output-request");
    }

    #[test]
    fn output_ranges_refuse_foreign_ids_paths_and_invalid_bounds() {
        let mut task = capture_launch(
            parse_exec_request(&request(30)).unwrap(),
            Duration::from_secs(5),
            None,
        )
        .unwrap();
        let completion = wait(task.wait()).unwrap();
        let mut pending = PendingOutput::new(30, completion.outputs.unwrap());
        let mut path = output_read(30, "stdout", 0, 1);
        path["path"] = serde_json::json!("/etc/passwd");
        for bad in [
            output_read(31, "stdout", 0, 1),
            path,
            output_read(30, "../../etc/passwd", 0, 1),
            output_read(30, "stdout", u64::MAX, 1),
            output_read(30, "stdout", 0, 0),
            output_read(30, "stdout", 0, MAX_OUTPUT_CHUNK_BYTES + 1),
        ] {
            assert!(pending.read_frame(&bad).is_err(), "accepted {bad}");
        }
        let valid: serde_json::Value = serde_json::from_str(
            &pending
                .read_frame(&output_read(30, "stdout", 0, 64))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            valid["data_hex"], "4100ff42",
            "refusals do not damage retained output"
        );
    }

    #[test]
    fn output_transfer_negotiation_is_explicit_and_unknown_versions_refuse() {
        assert!(!output_transfer_requested(r#"{"kind":"session-ok"}"#).unwrap());
        assert!(
            output_transfer_requested(r#"{"kind":"session-ok","output_transfer":"ranges-v1"}"#)
                .unwrap()
        );
        for value in [
            serde_json::json!("ranges-v2"),
            serde_json::json!(true),
            serde_json::Value::Null,
        ] {
            assert!(
                output_transfer_requested(
                    &serde_json::json!({"kind": "session-ok", "output_transfer": value})
                        .to_string()
                )
                .is_err()
            );
        }
    }

    fn artifact_request(id: u64) -> serde_json::Value {
        let mut value = request(id);
        value["artifacts"] = serde_json::json!({"unit": "dep", "files": ["lib.rlib"]});
        value
    }

    fn artifact_launch(
        request: CanonicalExecRequest,
        timeout: Duration,
        plan: Option<ArtifactPlan>,
    ) -> io::Result<ExecutionTask> {
        ExecutionTask::spawn_with_artifacts(
            request.request_id,
            timeout,
            plan.unwrap(),
            move |control| {
                let prepared =
                    artifacts::PreparedArtifacts::new(control.artifact_plan().unwrap()).unwrap();
                std::fs::write(prepared.backing().join("lib.rlib"), b"archive\0\xff").unwrap();
                control
                    .retain_artifacts(Ok(prepared.capture(|| false).unwrap()))
                    .unwrap();
                let outputs = CapturedOutputs {
                    stdout: rabs_wkr::output::CapturedStream::from_reader(&b"A\0\xffB"[..], 4)
                        .unwrap(),
                    stderr: rabs_wkr::output::CapturedStream::from_reader(&b""[..], 0).unwrap(),
                };
                let mut result = result(request.request_id);
                result.stdout_sha256 = outputs.stdout.sha256().into();
                result.stderr_sha256 = outputs.stderr.sha256().into();
                control.retain_outputs(Ok(outputs)).unwrap();
                result
            },
        )
    }

    #[test]
    fn both_output_owners_must_ack_before_once_exits_in_either_order() {
        for artifacts_first in [false, true] {
            let mut wire = Wire::default();
            let peer = wire.clone();
            peer.frame(artifact_request(40));
            let report = report();
            let launches = AtomicUsize::new(0);
            let mut driver = Box::pin(drive_session(
                &mut wire,
                &report,
                true,
                None,
                true,
                |request, timeout, plan| {
                    launches.fetch_add(1, Ordering::SeqCst);
                    artifact_launch(request, timeout, plan)
                },
                pressure,
            ));
            pump(driver.as_mut(), &peer, 1);
            let offer = peer.replies()[0].clone();
            assert_eq!(offer["artifact_transfer"], ARTIFACT_TRANSFER);
            assert_eq!(offer["artifact_ack_required"], true);
            let ack = serde_json::json!({"kind": "artifact-ack", "request_id": 40,
                "manifest_sha256": offer["artifact_manifest"]["manifest_sha256"], "total_bytes": offer["artifact_manifest"]["total_bytes"]});
            peer.frame(serde_json::json!({"kind": "artifact-read", "request_id": 40, "name": "lib.rlib", "offset": 0, "max_bytes": 64}));
            pump(driver.as_mut(), &peer, 2);
            assert_eq!(peer.replies()[1]["data_hex"], "6172636869766500ff");
            if artifacts_first {
                peer.frame(ack.clone());
            } else {
                peer.frame(output_ack(40));
            }
            peer.frame(artifact_request(41));
            peer.frame(serde_json::json!({"kind": "ping"}));
            pump(driver.as_mut(), &peer, 5);
            assert_eq!(
                peer.replies()[3]["reason"],
                if artifacts_first {
                    "output-unacknowledged"
                } else {
                    "artifacts-unacknowledged"
                }
            );
            assert_eq!(launches.load(Ordering::SeqCst), 1);
            if artifacts_first {
                peer.frame(output_ack(40));
            } else {
                peer.frame(ack);
            }
            wait(driver).unwrap();
            assert_eq!(peer.replies().len(), 6);
        }
    }

    #[test]
    fn malformed_artifact_declarations_do_not_launch_and_connection_loss_clears_retention() {
        let mut wire = Wire::default();
        let peer = wire.clone();
        let mut bad = artifact_request(1);
        bad["artifacts"]["files"] = serde_json::json!(["a", "../escape"]);
        peer.frame(bad);
        peer.frame(artifact_request(2));
        let report = report();
        let launches = AtomicUsize::new(0);
        let mut driver = Box::pin(drive_session(
            &mut wire,
            &report,
            false,
            None,
            true,
            |request, timeout, plan| {
                launches.fetch_add(1, Ordering::SeqCst);
                artifact_launch(request, timeout, plan)
            },
            pressure,
        ));
        pump(driver.as_mut(), &peer, 2);
        assert_eq!(peer.replies()[0]["kind"], "error");
        assert_eq!(launches.load(Ordering::SeqCst), 1);
        peer.close();
        wait(driver).unwrap();
        let mut next = Wire::default();
        let next_peer = next.clone();
        next.frame(serde_json::json!({"kind": "artifact-read", "request_id": 2, "name": "lib.rlib", "offset": 0}));
        next.close();
        wait(drive_session(
            &mut next,
            &report,
            false,
            None,
            true,
            artifact_launch,
            pressure,
        ))
        .unwrap();
        assert_eq!(next_peer.replies()[0]["reason"], "unknown-artifact-request");
    }

    #[cfg(unix)]
    #[test]
    fn journaled_result_write_failure_reconciles_without_duplicate_execution() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        wire.frame(request(40));
        wire.0.lock().unwrap().fail_write = true;
        let launches = AtomicUsize::new(0);
        let outcome = wait(drive_session(
            &mut wire,
            &report(),
            true,
            Some(&mut journal),
            false,
            |request, timeout, artifacts| {
                let state: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(root.path().join("requests.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(
                    state["last"]["request_id"], 40,
                    "admission precedes the launch seam"
                );
                assert_eq!(state["last"]["resolved"], false);
                launches.fetch_add(1, Ordering::SeqCst);
                capture_launch(request, timeout, artifacts)
            },
            pressure,
        ));
        assert!(outcome.is_err());
        assert_eq!(launches.load(Ordering::SeqCst), 1);
        drop(journal);
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut next = Wire::default();
        let peer = next.clone();
        next.frame(serde_json::json!({"kind":"request-status","request_id":40}));
        next.frame(request(40));
        next.close();
        wait(drive_session(
            &mut next,
            &report(),
            false,
            Some(&mut journal),
            false,
            |_, _, _| panic!("a lost result write must never rerun the process"),
            pressure,
        ))
        .unwrap();
        let replies = peer.replies();
        assert_eq!(replies[0]["kind"], "request-status");
        assert_eq!(replies[0]["status"], "terminal-observed");
        assert_eq!(replies[0]["receipt"]["exit_code"], 0);
        assert_eq!(replies[0]["output_recovery"], "unavailable");
        assert_eq!(replies[0]["output_available_in_this_session"], false);
        assert_eq!(replies[0]["publication_authorized"], false);
        assert_eq!(replies[1]["reason"], "durable-request-already-admitted");
    }

    #[cfg(unix)]
    #[test]
    fn journaled_disconnect_records_only_after_session_owned_cleanup() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        wire.frame(request(50));
        wire.close();
        let cleaned = Arc::new(AtomicBool::new(false));
        let worker_cleaned = Arc::clone(&cleaned);
        wait(drive_session(
            &mut wire,
            &report(),
            false,
            Some(&mut journal),
            false,
            |request, timeout, _| {
                let cleaned = Arc::clone(&worker_cleaned);
                ExecutionTask::spawn(request.request_id, timeout, move |control| {
                    while control.reason().is_none() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    cleaned.store(true, Ordering::Release);
                    result(request.request_id)
                })
            },
            pressure,
        ))
        .unwrap();
        assert!(cleaned.load(Ordering::Acquire));
        drop(journal);
        let journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let status = journal.status(50);
        assert_eq!(status["status"], "terminal-observed");
        assert_eq!(
            status["receipt"]["stop_reason"],
            StopReason::SessionLost.label()
        );
        assert_ne!(status["receipt"]["exit_code"], 0);
    }

    #[cfg(unix)]
    #[test]
    fn journaled_unfinished_admission_blocks_replay_and_new_work() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        journal
            .admit(&request(60), DEFAULT_EXECUTION_TIMEOUT)
            .unwrap();
        drop(journal);
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        let peer = wire.clone();
        wire.frame(request(60));
        wire.frame(request(61));
        wire.frame(serde_json::json!({"kind":"request-status","request_id":60}));
        wire.close();
        wait(drive_session(
            &mut wire,
            &report(),
            false,
            Some(&mut journal),
            false,
            |_, _, _| panic!("uncertain prior ownership must block all process launch"),
            pressure,
        ))
        .unwrap();
        let replies = peer.replies();
        assert_eq!(replies[0]["reason"], "durable-request-already-admitted");
        assert_eq!(replies[1]["reason"], "prior-execution-uncertain");
        assert_eq!(replies[2]["status"], "execution-uncertain");
        assert_eq!(replies[2]["replay_authorized"], false);
    }

    #[cfg(unix)]
    #[test]
    fn journaled_launch_failure_does_not_authorize_another_attempt() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        let peer = wire.clone();
        wire.frame(request(70));
        wire.frame(request(71));
        wire.close();
        let launches = AtomicUsize::new(0);
        wait(drive_session(
            &mut wire,
            &report(),
            false,
            Some(&mut journal),
            false,
            |_, _, _| {
                launches.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::other("injected launch failure"))
            },
            pressure,
        ))
        .unwrap();
        assert_eq!(launches.load(Ordering::SeqCst), 1);
        assert_eq!(peer.replies()[1]["reason"], "prior-execution-uncertain");
        assert_eq!(journal.status(70)["status"], "execution-uncertain");
    }

    #[cfg(unix)]
    #[test]
    fn journaled_proven_unstarted_launch_allows_new_work_without_replay() {
        for retention_failure in [false, true] {
            let root = private_root();
            let missing_retention = root.path().join("missing-retention-journal");
            let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
            let mut wire = Wire::default();
            let peer = wire.clone();
            wire.frame(request(370));
            wire.frame(request(370));
            wire.frame(serde_json::json!({"kind":"request-status","request_id":370}));
            wire.frame(request(371));
            let launches = AtomicUsize::new(0);
            let bodies = Arc::new(AtomicUsize::new(0));
            wait(drive_session(
                &mut wire,
                &report(),
                true,
                Some(&mut journal),
                false,
                |request, timeout, _| {
                    launches.fetch_add(1, Ordering::SeqCst);
                    if request.request_id == 370 {
                        if retention_failure {
                            return ExecutionTask::spawn_for_journaled_delivery(
                                request.request_id,
                                timeout,
                                None,
                                Some((&missing_retention, ResultRecipient::TlsSpki([7; 32]))),
                                None,
                                |_| panic!("retention refusal must precede executor creation"),
                            );
                        }
                        return ExecutionTask::spawn(request.request_id, Duration::ZERO, |_| {
                            panic!("constructor refusal must precede executor creation")
                        });
                    }
                    let bodies = Arc::clone(&bodies);
                    ExecutionTask::spawn(request.request_id, timeout, move |_| {
                        bodies.fetch_add(1, Ordering::SeqCst);
                        result(request.request_id)
                    })
                },
                pressure,
            ))
            .unwrap();
            let replies = peer.replies();
            assert_eq!(launches.load(Ordering::SeqCst), 2);
            assert_eq!(bodies.load(Ordering::SeqCst), 1);
            assert_eq!(replies[0]["kind"], "error");
            assert_eq!(replies[1]["reason"], "durable-request-already-admitted");
            assert_eq!(replies[2]["status"], "terminal-observed");
            assert_eq!(replies[2]["receipt"]["execution_may_have_run"], false);
            assert_eq!(replies[2]["replay_authorized"], false);
            assert_eq!(replies[3]["request_id"], 371);
            assert_eq!(replies[3]["executed"], true);
            assert_eq!(journal.high_water(), Some(371));
            drop(journal);
            let mut reopened = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
            assert_eq!(
                reopened
                    .admit(&request(370), DEFAULT_EXECUTION_TIMEOUT)
                    .unwrap(),
                Some("durable-request-retired"),
            );
            assert_eq!(reopened.status(371)["status"], "terminal-observed");
        }
    }

    #[cfg(unix)]
    #[test]
    fn journaled_unstarted_launch_proof_cannot_resolve_another_request() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        let peer = wire.clone();
        wire.frame(request(380));
        wire.frame(request(381));
        wire.close();
        let launches = AtomicUsize::new(0);
        wait(drive_session(
            &mut wire,
            &report(),
            false,
            Some(&mut journal),
            false,
            |request, _, _| {
                launches.fetch_add(1, Ordering::SeqCst);
                ExecutionTask::spawn(request.request_id + 1, Duration::ZERO, |_| {
                    panic!("constructor must refuse")
                })
            },
            pressure,
        ))
        .unwrap();
        assert_eq!(launches.load(Ordering::SeqCst), 1);
        assert_eq!(peer.replies()[1]["reason"], "prior-execution-uncertain");
        assert_eq!(journal.status(380)["status"], "execution-uncertain");
        assert_eq!(
            journal.status(380)["receipt"]["execution_may_have_run"],
            true
        );
    }

    #[cfg(unix)]
    #[test]
    fn journaled_native_prelaunch_cancellation_releases_admission_without_replay() {
        let root = private_root();
        let runtime = root.path().join("must-not-be-created");
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        let peer = wire.clone();
        wire.frame(request(390));
        wait(drive_session(
            &mut wire,
            &report(),
            true,
            Some(&mut journal),
            false,
            |request, timeout, _| {
                let runtime = runtime.clone();
                ExecutionTask::spawn(request.request_id, timeout, move |control| {
                    assert!(control.cancel(StopReason::Cancelled));
                    // The actual native executor must stop before probing the
                    // deliberately absent toolchain/workspace/runtime paths.
                    execute_canonical_controlled(
                        &request,
                        &runtime,
                        &runtime,
                        ExecutionResources::new(1),
                        &runtime,
                        &control,
                    )
                })
            },
            pressure,
        ))
        .unwrap();
        let replies = peer.replies();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0]["executed"], false);
        assert_eq!(replies[0]["exit_code"], 130);
        assert_eq!(replies[0]["stop_reason"], "cancelled");
        assert_eq!(journal.status(390)["status"], "terminal-observed");
        assert_eq!(
            journal.status(390)["receipt"]["execution_may_have_run"],
            false
        );
        assert!(!runtime.exists());
        drop(journal);

        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut next = Wire::default();
        let next_peer = next.clone();
        next.frame(request(390));
        next.frame(request(391));
        let launched = AtomicUsize::new(0);
        wait(drive_session(
            &mut next,
            &report(),
            true,
            Some(&mut journal),
            false,
            |request, timeout, _| {
                launched.fetch_add(1, Ordering::SeqCst);
                ExecutionTask::spawn(request.request_id, timeout, move |_| {
                    result(request.request_id)
                })
            },
            pressure,
        ))
        .unwrap();
        assert_eq!(launched.load(Ordering::SeqCst), 1);
        assert_eq!(
            next_peer.replies()[0]["reason"],
            "durable-request-already-admitted"
        );
        assert_eq!(next_peer.replies()[1]["request_id"], 391);
        assert_eq!(journal.status(391)["status"], "terminal-observed");
        assert!(!runtime.exists());
    }

    #[cfg(unix)]
    #[test]
    fn journaled_unexecuted_flag_and_completion_error_do_not_prove_cleanup() {
        for completion_error in [false, true] {
            let root = private_root();
            let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
            let mut wire = Wire::default();
            wire.frame(request(400));
            wait(drive_session(
                &mut wire,
                &report(),
                true,
                Some(&mut journal),
                false,
                |request, timeout, _| {
                    ExecutionTask::spawn(request.request_id, timeout, move |control| {
                        if completion_error {
                            control
                                .retain_outputs(Err("unproven executor failure".to_owned()))
                                .unwrap();
                        }
                        let mut failed = result(request.request_id);
                        failed.executed = false;
                        failed.exit_code = -1;
                        failed
                    })
                },
                pressure,
            ))
            .unwrap();
            assert_eq!(journal.status(400)["status"], "execution-uncertain");
            assert_eq!(
                journal
                    .admit(&request(401), DEFAULT_EXECUTION_TIMEOUT)
                    .unwrap(),
                Some("prior-execution-uncertain"),
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn journal_handshake_advertises_identity_and_recovery_version() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        journal
            .admit(&request(80), DEFAULT_EXECUTION_TIMEOUT)
            .unwrap();
        let hello: serde_json::Value =
            serde_json::from_str(&worker_hello(&report(), &journal, false, None)).unwrap();
        assert!(hello["load_x100"].is_null());
        assert_eq!(hello["boot_generation"], journal.boot_generation().0);
        assert_eq!(
            hello["incarnation"],
            format!("{:032x}", journal.incarnation().0)
        );
        assert_eq!(hello["request_high_water"], 80);
        assert_eq!(hello["toolchain_file_reuses"], serde_json::json!([]));
        assert_eq!(hello["toolchain_prefix_reuses"], serde_json::json!([]));
        let file_reuse: serde_json::Value =
            serde_json::from_str(&worker_hello(&report(), &journal, true, Some(0))).unwrap();
        assert_eq!(file_reuse["load_x100"], 0);
        assert_eq!(
            file_reuse["toolchain_file_reuses"],
            serde_json::json!([TOOLCHAIN_FILE_REUSE_VERSION])
        );
        assert_eq!(
            file_reuse["toolchain_prefix_reuses"],
            serde_json::json!([TOOLCHAIN_PREFIX_REUSE_VERSION])
        );
        assert_eq!(hello["recovery_protocols"][0], RECOVERY_PROTOCOL);
        assert_eq!(
            hello["output_previews"],
            serde_json::json!([OUTPUT_PREVIEW_VERSION])
        );
        assert_eq!(
            hello["command_contexts"],
            serde_json::json!([rabs_sandbox::process_context::COMMAND_CONTEXT_VERSION])
        );
        assert_eq!(
            hello["isolation_capabilities"],
            serde_json::json!({
                "cgroup_v2": false,
                "cgroup_v2_delegated": false,
                "landlock": false,
                "landlock_required": false,
                "landlock_profiles": [],
                "overlayfs": false,
                "host_runtime_epoch_sha256": null,
            })
        );
        assert!(validate_recovery_selection(r#"{"kind":"session-ok"}"#).is_ok());
        assert!(
            validate_recovery_selection(
                &serde_json::json!({"kind":"session-ok","recovery_protocol":RECOVERY_PROTOCOL})
                    .to_string()
            )
            .is_ok()
        );
        for bad in [
            serde_json::json!("other"),
            serde_json::json!(true),
            serde_json::Value::Null,
        ] {
            assert!(
                validate_recovery_selection(
                    &serde_json::json!({"kind":"session-ok","recovery_protocol":bad}).to_string()
                )
                .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unnegotiated_artifact_request_does_not_burn_durable_admission() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        let peer = wire.clone();
        wire.frame(artifact_request(90));
        wire.frame(serde_json::json!({"kind": "request-status", "request_id": 90}));
        wire.close();
        wait(drive_session(
            &mut wire,
            &report(),
            false,
            Some(&mut journal),
            false,
            |_, _, _| panic!("unnegotiated capture must not launch"),
            pressure,
        ))
        .unwrap();
        assert_eq!(
            peer.replies()[0]["reason"],
            "artifact transfer not negotiated"
        );
        assert_eq!(peer.replies()[1]["status"], "unknown");
        assert_eq!(journal.high_water(), None);
    }

    #[cfg(unix)]
    #[test]
    fn durable_artifact_identity_survives_restart_without_claiming_scratch_recovery() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        let peer = wire.clone();
        let report = report();
        wire.frame(artifact_request(100));
        let mut driver = Box::pin(drive_session(
            &mut wire,
            &report,
            false,
            Some(&mut journal),
            true,
            artifact_launch,
            pressure,
        ));
        pump(driver.as_mut(), &peer, 1);
        peer.frame(serde_json::json!({"kind": "request-status", "request_id": 100}));
        pump(driver.as_mut(), &peer, 2);
        let status = peer.replies()[1].clone();
        assert_eq!(status["status"], "terminal-observed");
        assert_eq!(status["artifacts_available_in_this_session"], true);
        assert!(status["receipt"].get("artifact_manifest").is_none());
        peer.close();
        wait(driver).unwrap();
        drop(journal);

        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut next = Wire::default();
        let peer = next.clone();
        next.frame(serde_json::json!({"kind": "request-status", "request_id": 100}));
        next.frame(artifact_request(100));
        let mut changed = artifact_request(100);
        changed["artifacts"]["files"] = serde_json::json!(["different.rlib"]);
        next.frame(changed);
        next.close();
        wait(drive_session(
            &mut next,
            &report,
            false,
            Some(&mut journal),
            true,
            |_, _, _| panic!("neither lost output nor a changed declaration authorizes rerun"),
            pressure,
        ))
        .unwrap();
        let replies = peer.replies();
        assert_eq!(replies[0]["status"], "terminal-observed");
        assert_eq!(replies[0]["artifacts_available_in_this_session"], false);
        assert_eq!(replies[0]["output_available_in_this_session"], false);
        assert_eq!(replies[1]["reason"], "durable-request-already-admitted");
        assert_eq!(replies[2]["reason"], "durable-request-conflict");
    }

    #[cfg(unix)]
    fn retained_launch(
        root: &std::path::Path,
        request: CanonicalExecRequest,
        timeout: Duration,
        plan: Option<ArtifactPlan>,
    ) -> io::Result<ExecutionTask> {
        let target = RetentionTarget::from_admitted(
            root,
            request.request_id,
            ResultRecipient::TlsSpki([7; 32]),
        )?;
        ExecutionTask::spawn_for_delivery(
            request.request_id,
            timeout,
            plan,
            Some(target),
            move |control| {
                if let Some(plan) = control.artifact_plan() {
                    let prepared = artifacts::PreparedArtifacts::new(plan).unwrap();
                    std::fs::write(prepared.backing().join("lib.rlib"), b"archive\0\xff").unwrap();
                    control
                        .retain_artifacts(Ok(prepared.capture(|| false).unwrap()))
                        .unwrap();
                }
                let outputs = CapturedOutputs {
                    stdout: rabs_wkr::output::CapturedStream::from_reader(&b"A\0\xffB"[..], 4)
                        .unwrap(),
                    stderr: rabs_wkr::output::CapturedStream::from_reader(&b""[..], 0).unwrap(),
                };
                let mut result = result(request.request_id);
                result.stdout_sha256 = outputs.stdout.sha256().into();
                result.stderr_sha256 = outputs.stderr.sha256().into();
                control.retain_outputs(Ok(outputs)).unwrap();
                result
            },
        )
    }

    #[cfg(unix)]
    #[test]
    fn retained_result_is_durable_before_failed_delivery_and_blocks_new_work() {
        let root = private_root();
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        wire.frame(artifact_request(110));
        wire.0.lock().unwrap().fail_write = true;
        assert!(
            wait(drive_session(
                &mut wire,
                &report(),
                true,
                Some(&mut journal),
                true,
                |request, timeout, plan| retained_launch(root.path(), request, timeout, plan),
                pressure
            ))
            .is_err()
        );
        let digest = journal.status(110)["receipt"]["retained_result_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.path().join("requests.json")).unwrap())
                .unwrap();
        assert_eq!(saved["last"]["receipt"]["retained_result_sha256"], digest);
        assert_eq!(saved["last"]["receipt"]["retained_result_released"], false);
        drop(journal);
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        assert_eq!(
            journal.status(110)["receipt"]["retained_result_sha256"],
            digest
        );
        assert!(root.path().join("retained-result/manifest.json").exists());
        assert_eq!(
            journal
                .admit(&request(111), DEFAULT_EXECUTION_TIMEOUT)
                .unwrap(),
            Some("retained-result-unacknowledged")
        );
        let fingerprint = rabs_wkr::request_journal::request_fingerprint(
            &artifact_request(110),
            DEFAULT_EXECUTION_TIMEOUT,
        );
        let mut recovered =
            rabs_wkr::result_spool::load(root.path(), 110, &fingerprint, &digest).unwrap();
        assert_eq!(
            recovered
                .completion
                .artifacts
                .as_mut()
                .unwrap()
                .read_chunk("lib.rlib", 0, 64)
                .unwrap(),
            b"archive\0\xff"
        );
    }

    #[cfg(unix)]
    #[test]
    fn retained_spool_is_released_only_after_both_identity_bound_acks() {
        for artifacts_first in [false, true] {
            let root = private_root();
            let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
            let mut wire = Wire::default();
            let peer = wire.clone();
            let report = report();
            wire.frame(artifact_request(120));
            let mut driver = Box::pin(drive_session(
                &mut wire,
                &report,
                true,
                Some(&mut journal),
                true,
                |request, timeout, plan| retained_launch(root.path(), request, timeout, plan),
                pressure,
            ));
            pump(driver.as_mut(), &peer, 1);
            let offer = peer.replies()[0].clone();
            assert_eq!(offer["result_retention"], RESULT_RETENTION);
            let ack = serde_json::json!({"kind":"artifact-ack","request_id":120,
                "manifest_sha256":offer["artifact_manifest"]["manifest_sha256"],
                "total_bytes":offer["artifact_manifest"]["total_bytes"]});
            if artifacts_first {
                peer.frame(ack.clone());
            } else {
                peer.frame(output_ack(120));
            }
            pump(driver.as_mut(), &peer, 2);
            assert!(root.path().join("retained-result/manifest.json").exists());
            let saved: serde_json::Value =
                serde_json::from_slice(&std::fs::read(root.path().join("requests.json")).unwrap())
                    .unwrap();
            assert_eq!(saved["last"]["receipt"]["retained_result_released"], false);
            if artifacts_first {
                peer.frame(output_ack(120));
            } else {
                peer.frame(ack);
            }
            wait(driver).unwrap();
            assert!(!root.path().join("retained-result").exists());
            drop(journal);
            let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
            assert_eq!(
                journal.status(120)["receipt"]["retained_result_released"],
                true
            );
            assert_eq!(
                journal
                    .admit(&request(121), DEFAULT_EXECUTION_TIMEOUT)
                    .unwrap(),
                None
            );
        }
    }

    #[test]
    fn durable_retention_requires_an_explicit_version_and_complete_streams() {
        assert!(!result_retention_requested(r#"{"kind":"session-ok"}"#).unwrap());
        let valid = serde_json::json!({"kind":"session-ok","output_transfer":OUTPUT_TRANSFER,
            "result_retention":RESULT_RETENTION});
        assert!(result_retention_requested(&valid.to_string()).unwrap());
        for bad in [
            serde_json::Value::Null,
            serde_json::json!(true),
            serde_json::json!("durable-result-v2"),
        ] {
            let mut value = valid.clone();
            value["result_retention"] = bad;
            assert!(result_retention_requested(&value.to_string()).is_err());
        }
        assert!(
            result_retention_requested(
                &serde_json::json!({"kind":"session-ok",
            "result_retention":RESULT_RETENTION})
                .to_string()
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    fn leave_retained_result(root: &std::path::Path, id: u64) {
        let mut journal = WorkerJournal::open(root, "session-test", "coord").unwrap();
        let mut wire = Wire::default();
        wire.frame(artifact_request(id));
        wire.0.lock().unwrap().fail_write = true;
        assert!(
            wait(drive_session(
                &mut wire,
                &report(),
                true,
                Some(&mut journal),
                true,
                |request, timeout, plan| retained_launch(root, request, timeout, plan),
                pressure
            ))
            .is_err()
        );
        assert!(journal.has_retained_result());
    }

    #[cfg(unix)]
    fn resume_request(id: u64) -> serde_json::Value {
        serde_json::json!({"kind":"result-resume", "request_id":id, "request":artifact_request(id)})
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_v1_nextest_result_resumes_without_current_execution_admission() {
        use serde_json::json;

        let root = private_root();
        let original = nextest_request(240, None, false);
        assert!(rabs_sandbox::cargo_artifacts::nextest::fresh_execution_slots(&original).is_err());
        assert!(rabs_sandbox::cargo_artifacts::requested(&original).is_ok());
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        assert_eq!(
            journal.admit(&original, DEFAULT_EXECUTION_TIMEOUT).unwrap(),
            None,
        );
        // Model the already completed v1 result: retained transport stores its
        // exact output names, not renewed permission to execute the old runner.
        let completed_tree =
            ArtifactPlan::new_tree("cargo".into(), vec!["lib.rlib".into()]).unwrap();
        let mut task = retained_launch(
            root.path(),
            parse_exec_request(&original).unwrap(),
            DEFAULT_EXECUTION_TIMEOUT,
            Some(completed_tree),
        )
        .unwrap();
        let completed = wait(task.wait());
        assert!(completed.is_ok());
        journal_completion(
            Some(&mut journal),
            240,
            &completed,
            task.retained_result_digest().as_deref(),
            None,
        )
        .unwrap();
        drop(completed);
        drop(task);
        drop(journal);

        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        journal.authorize_result_recipient(ResultRecipient::TlsSpki([7; 32]));
        let mut wire = Wire::default();
        let peer = wire.clone();
        peer.frame(json!({"kind":"result-resume", "request_id":240, "request":original}));
        let recovery_only = rabs_wkr::session::CapabilityReport {
            canonical_namespace: false,
            slots: 1,
            ..report()
        };
        let mut driver = Box::pin(drive_session(
            &mut wire,
            &recovery_only,
            true,
            Some(&mut journal),
            true,
            |_, _, _| panic!("retained nextest recovery cannot invoke the executor"),
            pressure,
        ));
        pump(driver.as_mut(), &peer, 1);
        let offer = peer.replies()[0].clone();
        assert_eq!(offer["kind"], "exec-result");
        assert_eq!(offer["resumed"], true);
        peer.frame(output_read(240, "stdout", 0, 64));
        peer.frame(json!({
            "kind":"artifact-read", "request_id":240,
            "name":"lib.rlib", "offset":0, "max_bytes":64,
        }));
        pump(driver.as_mut(), &peer, 3);
        assert_eq!(peer.replies()[1]["data_hex"], "4100ff42");
        assert_eq!(peer.replies()[2]["data_hex"], "6172636869766500ff");
        peer.frame(output_ack(240));
        peer.frame(json!({
            "kind":"artifact-ack", "request_id":240,
            "manifest_sha256":offer["artifact_manifest"]["manifest_sha256"],
            "total_bytes":offer["artifact_manifest"]["total_bytes"],
        }));
        wait(driver).unwrap();
        assert_eq!(
            journal.status(240)["receipt"]["retained_result_released"],
            true
        );
    }

    #[cfg(unix)]
    #[test]
    fn restarted_session_resumes_exact_binary_ranges_without_launching_any_process() {
        let root = private_root();
        leave_retained_result(root.path(), 130);
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        journal.authorize_result_recipient(ResultRecipient::TlsSpki([7; 32]));
        let mut wire = Wire::default();
        let peer = wire.clone();
        let report = report();
        wire.frame(resume_request(130));
        let mut driver = Box::pin(drive_session(
            &mut wire,
            &report,
            true,
            Some(&mut journal),
            true,
            |_, _, _| panic!("result recovery must not invoke the executor"),
            pressure,
        ));
        pump(driver.as_mut(), &peer, 1);
        let result = peer.replies()[0].clone();
        assert_eq!(result["kind"], "exec-result");
        assert_eq!(result["resumed"], true);
        assert_eq!(result["result_retention"], RESULT_RETENTION);
        peer.frame(output_read(130, "stdout", 1, 3));
        peer.frame(serde_json::json!({"kind":"artifact-read","request_id":130,"name":"lib.rlib","offset":0,"max_bytes":64}));
        peer.frame(resume_request(130));
        pump(driver.as_mut(), &peer, 4);
        assert_eq!(peer.replies()[1]["data_hex"], "00ff42");
        assert_eq!(peer.replies()[2]["data_hex"], "6172636869766500ff");
        assert_eq!(peer.replies()[3]["reason"], "worker-busy-or-result-pending");
        peer.frame(output_ack(130));
        pump(driver.as_mut(), &peer, 5);
        assert!(root.path().join("retained-result/manifest.json").exists());
        peer.frame(serde_json::json!({"kind":"artifact-ack","request_id":130,
            "manifest_sha256":result["artifact_manifest"]["manifest_sha256"],
            "total_bytes":result["artifact_manifest"]["total_bytes"]}));
        wait(driver).unwrap();
        assert!(!root.path().join("retained-result").exists());
        assert_eq!(journal.high_water(), Some(130));
        assert_eq!(
            journal.status(130)["receipt"]["retained_result_released"],
            true
        );
    }

    #[cfg(unix)]
    #[test]
    fn resume_requires_negotiation_exact_original_request_and_original_tls_recipient() {
        let root = private_root();
        leave_retained_result(root.path(), 140);
        let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
        for recipient in [
            None,
            Some(ResultRecipient::LoopbackFixture),
            Some(ResultRecipient::TlsSpki([8; 32])),
        ] {
            journal.clear_result_recipient();
            if let Some(recipient) = recipient {
                journal.authorize_result_recipient(recipient);
            }
            let mut wire = Wire::default();
            let peer = wire.clone();
            wire.frame(resume_request(140));
            wire.close();
            wait(drive_session(
                &mut wire,
                &report(),
                false,
                Some(&mut journal),
                true,
                |_, _, _| panic!("foreign resume must never launch"),
                pressure,
            ))
            .unwrap();
            assert_eq!(peer.replies()[0]["kind"], "error");
            assert!(journal.has_retained_result());
        }
        journal.authorize_result_recipient(ResultRecipient::TlsSpki([7; 32]));
        for artifacts_enabled in [false, true] {
            let mut wire = Wire::default();
            let peer = wire.clone();
            let mut changed = resume_request(140);
            changed["request"]["timeout_ms"] = serde_json::json!(1);
            wire.frame(changed);
            let mut changed = resume_request(140);
            changed["request"]["args"] = serde_json::json!(["different"]);
            wire.frame(changed);
            let mut changed = resume_request(140);
            changed["request_id"] = serde_json::json!(141);
            wire.frame(changed);
            if !artifacts_enabled {
                wire.frame(resume_request(140));
            }
            wire.close();
            wait(drive_session(
                &mut wire,
                &report(),
                false,
                Some(&mut journal),
                artifacts_enabled,
                |_, _, _| panic!("invalid resume must never launch"),
                pressure,
            ))
            .unwrap();
            assert!(peer.replies().iter().all(|reply| reply["kind"] == "error"));
            assert!(journal.has_retained_result());
        }
        // All refusals leave the validated capture available to its rightful owner.
        assert!(
            journal
                .resume_result(&artifact_request(140), DEFAULT_EXECUTION_TIMEOUT, true)
                .is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn disconnect_after_one_ack_retains_both_streams_for_a_second_restart() {
        let root = private_root();
        leave_retained_result(root.path(), 150);
        let mut original_offer = None;
        for _ in 0..2 {
            let mut journal = WorkerJournal::open(root.path(), "session-test", "coord").unwrap();
            journal.authorize_result_recipient(ResultRecipient::TlsSpki([7; 32]));
            let mut wire = Wire::default();
            let peer = wire.clone();
            let report = report();
            wire.frame(resume_request(150));
            let mut driver = Box::pin(drive_session(
                &mut wire,
                &report,
                false,
                Some(&mut journal),
                true,
                |_, _, _| panic!("reconnect is not a new execution"),
                pressure,
            ));
            pump(driver.as_mut(), &peer, 1);
            let offer = peer.replies()[0].clone();
            if let Some(original) = &original_offer {
                assert_eq!(&offer, original);
            }
            original_offer = Some(offer);
            peer.frame(output_read(150, "stdout", 0, 64));
            peer.frame(output_ack(150));
            pump(driver.as_mut(), &peer, 3);
            assert_eq!(peer.replies()[1]["data_hex"], "4100ff42");
            peer.close();
            wait(driver).unwrap();
            assert!(journal.has_retained_result());
            assert_eq!(
                journal
                    .admit(&request(151), DEFAULT_EXECUTION_TIMEOUT)
                    .unwrap(),
                Some("retained-result-unacknowledged")
            );
            assert!(root.path().join("retained-result/manifest.json").exists());
        }
    }
}
