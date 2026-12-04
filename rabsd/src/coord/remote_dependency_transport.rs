//! Owned authenticated worker readiness and bounded live dependency delivery.
//!
//! A process-lifetime listener keeps an explicitly negotiated, TLS-pinned
//! worker ready between requests. Idle readiness grants no execution authority.
//! A caller reserves the sole slot before offering remote execution, then moves
//! the reservation to a dedicated blocking lane. Challenge and durable boot admission
//! precede its live-coordinator callback; a refused callback sends no inputs or
//! execution request. The ordinary receiver verifies private delivery bytes.
//! Publication, Cargo output installation and fallback remain with the caller.
//! Typed transport failures temporarily exclude this worker from NEW placement;
//! they never retry an execution or resolve its durable uncertainty. A still
//! reserved attempt may reconnect once to fetch its already observed sealed
//! result, with the original transfer deadline and authenticated incarnation.

use super::secure_worker_delivery::{
    OperationCancellation, PinnedWorkerAdmission, StandbyPressure, WorkerAdmissionHook,
    parse_worker_pin, validate_authenticated_worker_execution_capabilities,
};
use super::source_delivery::SourceUpload;
#[cfg(test)]
use super::worker_delivery::worker_transport_error;
use super::worker_delivery::{
    Delivery, DeliveryFailure, ResumeSource, SealedResult, toolchain_transfer,
    transport_interrupted, validate_request,
};
use rabs_asupersync::worker_transport::TlsFiles;
use rabs_protocol::worker_fence::WorkerSessionOffer;
use rabs_sandbox::dependency_context::{
    CANONICAL_DEPENDENCY_CONTEXT_VERSION, CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION,
    CANONICAL_WORKSPACE_CONTEXT_VERSION, DEPENDENCY_CONTEXT_VERSION,
};
use rabs_sandbox::toolchain_transfer::TOOLCHAIN_FILE_REUSE_VERSION;
use serde_json::Value;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

pub(crate) mod locality;
mod standby;

/// Includes both the outward reconnect and TLS handshake. The established ATP
/// receiver separately bounds authentication, transfer, execution and cleanup.
const CONNECT_BUDGET: Duration = Duration::from_secs(60);

/// A bounded placement hint, not an execution lease or a result quarantine.
/// Failed workers otherwise consume another connection budget on every turn
/// through the live pool. The next ordinary request may probe after this delay;
/// no second dispatch is created here. Authenticated standby readiness clears
/// this connectivity hint and wakes placement without granting an execution.
const FIRST_CONNECTION_COOLDOWN: Duration = Duration::from_secs(5);
const MAX_CONNECTION_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct ConnectionCooldown {
    failed_at: Option<Instant>,
    delay: Duration,
}

impl ConnectionCooldown {
    fn remaining(&self, now: Instant) -> Option<Duration> {
        let failed_at = self.failed_at?;
        // A regressed injected clock cannot make a failed worker available.
        let elapsed = now.checked_duration_since(failed_at).unwrap_or_default();
        let remaining = self.delay.saturating_sub(elapsed);
        (!remaining.is_zero()).then_some(remaining)
    }

    fn interrupted(&mut self, now: Instant) {
        self.delay = if self.failed_at.is_some() {
            self.delay.saturating_mul(2).min(MAX_CONNECTION_COOLDOWN)
        } else {
            FIRST_CONNECTION_COOLDOWN
        };
        self.failed_at = Some(now);
    }

    fn completed(&mut self) {
        *self = Self::default();
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn absolute_without_traversal(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
}

fn failure(destination: &Path, error: io::Error) -> DeliveryFailure {
    DeliveryFailure {
        directory: destination.to_path_buf(),
        execution_may_have_run: false,
        transport_interrupted: transport_interrupted(&error),
        detail: error.to_string(),
        sealed_result: None,
    }
}

enum ReservedOperation<'a> {
    Execute {
        upload: &'a SourceUpload,
        on_admitted: WorkerAdmissionHook,
    },
    Continue {
        sealed: Box<SealedResult>,
        prefixes: ResumeSource,
    },
}

/// A connection-local placement hint. These generations are unrelated to
/// durable worker boots or action generations and authorize no execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlacementReadiness {
    Unknown,
    Ready(u64),
    Incompatible,
}

/// Explicit worker selection, with no worker-supplied name or learned key pin.
/// Keep one instance in an `Arc` for the lifetime of the live dependency lane.
/// The durable admission store also fences separate processes using this name.
#[derive(Debug)]
pub struct RemoteDependencyTransport {
    address: SocketAddr,
    worker: String,
    pin: [u8; 32],
    state: PathBuf,
    tls: TlsFiles,
    occupied: AtomicBool,
    stopped: AtomicBool,
    cooldown: Arc<Mutex<ConnectionCooldown>>,
    readiness: Arc<standby::Readiness>,
    source_locality: Mutex<locality::SourceLocality>,
    listener: Mutex<Option<Arc<standby::Listener>>>,
    admission: Mutex<Option<Arc<PinnedWorkerAdmission>>>,
}

impl RemoteDependencyTransport {
    pub fn new(
        address: SocketAddr,
        worker: String,
        pin: [u8; 32],
        state: PathBuf,
        tls: TlsFiles,
    ) -> io::Result<Self> {
        if address.port() == 0 {
            return Err(invalid(
                "remote dependency listener requires a fixed nonzero port",
            ));
        }
        if worker.is_empty() || worker.len() > 1024 || worker.chars().any(char::is_control) {
            return Err(invalid("remote dependency worker name is empty or invalid"));
        }
        if pin == [0; 32] {
            return Err(invalid(
                "remote dependency requires an explicit worker SPKI pin",
            ));
        }
        if !absolute_without_traversal(&state) {
            return Err(invalid(
                "remote dependency state must be absolute without traversal",
            ));
        }
        if [&tls.ca, &tls.certificate, &tls.private_key]
            .iter()
            .any(|path| !absolute_without_traversal(path))
        {
            return Err(invalid(
                "coordinator TLS files must be absolute without traversal",
            ));
        }
        Ok(Self {
            address,
            worker,
            pin,
            state,
            tls,
            occupied: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            cooldown: Arc::new(Mutex::new(ConnectionCooldown::default())),
            readiness: Arc::new(standby::Readiness::default()),
            source_locality: Mutex::new(locality::SourceLocality::default()),
            listener: Mutex::new(None),
            admission: Mutex::new(None),
        })
    }

    /// Use the same explicit TLS credentials as the existing secure worker
    /// operator. Absence or invalid configuration cannot select plaintext.
    pub fn from_environment(
        address: SocketAddr,
        worker: &str,
        pin: &str,
        state: &Path,
    ) -> io::Result<Self> {
        let path = |name: &str| -> io::Result<PathBuf> {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("missing {name}"))
                })
        };
        Self::new(
            address,
            worker.to_owned(),
            parse_worker_pin(pin)?,
            state.to_path_buf(),
            TlsFiles {
                ca: path("RABS_COORD_TLS_CA")?,
                certificate: path("RABS_COORD_TLS_CERT")?,
                private_key: path("RABS_COORD_TLS_KEY")?,
            },
        )
    }

    pub fn listen_address(&self) -> SocketAddr {
        self.address
    }

    pub fn worker(&self) -> &str {
        &self.worker
    }

    /// Open once on a blocking lane, then retain the exclusive store and boot
    /// authority between requests. Only the transport's sole reserved slot
    /// passes this shared owner into delivery; it grants no execution rights.
    fn admission(&self) -> io::Result<Arc<PinnedWorkerAdmission>> {
        let mut owner = self
            .admission
            .lock()
            .map_err(|_| io::Error::other("remote admission owner poisoned"))?;
        if self.stopped.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        if let Some(admission) = owner.as_ref() {
            return Ok(Arc::clone(admission));
        }
        let admission = Arc::new(PinnedWorkerAdmission::open(
            &self.state,
            &self.worker,
            self.pin,
        )?);
        if self.stopped.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        *owner = Some(Arc::clone(&admission));
        Ok(admission)
    }

    /// Inspect only the currently parked, TLS-pinned hello. Missing evidence
    /// retains the ordinary bounded connection path; incompatible evidence
    /// excludes this request only until that exact connection is revoked.
    pub(crate) fn placement_readiness(&self, request: Option<&Value>) -> PlacementReadiness {
        let Some(snapshot) = self.readiness.snapshot() else {
            return PlacementReadiness::Unknown;
        };
        let envelope = rabs_protocol::resource_envelope::ResourceEnvelope::unobserved_prior();
        let required = envelope
            .temp_space_bytes
            .saturating_add(envelope.disk_write_bytes);
        let now = Instant::now();
        if snapshot
            .load
            .and_then(|pressure| pressure.fresh_disk_bytes(now))
            .is_some_and(|available| available < required)
            || snapshot
                .load
                .and_then(|pressure| pressure.fresh_memory_bytes(now))
                .is_some_and(|available| available < envelope.memory_bytes)
        {
            return PlacementReadiness::Incompatible;
        }
        if request.is_some_and(|request| {
            validate_authenticated_worker_execution_capabilities(&snapshot.hello, request).is_err()
        }) {
            PlacementReadiness::Incompatible
        } else {
            PlacementReadiness::Ready(snapshot.generation)
        }
    }

    /// Pressure is advisory and belongs only to this still-current connection.
    /// Stale, absent or malformed samples leave ordinary placement available.
    pub(crate) fn placement_load(
        &self,
        generation: u64,
        now: Instant,
    ) -> Option<StandbyPressure> {
        let snapshot = self.readiness.snapshot()?;
        if snapshot.generation != generation {
            return None;
        }
        let mut pressure = snapshot.load?.fresh_at(now)?;
        pressure.cpu = pressure.cpu.filter(|load| load.fresh_at(now));
        Some(pressure)
    }

    /// Fresh memory/I/O PSI stall permille from the currently parked standby
    /// worker, independent of placement headroom eligibility (a worker under
    /// severe memory/disk pressure that fails `placement_readiness` must still
    /// drive speculation brownout rather than being ignored).
    pub(crate) fn standby_stall_permille(&self, now: Instant) -> Option<u16> {
        self.readiness
            .snapshot()?
            .load?
            .fresh_at(now)?
            .stall_permille()
    }

    /// Whether this exact authenticated standby connection can reuse verified
    /// toolchain files. This is only a placement hint: the transfer protocol
    /// still negotiates reuse and verifies every imported file before execution.
    pub(crate) fn placement_toolchain_file_reuse(&self, generation: u64) -> bool {
        let Some(snapshot) = self.readiness.snapshot() else {
            return false;
        };
        snapshot.generation == generation
            && snapshot.hello["toolchain_file_reuses"]
                .as_array()
                .is_some_and(|versions| {
                    versions
                        .iter()
                        .any(|version| version == TOOLCHAIN_FILE_REUSE_VERSION)
                })
    }

    /// Estimated dependency bytes retained by this same authenticated worker
    /// process. A standby reconnect preserves hints; a restart does not. This
    /// neither waits for the hint store nor establishes a source-cache hit.
    pub(crate) fn placement_source_bytes(
        &self,
        generation: u64,
        demand: &locality::SourceDemand,
        now: Instant,
    ) -> u64 {
        let Some(snapshot) = self.readiness.snapshot() else {
            return 0;
        };
        if snapshot.generation != generation {
            return 0;
        }
        let Some(process) = locality::WorkerProcess::from_hello(&snapshot.hello) else {
            return 0;
        };
        let Ok(locality) = self.source_locality.try_lock() else {
            return 0;
        };
        locality.reusable_bytes(process, demand, now)
    }

    /// Recheck after taking physical capacity so a revoked snapshot cannot
    /// make the ready pass claim a disconnected or replaced connection. The
    /// complete ordinary capability/challenge checks still run at dispatch.
    pub(crate) fn try_reserve_for(
        self: &Arc<Self>,
        request: Option<&Value>,
        ready_generation: Option<u64>,
    ) -> io::Result<RemoteDependencyReservation> {
        let reservation = self.try_reserve()?;
        match self.placement_readiness(request) {
            PlacementReadiness::Incompatible => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "current authenticated worker cannot execute this request",
            )),
            PlacementReadiness::Ready(generation)
                if ready_generation.is_none_or(|expected| expected == generation)
                    && self.readiness.is_current(generation) =>
            {
                Ok(reservation)
            }
            PlacementReadiness::Unknown if ready_generation.is_none() => Ok(reservation),
            _ => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "authenticated worker readiness changed during placement",
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn advertise_for_test(&self, hello: &Value) -> impl Drop + use<> {
        self.readiness.publish_for_test(hello)
    }

    #[cfg(test)]
    pub(crate) fn advertise_at_for_test(
        &self,
        hello: &Value,
        received: Instant,
    ) -> impl Drop + use<> {
        self.readiness.publish_for_test_at(hello, received)
    }

    /// Bind once for the lifetime of the configured pool. The owner keeps its
    /// native reactor and authenticated idle peer on one thread; no socket is
    /// transferred between runtimes. A second start cannot replace that owner.
    pub(crate) fn start_listener(
        &self,
        available: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> io::Result<()> {
        let mut owner = self
            .listener
            .lock()
            .map_err(|_| io::Error::other("remote listener owner poisoned"))?;
        if self.stopped.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        if owner.is_some() {
            return Ok(());
        }
        let changed: Arc<dyn Fn() + Send + Sync> = available.unwrap_or_else(|| Arc::new(|| {}));
        let ready_changed = Arc::clone(&changed);
        let cooldown = Arc::clone(&self.cooldown);
        let ready = Arc::new(move || {
            if let Ok(mut cooldown) = cooldown.lock() {
                cooldown.completed();
            }
            ready_changed();
        });
        let listener = Arc::new(standby::Listener::start(
            self.address,
            self.worker.clone(),
            self.pin,
            self.tls.clone(),
            ready,
            Arc::clone(&self.readiness),
            changed,
        )?);
        if self.stopped.load(Ordering::Acquire) {
            listener.shutdown()?;
            return Err(cancelled());
        }
        *owner = Some(listener);
        Ok(())
    }

    /// Seal admission, cancel pending/active transport work and join the owned
    /// listener before its enclosing coordinator or retained state is released.
    /// This is idempotent, but a stopped endpoint can never be started again.
    pub(crate) fn shutdown(&self) -> io::Result<()> {
        self.stopped.store(true, Ordering::Release);
        self.readiness.close();
        let owner = self
            .listener
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let result = owner.map_or(Ok(()), |owner| owner.shutdown());
        // Listener shutdown joins every accepted operation before releasing
        // its durable owner. A reservation still preparing or publishing keeps
        // its own reference, so shutdown cannot expose a still-owned store.
        let admission = self
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        drop(admission);
        result
    }

    /// Reserve before telling Cargo's wrapper that remote work is admitted.
    /// There is no queue or sleeping waiter. The owned guard is `Send`, so the
    /// caller can hand it from the socket handler to a bounded blocking lane.
    /// Cooling workers return WouldBlock, so the existing pool tries its next
    /// candidate before admitting this invocation. Expiry grants no authority.
    pub fn try_reserve(self: &Arc<Self>) -> io::Result<RemoteDependencyReservation> {
        self.try_reserve_at(Instant::now())
    }

    /// Connectivity expiry as observed BEFORE a worker reservation probe. The
    /// pool retains this absolute wake even if it passes before a later wait.
    /// Occupancy release is signalled separately; this grants no slot, resets
    /// no cooldown history and cannot reconcile an uncertain execution.
    pub(crate) fn cooldown_deadline_at(&self, observed: Instant) -> io::Result<Option<Instant>> {
        // This mutex protects only a small local hint, never I/O or native
        // execution. Waiting for its current writer avoids losing an expiry
        // when the queue is about to sleep without any further release event.
        let cooldown = self
            .cooldown
            .lock()
            .map_err(|_| io::Error::other("remote connectivity state poisoned"))?;
        let Some(failed_at) = cooldown.failed_at else {
            return Ok(None);
        };
        let deadline = failed_at
            .checked_add(cooldown.delay)
            .ok_or_else(|| io::Error::other("remote cooldown deadline overflow"))?;
        Ok((observed < deadline).then_some(deadline))
    }

    fn try_reserve_at(self: &Arc<Self>, now: Instant) -> io::Result<RemoteDependencyReservation> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        self.occupied
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "remote dependency worker is busy",
                )
            })?;
        // Own release immediately: every cooldown/state refusal below must
        // release the slot without opening a ledger or allocating a request ID.
        let reservation = RemoteDependencyReservation {
            transport: Arc::clone(self),
            admission: None,
            request_id: None,
            dispatch_attempted: false,
            continuation: None,
        };
        if self.stopped.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        let cooldown = self.cooldown.try_lock().map_err(|_| {
            // Contended or poisoned local hints exclude only THIS candidate,
            // never strand the slot or abort selection of a healthy peer.
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "remote dependency connectivity state unavailable",
            )
        })?;
        if let Some(remaining) = cooldown.remaining(now) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "remote dependency worker cooling down ({} ms remaining)",
                    remaining.as_millis(),
                ),
            ));
        }
        drop(cooldown);
        Ok(reservation)
    }

    fn observe_delivery(
        &self,
        outcome: &Result<Delivery, DeliveryFailure>,
        caller_cancelled: bool,
        now: Instant,
    ) {
        // This runs before the reservation releases occupied. It must never
        // replace a verified result or change execution_may_have_run if local
        // bookkeeping fails. Only typed socket/deadline evidence penalizes a
        // worker; compiler failures, policy refusals and local I/O do not.
        let Ok(mut cooldown) = self.cooldown.lock() else {
            return;
        };
        match outcome {
            Ok(delivery) if delivery.acknowledgments_confirmed => cooldown.completed(),
            Ok(delivery) if delivery.acknowledgment_interrupted && !caller_cancelled => {
                cooldown.interrupted(now);
            }
            Err(failure) if failure.transport_interrupted && !caller_cancelled => {
                cooldown.interrupted(now);
            }
            _ => {}
        }
    }

    /// Convenience entry for callers that have not already offered remote work.
    /// Live wrapper admission should use `try_reserve` before its offer instead.
    pub fn execute(
        self: &Arc<Self>,
        request: &Value,
        upload: &SourceUpload,
        destination: &Path,
        cancellation: OperationCancellation,
        on_admitted: impl FnOnce(&WorkerSessionOffer) -> io::Result<()> + Send + 'static,
    ) -> Result<Delivery, DeliveryFailure> {
        self.try_reserve()
            .map_err(|error| failure(destination, error))?
            .execute(request, upload, destination, cancellation, on_admitted)
    }

    fn execute_reserved(
        &self,
        admission: Option<Arc<PinnedWorkerAdmission>>,
        request: &Value,
        destination: &Path,
        cancellation: OperationCancellation,
        operation: ReservedOperation<'_>,
    ) -> Result<Delivery, DeliveryFailure> {
        let continuing = matches!(&operation, ReservedOperation::Continue { .. });
        let before_dispatch = |error| {
            let mut failure = failure(destination, error);
            // A connection failure on this path can never erase the original
            // dispatch. In particular, it must not permit alternate execution.
            failure.execution_may_have_run = continuing;
            failure
        };
        let mut connection_deadline = Instant::now() + CONNECT_BUDGET;
        if let ReservedOperation::Continue { sealed, .. } = &operation {
            connection_deadline = connection_deadline.min(sealed.deadline());
        }
        if asupersync::cx::Cx::current().is_some() {
            return Err(before_dispatch(invalid(
                "remote dependency delivery requires a dedicated blocking thread",
            )));
        }
        if cancellation.is_cancelled() {
            return Err(before_dispatch(cancelled()));
        }
        match &operation {
            ReservedOperation::Execute { upload, .. } => {
                preflight(request, upload, destination).map_err(&before_dispatch)?;
            }
            ReservedOperation::Continue { sealed, prefixes } => {
                sealed.verify_request(request).map_err(&before_dispatch)?;
                prefixes
                    .validate_destination(destination)
                    .map_err(&before_dispatch)?;
                if !absolute_without_traversal(destination) {
                    return Err(before_dispatch(invalid(
                        "remote dependency destination must be absolute without traversal",
                    )));
                }
            }
        }
        self.start_listener(None).map_err(&before_dispatch)?;
        let listener = self
            .listener
            .lock()
            .map_err(|_| before_dispatch(io::Error::other("remote listener owner poisoned")))?
            .clone()
            .ok_or_else(|| before_dispatch(io::Error::other("remote listener owner missing")))?;
        // This exclusive store is transport identity fencing. The callback
        // below must separately admit the actual offer into the LIVE authority.
        let admission = match admission {
            Some(admission) => admission,
            None => self.admission().map_err(&before_dispatch)?,
        };
        let operation = match operation {
            ReservedOperation::Execute {
                upload,
                on_admitted,
            } => standby::Operation::Execute {
                upload: Box::new(upload.clone()),
                on_admitted,
            },
            ReservedOperation::Continue { sealed, prefixes } => {
                standby::Operation::Continue { sealed, prefixes }
            }
        };
        listener.deliver(standby::Assignment {
            admission,
            request: request.clone(),
            destination: destination.to_path_buf(),
            cancellation,
            connection_deadline,
            operation,
        })
    }
}

impl Drop for RemoteDependencyTransport {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Exactly one caller owns this worker slot until it drops the reservation,
/// including any capture/publication after delivery. It cannot be cloned.
pub struct RemoteDependencyReservation {
    transport: Arc<RemoteDependencyTransport>,
    admission: Option<Arc<PinnedWorkerAdmission>>,
    request_id: Option<u64>,
    dispatch_attempted: bool,
    /// Only this reservation's own interrupted receive can grant one reconnect.
    /// This is consumed without allocating an ID or another execution lease.
    continuation: Option<SealedResult>,
}

impl std::fmt::Debug for RemoteDependencyReservation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteDependencyReservation")
            .field("transport", &self.transport)
            .field("request_id", &self.request_id)
            .field("admission_held", &self.admission.is_some())
            .field("dispatch_attempted", &self.dispatch_attempted)
            .field("continuation_available", &self.continuation.is_some())
            .finish()
    }
}

impl RemoteDependencyReservation {
    /// The configured identity held by this slot; transport admission still
    /// independently authenticates the worker's key and process incarnation.
    pub fn worker(&self) -> &str {
        self.transport.worker()
    }

    /// The completion owner calls this only after verified successful capture
    /// and durable attempt retirement, while this exact worker slot is held.
    /// Optional worker retention may still have missed, so this is placement
    /// advice only. Contention or poisoned state simply loses the advice.
    pub(crate) fn remember_produced_outputs(
        &self,
        process: locality::WorkerProcess,
        objects: &[locality::ProducedObject],
        now: Instant,
    ) {
        if let Ok(mut locality) = self.transport.source_locality.try_lock() {
            locality.remember(process, objects, now);
        }
    }

    /// Persist only this selected worker's exact recovery context. A pool can
    /// change membership or order while an uncertain result remains retained;
    /// its aggregate status cannot identify the owner of this request.
    pub fn worker_configuration(&self, context_version: &str) -> Value {
        let pin: String = self
            .transport
            .pin
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        serde_json::json!({
            "remote_protocol":1, "dependency_context":context_version,
            "listen":self.transport.address.to_string(), "worker_id":self.transport.worker,
            "worker_spki_sha256":pin,
        })
    }

    /// Allocate after the wrapper accepts remote execution, before preparing
    /// the immutable request and uploads. This is blocking metadata work, never
    /// part of the decision lane. The transport retains its persistent worker
    /// lock between requests; this reservation also owns it through completion.
    pub fn allocate_request_id(&mut self) -> io::Result<u64> {
        if self.transport.stopped.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        if self.dispatch_attempted {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "this remote dependency reservation already attempted execution",
            ));
        }
        if asupersync::cx::Cx::current().is_some() {
            return Err(invalid(
                "worker request allocation requires a dedicated blocking thread",
            ));
        }
        if self.request_id.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "this remote dependency reservation already owns a request ID",
            ));
        }
        if self.admission.is_none() {
            self.admission = Some(self.transport.admission()?);
        }
        let admission = self
            .admission
            .as_ref()
            .ok_or_else(|| invalid("missing reserved worker admission"))?;
        let request_id = admission.allocate_request_id()?;
        self.request_id = Some(request_id);
        Ok(request_id)
    }

    /// Run once on a dedicated blocking thread. A transport error after the
    /// execution write may have run the compiler; preserve its uncertainty bit.
    /// The caller retains this capacity through result capture/publication so a
    /// new request cannot race a still-live coordinator worker session. Drop the
    /// reservation only after releasing that session. All delivered files stay
    /// private until the ordinary coordinator and wrapper paths install them.
    pub fn execute(
        &mut self,
        request: &Value,
        upload: &SourceUpload,
        destination: &Path,
        cancellation: OperationCancellation,
        on_admitted: impl FnOnce(&WorkerSessionOffer) -> io::Result<()> + Send + 'static,
    ) -> Result<Delivery, DeliveryFailure> {
        if std::mem::replace(&mut self.dispatch_attempted, true) {
            // A second call cannot prove the first compiler stopped. Even API
            // misuse must never turn an uncertain dispatch into safe fallback.
            return Err(DeliveryFailure {
                directory: destination.to_path_buf(),
                execution_may_have_run: true,
                transport_interrupted: false,
                detail: "remote dependency reservation cannot dispatch twice".into(),
                sealed_result: None,
            });
        }
        if self
            .request_id
            .is_some_and(|allocated| request["request_id"].as_u64() != Some(allocated))
        {
            return Err(failure(
                destination,
                invalid("execution request differs from its durable reserved worker ID"),
            ));
        }
        let outcome = self.transport.execute_reserved(
            self.admission.clone(),
            request,
            destination,
            cancellation.clone(),
            ReservedOperation::Execute {
                upload,
                on_admitted: Box::new(on_admitted),
            },
        );
        self.continuation = outcome
            .as_ref()
            .err()
            .filter(|failure| failure.transport_interrupted && failure.execution_may_have_run)
            .and_then(|failure| failure.sealed_result.as_deref().cloned());
        self.transport
            .observe_delivery(&outcome, cancellation.is_cancelled(), Instant::now());
        outcome
    }

    /// Reconnect once for the exact result already observed by this reservation.
    /// No upload, admission callback, lease renewal or compiler dispatch exists
    /// on this path. Partial local files stay in their original private custody;
    /// the receiver copies bounded prefixes into the new directory and hashes
    /// them with downloaded tails under the original transfer deadline.
    pub(crate) fn continue_result(
        &mut self,
        request: &Value,
        destination: &Path,
        prefixes: ResumeSource,
        cancellation: OperationCancellation,
    ) -> Result<Delivery, DeliveryFailure> {
        let refuse = |reason: &str| DeliveryFailure {
            directory: destination.to_path_buf(),
            execution_may_have_run: true,
            transport_interrupted: false,
            detail: reason.to_owned(),
            sealed_result: None,
        };
        let sealed = self
            .continuation
            .take()
            .ok_or_else(|| refuse("this reservation has no sealed result to continue"))?;
        if !self.dispatch_attempted
            || self.request_id.is_none()
            || self.request_id != request["request_id"].as_u64()
        {
            return Err(refuse(
                "result continuation differs from its original reserved request",
            ));
        }
        let outcome = self.transport.execute_reserved(
            self.admission.clone(),
            request,
            destination,
            cancellation.clone(),
            ReservedOperation::Continue {
                sealed: Box::new(sealed),
                prefixes,
            },
        );
        self.transport
            .observe_delivery(&outcome, cancellation.is_cancelled(), Instant::now());
        outcome
    }
}

impl Drop for RemoteDependencyReservation {
    fn drop(&mut self) {
        // The transport retains persistent ownership for the next reservation.
        // Release this reference before capacity, including after shutdown has
        // removed the transport's reference to this admission generation.
        drop(self.admission.take());
        self.transport.occupied.store(false, Ordering::Release);
    }
}

fn preflight(request: &Value, upload: &SourceUpload, destination: &Path) -> io::Result<()> {
    validate_request(request)?;
    upload.validate_request(request)?;
    if !absolute_without_traversal(destination) {
        return Err(invalid(
            "remote dependency destination must be absolute without traversal",
        ));
    }
    if !matches!(
        request["dependency_context"]["version"].as_str(),
        Some(
            DEPENDENCY_CONTEXT_VERSION
                | CANONICAL_DEPENDENCY_CONTEXT_VERSION
                | CANONICAL_WORKSPACE_CONTEXT_VERSION
                | CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION
        )
    ) || request.get("command_context").is_some()
        || request.get("artifacts").is_none()
        || !toolchain_transfer(request)?
        || request["program"].as_str().is_none()
        || request["program"] != request["dependency_context"]["compiler"]
    {
        return Err(invalid(
            "remote dependency requires its execution context, artifacts and captured toolchain",
        ));
    }
    Ok(())
}

fn cancelled() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "remote dependency cancelled before dispatch",
    )
}

async fn until_cancelled<T>(
    cancellation: &OperationCancellation,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let mut stopped = pin!(cancellation.cancelled());
    let mut pending = pin!(future);
    poll_fn(|cx| {
        if stopped.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(cancelled()));
        }
        pending.as_mut().poll(cx)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::runtime::RuntimeBuilder;

    fn transport() -> Arc<RemoteDependencyTransport> {
        transport_at(Path::new("/private/remote-state"))
    }

    fn transport_at(state: &Path) -> Arc<RemoteDependencyTransport> {
        transport_for(state, "worker", [1; 32])
    }

    fn transport_for(state: &Path, worker: &str, pin: [u8; 32]) -> Arc<RemoteDependencyTransport> {
        Arc::new(
            RemoteDependencyTransport::new(
                "127.0.0.1:9123".parse().unwrap(),
                worker.into(),
                pin,
                state.to_path_buf(),
                TlsFiles {
                    ca: PathBuf::from("/private/ca.pem"),
                    certificate: PathBuf::from("/private/server.pem"),
                    private_key: PathBuf::from("/private/server.key"),
                },
            )
            .unwrap(),
        )
    }

    #[test]
    fn ready_reservation_rejects_a_revoked_or_replaced_connection_without_leaking_capacity() {
        let state = crate::test_util::private_tempdir();
        let transport = transport_at(state.path());
        let first = transport.advertise_for_test(&serde_json::json!({"incarnation":"first"}));
        let PlacementReadiness::Ready(generation) = transport.placement_readiness(None) else {
            panic!("the injected authenticated connection should be ready");
        };
        drop(first);
        assert_eq!(
            transport
                .try_reserve_for(None, Some(generation))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(!transport.occupied.load(Ordering::Acquire));
        let second = transport.advertise_for_test(&serde_json::json!({"incarnation":"second"}));
        assert_eq!(
            transport
                .try_reserve_for(None, Some(generation))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(!transport.occupied.load(Ordering::Acquire));
        let PlacementReadiness::Ready(current) = transport.placement_readiness(None) else {
            panic!("the replacement connection should have its own readiness");
        };
        assert_ne!(current, generation);
        let reserved = transport.try_reserve_for(None, Some(current)).unwrap();
        assert!(reserved.request_id.is_none());
        assert!(reserved.admission.is_none());
        assert!(!reserved.dispatch_attempted);
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        drop((reserved, second));
        assert!(!transport.occupied.load(Ordering::Acquire));
    }

    #[test]
    fn placement_pressure_expires_without_revoking_readiness_or_capacity() {
        let transport = transport();
        let now = Instant::now();
        let hello = serde_json::json!({
            "slots":4, "load_x100":1200, "memory_available_mib":2048,
            "memory_psi_permille":125, "io_psi_permille":30,
        });
        let first = transport.advertise_at_for_test(&hello, now);
        let PlacementReadiness::Ready(generation) = transport.placement_readiness(None) else {
            panic!("the authenticated connection should be ready");
        };
        let expires = now + rabs_protocol::worker_standby::LOAD_MAX_AGE;
        let pressure = transport.placement_load(generation, now).unwrap();
        assert_eq!(pressure.memory_available_bytes, Some(2048 << 20));
        assert_eq!(pressure.memory_psi_permille, Some(125));
        assert_eq!(pressure.io_psi_permille, Some(30));
        assert!(transport.placement_load(generation, expires).is_some());
        assert!(
            transport
                .placement_load(generation, expires + Duration::from_nanos(1))
                .is_none()
        );
        assert!(
            transport
                .placement_load(generation, now - Duration::from_nanos(1))
                .is_none()
        );
        let reserved = transport.try_reserve_for(None, Some(generation)).unwrap();
        drop(reserved);
        let replacement = transport.advertise_at_for_test(&hello, now);
        assert!(transport.placement_load(generation, now).is_none());
        drop((first, replacement));
        assert_eq!(
            transport.placement_readiness(None),
            PlacementReadiness::Unknown
        );
        assert!(transport.placement_load(generation, now).is_none());
    }

    #[test]
    fn changed_memory_headroom_is_rechecked_before_reservation_and_does_not_leak_capacity() {
        let transport = transport();
        let roomy = serde_json::json!({"slots":4, "memory_available_mib":1024});
        let first = transport.advertise_for_test(&roomy);
        let PlacementReadiness::Ready(generation) = transport.placement_readiness(None) else {
            panic!("boundary headroom should admit the current envelope");
        };
        let constrained = serde_json::json!({"slots":4, "memory_available_mib":1023});
        let replacement = transport.advertise_for_test(&constrained);
        assert_eq!(
            transport
                .try_reserve_for(None, Some(generation))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(!transport.occupied.load(Ordering::Acquire));
        assert_eq!(
            transport.placement_readiness(None),
            PlacementReadiness::Incompatible
        );
        // Even when headroom makes a worker ineligible for placement, its fresh
        // PSI stall signal must remain visible to speculation brownout.
        let severely_pressured = serde_json::json!({
            "slots": 4,
            "memory_available_mib": 512,
            "memory_psi_permille": 950,
            "io_psi_permille": 100,
        });
        let pressured_guard = transport.advertise_for_test(&severely_pressured);
        assert_eq!(
            transport.placement_readiness(None),
            PlacementReadiness::Incompatible
        );
        assert_eq!(transport.standby_stall_permille(Instant::now()), Some(950));
        drop((first, replacement, pressured_guard));
        let recovered = transport.advertise_for_test(&roomy);
        let reservation = transport.try_reserve_for(None, None).unwrap();
        assert!(reservation.request_id.is_none());
        assert!(reservation.admission.is_none());
        drop((reservation, recovered));
        assert!(!transport.occupied.load(Ordering::Acquire));
    }

    #[test]
    fn locality_contention_never_waits_or_grants_input_or_worker_authority() {
        let transport = transport();
        let now = Instant::now();
        let hello = serde_json::json!({
            "boot_generation":1,"incarnation":"00000000000000000000000000000001"
        });
        let advertisement = transport.advertise_for_test(&hello);
        let PlacementReadiness::Ready(generation) = transport.placement_readiness(None) else {
            panic!("missing authenticated readiness");
        };
        let process = locality::WorkerProcess::from_hello(&hello).unwrap();
        let output = locality::ProducedObject {
            object: rabs_key::typed_digest::compute("rabs.object.sha256.v1", b"retained output"),
            bytes: 37,
        };
        let demand = locality::SourceDemand::new([&output.object]);
        let reservation = transport.try_reserve().unwrap();
        {
            let _busy = transport.source_locality.lock().unwrap();
            reservation.remember_produced_outputs(process, std::slice::from_ref(&output), now);
            assert_eq!(
                transport.placement_source_bytes(generation, &demand, now),
                0
            );
        }
        assert_eq!(
            transport.placement_source_bytes(generation, &demand, now),
            0
        );
        reservation.remember_produced_outputs(process, &[output], now);
        assert_eq!(
            transport.placement_source_bytes(generation, &demand, now),
            37
        );
        assert_eq!(
            transport.try_reserve().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(reservation.request_id.is_none());
        assert!(reservation.admission.is_none());
        assert!(!reservation.dispatch_attempted);
        drop((reservation, advertisement));
        assert_eq!(
            transport.placement_source_bytes(generation, &demand, now),
            0
        );
        assert!(transport.try_reserve().is_ok());
    }

    #[test]
    fn ready_hint_does_not_override_cooldown_occupancy_or_shutdown() {
        let transport = transport();
        let advertisement = transport.advertise_for_test(&serde_json::json!({}));
        let PlacementReadiness::Ready(generation) = transport.placement_readiness(None) else {
            panic!("test connection should be ready");
        };
        transport
            .cooldown
            .lock()
            .unwrap()
            .interrupted(Instant::now());
        assert_eq!(
            transport
                .try_reserve_for(None, Some(generation))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(!transport.occupied.load(Ordering::Acquire));
        transport.cooldown.lock().unwrap().completed();
        let owner = transport.try_reserve_for(None, Some(generation)).unwrap();
        assert_eq!(
            transport
                .try_reserve_for(None, Some(generation))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        transport.shutdown().unwrap();
        assert_eq!(
            transport.placement_readiness(None),
            PlacementReadiness::Unknown
        );
        drop(owner);
        assert_eq!(
            transport
                .try_reserve_for(None, Some(generation))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!transport.occupied.load(Ordering::Acquire));
        drop(advertisement);
    }

    #[test]
    fn failed_listener_setup_does_not_permanently_close_future_readiness() {
        let state = crate::test_util::private_tempdir();
        let transport = Arc::new(
            RemoteDependencyTransport::new(
                "127.0.0.1:9123".parse().unwrap(),
                "worker".into(),
                [1; 32],
                state.path().to_path_buf(),
                TlsFiles {
                    ca: state.path().join("missing-ca.pem"),
                    certificate: state.path().join("missing-server.pem"),
                    private_key: state.path().join("missing-server.key"),
                },
            )
            .unwrap(),
        );
        assert!(transport.start_listener(None).is_err());
        assert!(transport.listener.lock().unwrap().is_none());
        assert!(!transport.stopped.load(Ordering::Acquire));
        // The normal successful-start owner must remain able to publish.
        // This deliberately tests startup custody, not a simulated TLS match.
        let advertisement = transport.advertise_for_test(&serde_json::json!({}));
        assert!(matches!(
            transport.placement_readiness(None),
            PlacementReadiness::Ready(_)
        ));
        drop(advertisement);
        transport.shutdown().unwrap();
        assert!(transport.readiness.snapshot().is_none());
    }

    #[test]
    fn workspace_preflight_accepts_exact_retained_upload_without_losing_existing_versions() {
        use rabs_sandbox::snapshot_capture::capture_sealed_source;
        use rabs_sandbox::toolchain_dataset::{ToolchainLimits, capture_toolchain};
        use rabs_sandbox::toolchain_transfer::TOOLCHAIN_TRANSFER_VERSION;
        use serde_json::json;

        let state = crate::test_util::private_tempdir();
        let source = state.path().join("source");
        std::fs::create_dir_all(source.join("src")).unwrap();
        std::fs::create_dir(source.join("empty")).unwrap();
        std::fs::write(source.join("src/lib.rs"), b"pub fn unit() {}\n").unwrap();
        let snapshot = Arc::new(
            capture_sealed_source(&[("workspace".into(), source)], false, 1, 4096).unwrap(),
        );
        let upload = SourceUpload::from_snapshot(snapshot, "workspace", &["src/lib.rs".into()])
            .unwrap()
            .with_dependency_artifacts(Vec::new())
            .unwrap();
        let compiler = state.path().join("compiler");
        std::fs::create_dir_all(compiler.join("bin")).unwrap();
        // Dataset bytes only: this regression does not execute rustc or TLS.
        std::fs::write(compiler.join("bin/rustc"), b"fixture retained compiler").unwrap();
        let prepared = capture_toolchain(
            &compiler,
            &state.path().join("retained-toolchain"),
            None,
            &ToolchainLimits::default(),
            || false,
        )
        .unwrap();
        let mut request = json!({
            "kind":"canonical-exec", "request_id":7,
            "program":"/__rabs/toolchain/bin/rustc", "args":["src/lib.rs"],
            "source_manifest":upload.wire_manifest(),
            "toolchain_transfer":TOOLCHAIN_TRANSFER_VERSION,
            "toolchain_identity":crate::coord::worker_delivery::toolchain_identity_value(prepared.identity()),
            "artifacts":{"unit":"workspace-unit", "files":["libunit.rmeta","unit.d"]},
            "dependency_context":{
                "version":CANONICAL_WORKSPACE_CONTEXT_VERSION,
                "execution_mode":"metadata", "source_root":"/__rabs/workspace",
                "source_directories":["empty","src"],
                "generated_root":null, "generated_directories":[],
                "compiler":"/__rabs/toolchain/bin/rustc"
            }
        });
        let upload = upload.with_toolchain(prepared, &request).unwrap();
        let destination = state.path().join("delivery-not-created-by-preflight");
        for version in [
            DEPENDENCY_CONTEXT_VERSION,
            CANONICAL_DEPENDENCY_CONTEXT_VERSION,
            CANONICAL_WORKSPACE_CONTEXT_VERSION,
        ] {
            request["dependency_context"]["version"] = json!(version);
            assert!(
                preflight(&request, &upload, &destination).is_ok(),
                "{version}"
            );
        }
        request["dependency_context"]["version"] = json!("canonical-workspace-exec-future");
        assert!(preflight(&request, &upload, &destination).is_err());
        request["dependency_context"]["version"] = json!(CANONICAL_WORKSPACE_CONTEXT_VERSION);
        request["dependency_context"]["source_directories"] = json!(["src"]);
        assert!(preflight(&request, &upload, &destination).is_err());
        request["dependency_context"]["source_directories"] = json!(["empty", "src"]);
        request["program"] = json!("/__rabs/toolchain/bin/other");
        assert!(preflight(&request, &upload, &destination).is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn a_reserved_worker_cannot_accept_another_offer_and_can_move_to_its_lane() {
        let transport = transport();
        let reservation = transport.try_reserve().unwrap();
        assert_eq!(
            transport.try_reserve().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let (release, wait) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            drop(reservation);
        });
        assert_eq!(
            transport.try_reserve().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        release.send(()).unwrap();
        thread.join().unwrap();
        drop(transport.try_reserve().unwrap());
        assert!(transport.try_reserve().is_ok());
    }

    #[test]
    fn shutdown_seals_new_reservations_and_unstarted_admission() {
        let transport = transport();
        let mut reserved = transport.try_reserve().unwrap();
        transport.shutdown().unwrap();
        transport.shutdown().unwrap();
        assert_eq!(
            reserved.allocate_request_id().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert!(reserved.admission.is_none());
        assert!(transport.admission.lock().unwrap().is_none());
        drop(reserved);
        assert_eq!(
            transport.try_reserve().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            transport.start_listener(None).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn abandoned_allocations_reuse_admission_and_exclude_competing_owners_between_calls() {
        let state = tempfile::tempdir().unwrap();
        let transport = transport_at(state.path());
        let independent = transport_at(state.path());
        let mut reservation = transport.try_reserve().unwrap();
        assert!(transport.admission.lock().unwrap().is_none());
        assert!(!state.path().join("worker-admission").exists());
        let first = reservation.allocate_request_id().unwrap();
        assert!(first > 0);
        let admission = reservation.admission.as_ref().unwrap();
        let owner = Arc::downgrade(admission);
        let authority = admission.authority_for_test();
        assert_eq!(
            reservation.allocate_request_id().unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut competing = independent.try_reserve().unwrap();
        assert!(competing.allocate_request_id().is_err());
        drop(competing);
        drop(reservation);

        let mut last = first;
        for _ in 0..3 {
            let mut competing = independent.try_reserve().unwrap();
            assert!(
                competing.allocate_request_id().is_err(),
                "idle transports retain their exclusive durable store ownership"
            );
            drop(competing);
            let mut next = transport.try_reserve().unwrap();
            let allocated = next.allocate_request_id().unwrap();
            assert!(
                allocated > last,
                "abandoned preparation burns its request ID"
            );
            last = allocated;
            let reused = next.admission.as_ref().unwrap();
            assert!(Arc::ptr_eq(&owner.upgrade().unwrap(), reused));
            assert_eq!(reused.authority_for_test(), authority);
        }

        transport.shutdown().unwrap();
        assert!(owner.upgrade().is_none());
        let mut reopened = independent.try_reserve().unwrap();
        assert!(reopened.allocate_request_id().unwrap() > last);
        assert_eq!(
            reopened
                .admission
                .as_ref()
                .unwrap()
                .authority_for_test()
                .term,
            authority.term + 1,
            "only a new transport lifetime acquires another boot authority"
        );
    }

    #[test]
    fn retained_admission_isolated_by_worker_name_and_released_on_transport_drop() {
        let state = tempfile::tempdir().unwrap();
        let transport = transport_at(state.path());
        let other = transport_for(state.path(), "other-worker", [2; 32]);
        let changed_pin = transport_for(state.path(), "worker", [2; 32]);
        let mut first = transport.try_reserve().unwrap();
        let first_id = first.allocate_request_id().unwrap();
        let mut second = other.try_reserve().unwrap();
        let second_id = second.allocate_request_id().unwrap();
        assert!(second_id > 0);
        drop((first, second));

        let mut competing = changed_pin.try_reserve().unwrap();
        assert!(
            competing.allocate_request_id().is_err(),
            "changing the pin cannot bypass another live owner for this name"
        );
        drop(competing);
        let mut second = other.try_reserve().unwrap();
        assert!(second.allocate_request_id().unwrap() > second_id);
        drop(second);
        drop(transport);

        let replacement = transport_at(state.path());
        let mut reserved = replacement.try_reserve().unwrap();
        assert!(reserved.allocate_request_id().unwrap() > first_id);
    }

    #[test]
    fn shutdown_retains_preparing_reservations_until_their_last_owner_releases() {
        let state = tempfile::tempdir().unwrap();
        let transport = transport_at(state.path());
        let independent = transport_at(state.path());
        let mut reserved = transport.try_reserve().unwrap();
        let first = reserved.allocate_request_id().unwrap();
        let owner = Arc::downgrade(reserved.admission.as_ref().unwrap());
        transport.shutdown().unwrap();
        transport.shutdown().unwrap();
        assert!(transport.admission.lock().unwrap().is_none());
        assert!(owner.upgrade().is_some());
        assert_eq!(
            reserved.allocate_request_id().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        let mut competing = independent.try_reserve().unwrap();
        assert!(competing.allocate_request_id().is_err());
        drop(reserved);
        assert!(owner.upgrade().is_none());
        assert!(competing.allocate_request_id().unwrap() > first);
        assert_eq!(
            transport.try_reserve().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[cfg(unix)]
    #[test]
    fn execution_keeps_capacity_until_drop_and_cannot_repeat_a_reserved_dispatch() {
        use rabs_sandbox::snapshot_capture::capture_sealed_source;
        use serde_json::json;

        let state = tempfile::tempdir().unwrap();
        let transport = transport_at(state.path());
        let mut reservation = transport.try_reserve().unwrap();
        let allocated = reservation.allocate_request_id().unwrap();
        let source = tempfile::tempdir().unwrap();
        std::fs::write(
            source.path().join("lib.rs"),
            b"pub fn answer() -> u8 { 42 }",
        )
        .unwrap();
        let snapshot = capture_sealed_source(
            &[("workspace".into(), source.path().to_path_buf())],
            false,
            1,
            1024,
        )
        .unwrap();
        let upload =
            SourceUpload::from_snapshot(Arc::new(snapshot), "workspace", &["lib.rs".into()])
                .unwrap();
        let destination = state.path().join("must-not-be-created");
        let error = reservation
            .execute(
                &json!({"request_id":allocated.checked_add(1).unwrap()}),
                &upload,
                &destination,
                OperationCancellation::new(),
                |_| panic!("mismatched request must not admit a live worker"),
            )
            .unwrap_err();
        assert!(!error.execution_may_have_run);
        assert!(!error.transport_interrupted);
        assert!(error.detail.contains("durable reserved worker ID"));
        assert!(!destination.exists());
        assert_eq!(
            transport.try_reserve().unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "delivery must retain capacity until the caller releases its session"
        );
        let repeated = reservation
            .execute(
                &json!({"request_id":allocated}),
                &upload,
                &destination,
                OperationCancellation::new(),
                |_| panic!("a repeated reservation must never admit another worker"),
            )
            .unwrap_err();
        assert!(repeated.execution_may_have_run);
        assert!(!repeated.transport_interrupted);
        assert!(repeated.detail.contains("cannot dispatch twice"));
        assert!(!destination.exists());
        assert_eq!(
            reservation.allocate_request_id().unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(reservation);
        let mut next = transport.try_reserve().unwrap();
        assert!(next.allocate_request_id().unwrap() > allocated);
    }

    #[test]
    fn configuration_requires_reachable_fixed_port_and_explicit_identity() {
        let configured = transport();
        for case in 0..5 {
            let mut address = configured.address;
            let mut worker = configured.worker.clone();
            let mut pin = configured.pin;
            let mut state = configured.state.clone();
            let mut tls = configured.tls.clone();
            match case {
                0 => address.set_port(0),
                1 => worker.push('\n'),
                2 => pin = [0; 32],
                3 => state = PathBuf::from("/private/../state"),
                _ => tls.private_key = PathBuf::from("relative.key"),
            }
            assert!(
                RemoteDependencyTransport::new(address, worker, pin, state, tls).is_err(),
                "case {case}"
            );
        }
    }

    fn disconnected(execution_may_have_run: bool) -> Result<Delivery, DeliveryFailure> {
        let mut failure = failure(
            Path::new("/private/retained-result"),
            worker_transport_error(io::Error::new(
                io::ErrorKind::TimedOut,
                "fixture socket deadline",
            )),
        );
        failure.execution_may_have_run = execution_may_have_run;
        Err(failure)
    }

    fn delivered(confirmed: bool, interrupted: bool) -> Result<Delivery, DeliveryFailure> {
        // Transport outcome fixture only, not claimed TLS/compiler execution.
        Ok(Delivery {
            directory: PathBuf::from("/private/retained-result"),
            receipt: serde_json::json!({"exit_code": 1, "publication_authorized": false}),
            acknowledgments_confirmed: confirmed,
            acknowledgment_error: (!confirmed).then(|| "fixture ACK failure".into()),
            acknowledgment_interrupted: interrupted,
        })
    }

    #[test]
    fn connectivity_failure_excludes_only_that_worker_without_allocating_work() {
        let failed = transport();
        let healthy = transport();
        let now = Instant::now();
        let owner = failed.try_reserve_at(now).unwrap();
        let outcome = disconnected(false);
        failed.observe_delivery(&outcome, false, now);
        drop(owner);
        for _ in 0..128 {
            let error = failed.try_reserve_at(now).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            assert!(error.to_string().contains("cooling down"));
            assert!(!failed.occupied.load(Ordering::Acquire));
        }
        let owner = healthy.try_reserve_at(now).unwrap();
        assert!(owner.request_id.is_none());
        assert!(owner.admission.is_none());
        assert!(!owner.dispatch_attempted);
        assert_eq!(
            failed.cooldown.lock().unwrap().delay,
            FIRST_CONNECTION_COOLDOWN,
        );
        let error = outcome.unwrap_err();
        assert!(!error.execution_may_have_run);
        assert!(error.transport_interrupted);
        assert_eq!(error.directory, Path::new("/private/retained-result"));
    }

    #[test]
    fn cooldown_is_bounded_exponential_and_polling_does_not_renew_it() {
        let mut state = ConnectionCooldown::default();
        let start = Instant::now();
        assert_eq!(state.remaining(start), None);
        let mut now = start;
        for seconds in [5, 10, 20, 40, 60, 60, 60] {
            state.interrupted(now);
            let delay = Duration::from_secs(seconds);
            assert_eq!(state.remaining(now), Some(delay));
            for _ in 0..128 {
                assert_eq!(state.remaining(now + delay / 2), Some(delay / 2));
            }
            assert_eq!(state.remaining(now + delay), None);
            assert_eq!(state.remaining(start), Some(delay));
            now += delay;
        }
        for _ in 0..1000 {
            state.interrupted(now);
            assert_eq!(state.remaining(now), Some(MAX_CONNECTION_COOLDOWN));
        }
        state.completed();
        state.interrupted(now);
        assert_eq!(state.remaining(now), Some(FIRST_CONNECTION_COOLDOWN));
    }

    #[test]
    fn queue_cooldown_deadline_is_absolute_and_grants_no_reservation() {
        let transport = transport();
        let now = Instant::now();
        assert_eq!(transport.cooldown_deadline_at(now).unwrap(), None);
        transport.observe_delivery(&disconnected(false), false, now);
        let deadline = now + FIRST_CONNECTION_COOLDOWN;
        for elapsed in [
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(4),
        ] {
            assert_eq!(
                transport.cooldown_deadline_at(now + elapsed).unwrap(),
                Some(deadline)
            );
            assert!(!transport.occupied.load(Ordering::Acquire));
        }
        assert_eq!(transport.cooldown_deadline_at(deadline).unwrap(), None);
        let owner = transport.try_reserve_at(deadline).unwrap();
        assert!(owner.request_id.is_none());
        assert!(owner.admission.is_none());
        assert!(!owner.dispatch_attempted);
        assert_eq!(
            transport.cooldown.lock().unwrap().delay,
            FIRST_CONNECTION_COOLDOWN
        );
    }

    #[test]
    fn queue_cooldown_snapshot_waits_for_current_writer_and_reports_poison() {
        let transport = transport();
        let now = Instant::now();
        let mut state = transport.cooldown.lock().unwrap();
        let reader = Arc::clone(&transport);
        let (started, start) = std::sync::mpsc::sync_channel(1);
        let observer = std::thread::spawn(move || {
            started.send(()).unwrap();
            reader.cooldown_deadline_at(now)
        });
        start.recv_timeout(Duration::from_secs(5)).unwrap();
        state.interrupted(now);
        drop(state);
        assert_eq!(
            observer.join().unwrap().unwrap(),
            Some(now + FIRST_CONNECTION_COOLDOWN),
        );
        assert!(!transport.occupied.load(Ordering::Acquire));

        let writer = Arc::clone(&transport);
        assert!(
            std::thread::spawn(move || {
                let _state = writer.cooldown.lock().unwrap();
                panic!("poison only the local connectivity hint");
            })
            .join()
            .is_err()
        );
        assert_eq!(
            transport.cooldown_deadline_at(now).unwrap_err().kind(),
            io::ErrorKind::Other,
        );
        assert!(!transport.occupied.load(Ordering::Acquire));
    }

    #[test]
    fn cooldown_expiring_after_refused_probe_keeps_its_immediate_queue_wake() {
        let transport = transport();
        let failed_at = Instant::now();
        transport.observe_delivery(&disconnected(false), false, failed_at);
        let expires = failed_at + FIRST_CONNECTION_COOLDOWN;
        let observed = expires - Duration::from_nanos(1);
        assert_eq!(
            transport.try_reserve_at(observed).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
        );
        // Advance the injected observation past expiry before calculating the
        // queue wait. A fresh snapshot has no future deadline; retaining the
        // failed probe's observation preserves the already-due immediate wake.
        assert_eq!(transport.cooldown_deadline_at(expires).unwrap(), None);
        assert_eq!(
            transport.cooldown_deadline_at(observed).unwrap(),
            Some(expires),
        );
        let owner = transport.try_reserve_at(expires).unwrap();
        // Once a real owner has occupied the worker, the next probe waits for
        // its notifying release rather than spinning on an old expiry.
        assert_eq!(transport.cooldown_deadline_at(expires).unwrap(), None);
        assert_eq!(
            transport.try_reserve_at(expires).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
        );
        drop(owner);
        assert!(transport.try_reserve_at(expires).is_ok());
    }

    #[test]
    fn cooldown_expiry_allows_only_one_concurrent_probe_without_resetting_history() {
        let transport = transport();
        let now = Instant::now();
        transport.observe_delivery(&disconnected(false), false, now);
        let retry_at = now + FIRST_CONNECTION_COOLDOWN;
        assert!(
            transport
                .try_reserve_at(retry_at - Duration::from_nanos(1))
                .is_err(),
        );
        let all_reserved = Arc::new(std::sync::Barrier::new(16));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let transport = Arc::clone(&transport);
            let all_reserved = Arc::clone(&all_reserved);
            threads.push(std::thread::spawn(move || {
                let owner = transport.try_reserve_at(retry_at);
                let admitted = owner.is_ok();
                if let Err(error) = &owner {
                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                }
                // Hold the sole successful guard until all contenders tried.
                all_reserved.wait();
                drop(owner);
                admitted
            }));
        }
        let winners = threads
            .into_iter()
            .map(|thread| usize::from(thread.join().unwrap()))
            .sum::<usize>();
        assert_eq!(winners, 1);
        assert!(!transport.occupied.load(Ordering::Acquire));
        // An offer that is abandoned before execution proves no recovery.
        drop(transport.try_reserve_at(retry_at).unwrap());
        transport.observe_delivery(&disconnected(false), false, retry_at);
        assert_eq!(
            transport.cooldown.lock().unwrap().remaining(retry_at),
            Some(FIRST_CONNECTION_COOLDOWN * 2),
        );
    }

    #[test]
    fn local_errors_and_caller_cancellation_neither_penalize_nor_rehabilitate() {
        let transport = transport();
        let now = Instant::now();
        transport.observe_delivery(&disconnected(false), false, now);
        let retry_at = now + FIRST_CONNECTION_COOLDOWN;
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::Other,
        ] {
            // Identical ErrorKinds/messages from a filesystem or policy seam
            // have no typed transport provenance and cannot cool a worker.
            let outcome = Err(failure(
                Path::new("/private/retained-result"),
                io::Error::new(kind, "socket timeout: misleading nontransport text"),
            ));
            transport.observe_delivery(&outcome, false, retry_at);
        }
        transport.observe_delivery(&disconnected(true), true, retry_at);
        transport.observe_delivery(&delivered(false, true), true, retry_at);
        transport.observe_delivery(&delivered(false, false), false, retry_at);
        let state = transport.cooldown.lock().unwrap();
        assert_eq!(state.failed_at, Some(now));
        assert_eq!(state.delay, FIRST_CONNECTION_COOLDOWN);
        drop(state);
        assert!(transport.try_reserve_at(retry_at).is_ok());
    }

    #[test]
    fn a_verified_exchange_resets_connectivity_even_for_a_failed_compilation() {
        let transport = transport();
        let now = Instant::now();
        transport.observe_delivery(&disconnected(false), false, now);
        let owner = transport
            .try_reserve_at(now + FIRST_CONNECTION_COOLDOWN)
            .unwrap();
        let complete = delivered(true, false);
        transport.observe_delivery(&complete, false, now + FIRST_CONNECTION_COOLDOWN);
        assert!(transport.cooldown.lock().unwrap().failed_at.is_none());
        assert!(
            transport
                .try_reserve_at(now + FIRST_CONNECTION_COOLDOWN)
                .is_err()
        );
        drop(owner);
        assert!(
            transport
                .try_reserve_at(now + FIRST_CONNECTION_COOLDOWN)
                .is_ok()
        );
        assert_eq!(complete.as_ref().unwrap().receipt["exit_code"], 1);
        assert_eq!(
            complete.as_ref().unwrap().receipt["publication_authorized"],
            false,
        );
        transport.observe_delivery(&disconnected(false), false, now + FIRST_CONNECTION_COOLDOWN);
        assert_eq!(
            transport.cooldown.lock().unwrap().delay,
            FIRST_CONNECTION_COOLDOWN,
        );
    }

    #[test]
    fn lost_ack_cools_placement_without_discarding_verified_delivery() {
        let transport = transport();
        let now = Instant::now();
        let complete = delivered(false, true);
        transport.observe_delivery(&complete, false, now);
        assert!(transport.try_reserve_at(now).is_err());
        let delivery = complete.unwrap();
        assert!(!delivery.acknowledgments_confirmed);
        assert!(delivery.acknowledgment_interrupted);
        assert_eq!(delivery.directory, Path::new("/private/retained-result"));
        assert_eq!(
            delivery.acknowledgment_error.as_deref(),
            Some("fixture ACK failure"),
        );
    }

    #[test]
    fn uncertain_execution_remains_uncertain_after_cooldown_expires() {
        let transport = transport();
        let now = Instant::now();
        let outcome = disconnected(true);
        transport.observe_delivery(&outcome, false, now);
        assert!(transport.try_reserve_at(now).is_err());
        drop(
            transport
                .try_reserve_at(now + MAX_CONNECTION_COOLDOWN)
                .unwrap(),
        );
        // Availability is not drain proof, actor reconciliation or permission
        // to retry this same request. The original result is unchanged.
        let failure = outcome.unwrap_err();
        assert!(failure.execution_may_have_run);
        assert!(failure.transport_interrupted);
        assert_eq!(failure.detail, "fixture socket deadline");
    }

    #[test]
    fn contended_connectivity_state_never_strands_worker_capacity() {
        let transport = transport();
        let now = Instant::now();
        let state = transport.cooldown.lock().unwrap();
        assert_eq!(
            transport.try_reserve_at(now).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
        );
        assert!(!transport.occupied.load(Ordering::Acquire));
        drop(state);
        assert!(transport.try_reserve_at(now).is_ok());
    }

    #[test]
    fn cancellation_preempts_a_pending_connection_future() {
        let cancellation = OperationCancellation::new();
        cancellation.cancel();
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        let error = rabs_asupersync::daemon_runtime::block_on_top_level(&runtime, async {
            until_cancelled(&cancellation, std::future::pending::<io::Result<()>>()).await
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(!transport_interrupted(&error));
    }
}
