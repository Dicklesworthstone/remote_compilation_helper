//! Live remote execution of closed metadata and Rust-archive dependency actions.
//!
//! A reserved worker slot is not an execution lease. The authenticated transport
//! supplies the actual worker offer before any inputs or execution are sent;
//! only that offer can admit this action into the existing coordinator. Complete
//! verified output stays private through capture/publication and a second,
//! manifest-specific wrapper acknowledgment. A transport-loss result never
//! declares an unobserved remote compiler drained.

use super::canonical::{CanonicalPaths, CommittedWorkspaceInputs};
use super::{
    CanonicalActionResultManifest, CapturedLocalResult, CompletionOutcome, CompletionReport,
    CoordLive, DependencyActionPlan, ExecutionAttempt, InstallResult, LiveDecision,
    LiveDependencyKey, LiveDependencyLane, LiveDependencyRequest, MAX_TRANSCRIPT_BYTES,
    MetadataReadyCallback, Path, PathBuf, ServeError, ServeOutcome, ToolchainGuard, TypedDigest,
    WorkerSessionOffer, canonicalize_compiler_transcript, committed_output, install_fault,
    metadata_replay_prefix_len, now_micros, output_after_metadata, read_stable,
    render_compiler_transcript, verify_metadata_head,
};
use crate::coord::live::RequestOwnedInstallError;
use crate::coord::remote_dependency_transport::locality::{
    SourceDemand, WorkerProcess, captured_outputs,
};
use crate::coord::remote_dependency_transport::{
    PlacementReadiness, RemoteDependencyReservation, RemoteDependencyTransport,
};
use crate::coord::secure_worker_delivery::{OperationCancellation, StandbyLoad, parse_worker_pin};
use crate::coord::source_delivery::SourceUpload;
use crate::coord::worker_delivery::{Delivery, SealedResult, toolchain_identity_value};
use crate::edge::live_facts::{GENERATED_ROOT, PACKAGE_ROOT, native_snapshot_root};
use rabs_key::live_dependency::remote::{
    RemoteDependencyOutputClass, remote_dependency_isolation_policy, remote_dependency_key,
    remote_dependency_output_class, remote_dependency_shape, remote_empty_loader_directories,
};
use rabs_key::live_dependency::workspace_cache::{
    ClosedWorkspaceLibraryClass, closed_workspace_library_descriptor_class,
    remote_closed_workspace_library_isolation_policy, remote_closed_workspace_library_key,
    remote_closed_workspace_library_shape, validate_closed_workspace_library_plan,
};
use rabs_key::live_dependency::workspace_dependency_cache::{
    CommittedDependencyPolicy, committed_dependency_descriptor_policy,
    remote_committed_dependency_isolation_policy, remote_committed_dependency_key,
    remote_committed_dependency_shape, uses_committed_dependency_namespace,
    validate_committed_workspace_metadata_plan,
    validate_generated_terminal_workspace_metadata_plan, validate_mixed_workspace_library_plan,
    validate_terminal_workspace_metadata_plan,
};
#[cfg(test)]
use rabs_key::live_dependency::workspace_dependency_cache::{
    remote_committed_workspace_metadata_key, remote_committed_workspace_rlib_key,
    remote_mixed_workspace_library_key,
};
use rabs_key::live_dependency::{
    DependencyDirectoryFact, DependencySourceKind, ToolchainFacts, native_input_directories,
    remote_workspace_execution_isolation_policy, remote_workspace_execution_key,
    remote_workspace_execution_shape, workspace_input_directories,
};
use rabs_protocol::generation::{AttemptAuthority, WorkerBootGeneration, WorkerIncarnationId};
use rabs_protocol::input_evidence::ActionInputManifest;
use rabs_protocol::pressure::{AdminIntent, Freshness, WorkerPressureSnapshot};
use rabs_protocol::resource_envelope::ResourceEnvelope;
use rabs_protocol::result_identity::DigestAlgorithm;
use rabs_protocol::result_identity::OutputRole;
use rabs_protocol::wire_time::PeerId;
use rabs_sandbox::dependency_context::{
    CANONICAL_DEPENDENCY_CONTEXT_VERSION, DEPENDENCY_CONTEXT_VERSION, DependencyArtifactRoot,
    DependencyExecContext, DependencyExecutionHost, DependencyExecutionMode, DependencyNativeRoot,
};
use rabs_sandbox::loader_directories::{LoaderDirectoryWitness, observe_loader_directories};
use rabs_sandbox::runtime_cohort::observe_runtime_cohort;
use rabs_sandbox::toolchain_cache::RetainedToolchain as SharedToolchain;
#[cfg(test)]
use rabs_sandbox::toolchain_dataset::capture_toolchain;
use rabs_sandbox::toolchain_dataset::{
    PreparedToolchain, ToolchainIdentity, ToolchainLimits, capture_toolchain_with_cloner,
};
use rabs_sandbox::toolchain_transfer::TOOLCHAIN_TRANSFER_VERSION;
use rabs_scheduler::break_even::{
    BreakEvenDecision, BreakEvenInputs, BreakEvenReceipt, evaluate_break_even,
};
use rabs_scheduler::critical_path::{ActionEstimate, CacheStatus};
use rabs_scheduler::hard_exclusions::{ExclusionContext, HardExclusion, check_hard_exclusions};
use rabs_scheduler::health_policy::{
    ActionDemands, AdmissionDecision, CandidateReceipt, evaluate_candidate,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

mod failover;
mod recovery;
mod shared;
mod toolchains;

pub use shared::{PendingSharedRemote, SharedRemoteExecutions, SharedRemoteSubscription};

const CONFIG_KEYS: [&str; 3] = [
    "RABS_DEPENDENCY_WORKER_LISTEN",
    "RABS_DEPENDENCY_WORKER_ID",
    "RABS_DEPENDENCY_WORKER_SPKI_SHA256",
];
const POOL_CONFIG_KEY: &str = "RABS_DEPENDENCY_WORKERS_JSON";
const MAX_WORKER_CONFIG_BYTES: usize = 128 * 1024;
/// One explicitly pinned worker per slot; the edge execution lane uses this bound.
pub const MAX_DEPENDENCY_WORKERS: usize = 32;
/// Includes unacknowledged offers, queued actions and running producers. A
/// queued offer no longer owns a worker, so it needs its own service bound.
const MAX_PENDING_ACTIONS: usize = 256;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn invalid(reason: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason.to_string())
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerEndpoint {
    listen: SocketAddr,
    worker_id: String,
    worker_spki_sha256: String,
}

impl WorkerEndpoint {
    fn value(&self) -> Value {
        json!({
            "listen":self.listen.to_string(), "worker_id":self.worker_id,
            "worker_spki_sha256":self.worker_spki_sha256,
        })
    }
}

#[derive(Debug)]
struct WorkerConfiguration {
    endpoints: Vec<WorkerEndpoint>,
    pool: bool,
}

impl WorkerConfiguration {
    /// Parse without reading process state so all configuration refusal paths
    /// can be exercised without mutating the concurrent daemon's environment.
    fn parse(pool: Option<&str>, legacy: [Option<&str>; 3]) -> io::Result<Option<Self>> {
        let (endpoints, pool) = if let Some(value) = pool {
            if legacy.iter().any(Option::is_some) {
                return Err(invalid(
                    "dependency worker pool cannot be mixed with singleton settings",
                ));
            }
            if value.len() > MAX_WORKER_CONFIG_BYTES {
                return Err(invalid(
                    "dependency worker pool exceeds the configuration byte limit",
                ));
            }
            let endpoints: Vec<WorkerEndpoint> = serde_json::from_str(value)
                .map_err(|error| invalid(format!("invalid dependency worker pool: {error}")))?;
            (endpoints, true)
        } else {
            if legacy.iter().all(Option::is_none) {
                return Ok(None);
            }
            let required = |index: usize| {
                legacy[index]
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| invalid(format!("missing {}", CONFIG_KEYS[index])))
            };
            (
                vec![WorkerEndpoint {
                    listen: required(0)?.parse().map_err(|error| {
                        invalid(format!("invalid dependency worker listener: {error}"))
                    })?,
                    worker_id: required(1)?.to_owned(),
                    worker_spki_sha256: required(2)?.to_owned(),
                }],
                false,
            )
        };
        if endpoints.is_empty() || endpoints.len() > MAX_DEPENDENCY_WORKERS {
            return Err(invalid(format!(
                "dependency worker pool requires 1..={MAX_DEPENDENCY_WORKERS} workers"
            )));
        }
        let mut addresses = HashSet::new();
        let mut names = HashSet::new();
        let mut pins = HashSet::new();
        for endpoint in &endpoints {
            if endpoint.listen.port() == 0 {
                return Err(invalid(
                    "remote dependency listener requires a fixed nonzero port",
                ));
            }
            if endpoint.worker_id.is_empty()
                || endpoint.worker_id.len() > 1024
                || endpoint.worker_id.chars().any(char::is_control)
            {
                return Err(invalid("remote dependency worker name is empty or invalid"));
            }
            let pin = parse_worker_pin(&endpoint.worker_spki_sha256)?;
            if !addresses.insert(endpoint.listen) {
                return Err(invalid("duplicate dependency worker listener"));
            }
            if !names.insert(endpoint.worker_id.as_str()) {
                return Err(invalid("duplicate dependency worker identity"));
            }
            if !pins.insert(pin) {
                return Err(invalid("duplicate dependency worker SPKI pin"));
            }
        }
        Ok(Some(Self { endpoints, pool }))
    }

    fn value(&self) -> Value {
        let mut configuration = if self.pool {
            json!({"workers":self.endpoints.iter().map(WorkerEndpoint::value).collect::<Vec<_>>()})
        } else {
            self.endpoints[0].value()
        };
        configuration["remote_protocol"] = json!(1);
        configuration["dependency_context"] = json!(DEPENDENCY_CONTEXT_VERSION);
        configuration
    }
}

/// A key claim prevents duplicate offers and queued dispatch before the
/// authenticated coordinator attempt exists. It reserves no physical worker,
/// request ID or execution lease, and survives through publication.
#[derive(Debug)]
struct PendingActionClaim {
    actions: Arc<Mutex<HashSet<TypedDigest>>>,
    key: TypedDigest,
    availability: Arc<PoolAvailability>,
}

impl Drop for PendingActionClaim {
    fn drop(&mut self) {
        // A poisoned decision lock must not strand claims owned by already
        // admitted requests. Further reservations still report its failure.
        let mut actions = self
            .actions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        actions.remove(&self.key);
        drop(actions);
        // Worker capacity can become visible before the completed producer's
        // action claim drops. Wake queued affine requests again only after the
        // key is free, so a same-key successor cannot miss its admission wake.
        self.availability.notify();
    }
}

#[derive(Debug)]
struct DependencyWorkerPool {
    workers: Vec<Arc<RemoteDependencyTransport>>,
    next: AtomicUsize,
    probes: Mutex<()>,
    pending: Arc<Mutex<HashSet<TypedDigest>>>,
    availability: Arc<PoolAvailability>,
    pressure_sink: Arc<Mutex<Option<Weak<crate::coord::live::CoordLive>>>>,
}

#[derive(Debug, Default)]
struct PoolAvailability(Mutex<Vec<Weak<shared::QueueSignal>>>);

impl PoolAvailability {
    fn watch(&self, signal: &Arc<shared::QueueSignal>) {
        let mut watchers = self.0.lock().unwrap_or_else(|error| error.into_inner());
        watchers.retain(|watcher| watcher.strong_count() != 0);
        let watcher = Arc::downgrade(signal);
        if !watchers.iter().any(|existing| existing.ptr_eq(&watcher)) {
            watchers.push(watcher);
        }
    }

    fn notify(&self) {
        let signals = {
            let mut watchers = self.0.lock().unwrap_or_else(|error| error.into_inner());
            watchers.retain(|watcher| watcher.strong_count() != 0);
            watchers
                .iter()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>()
        };
        for signal in signals {
            signal.notify();
        }
    }
}

#[derive(Debug)]
struct CapacityRelease(Arc<PoolAvailability>);

impl Drop for CapacityRelease {
    fn drop(&mut self) {
        self.0.notify();
    }
}

/// Fields drop in declaration order: release the actual persistent/in-process
/// worker reservation BEFORE notifying queued work. The notifier belongs to
/// the pool, so a queue registered later still sees an older affine job exit.
#[derive(Debug)]
struct PoolReservation {
    // The transport's optional durable admission contains a full coordinator.
    // Keep dormant queue entries and readiness results small while still
    // dropping that actual owner before the availability notification.
    reservation: Box<RemoteDependencyReservation>,
    _release: CapacityRelease,
}

#[derive(Debug)]
enum WorkerProbe {
    Reserved(PoolReservation),
    /// No actual worker or persistent admission is held. An absolute expiry
    /// from this probe remains useful even if it passes before the queue waits.
    Waiting(Option<Instant>),
    /// Some current authenticated peers cannot execute this exact request.
    /// Another queued action may use those peers, so this wait must not stop
    /// the queue's scan. Revocation/new readiness wakes the ordinary deadline.
    RequestWaiting(Option<Instant>),
}

impl Deref for PoolReservation {
    type Target = RemoteDependencyReservation;

    fn deref(&self) -> &Self::Target {
        &self.reservation
    }
}

impl DerefMut for PoolReservation {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.reservation
    }
}

impl DependencyWorkerPool {
    fn new(workers: Vec<Arc<RemoteDependencyTransport>>) -> Self {
        Self {
            workers,
            next: AtomicUsize::new(0),
            probes: Mutex::new(()),
            pending: Arc::new(Mutex::new(HashSet::new())),
            availability: Arc::new(PoolAvailability::default()),
            pressure_sink: Arc::new(Mutex::new(None)),
        }
    }

    fn attach_speculation_pressure_sink(&self, coord: Weak<crate::coord::live::CoordLive>) {
        let mut sink = self
            .pressure_sink
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *sink = Some(coord);
    }

    fn worst_fresh_stall_permille(&self, now: Instant) -> Option<u16> {
        self.workers
            .iter()
            .filter_map(|worker| {
                let PlacementReadiness::Ready(generation) = worker.placement_readiness(None) else {
                    return None;
                };
                worker.placement_load(generation, now)?.stall_permille()
            })
            .max()
    }

    fn start(&self) -> io::Result<()> {
        let availability = Arc::downgrade(&self.availability);
        let pressure_sink = Arc::downgrade(&self.pressure_sink);
        let worker_refs: Vec<Weak<RemoteDependencyTransport>> =
            self.workers.iter().map(Arc::downgrade).collect();
        let ready: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(availability) = availability.upgrade() {
                availability.notify();
            }
            if let Some(sink) = pressure_sink.upgrade()
                && let Some(coord) = sink
                    .lock()
                    .ok()
                    .and_then(|guard| guard.as_ref().and_then(Weak::upgrade))
            {
                let now = Instant::now();
                let worst_stall = worker_refs
                    .iter()
                    .filter_map(|weak| {
                        let worker = weak.upgrade()?;
                        let PlacementReadiness::Ready(generation) =
                            worker.placement_readiness(None)
                        else {
                            return None;
                        };
                        worker.placement_load(generation, now)?.stall_permille()
                    })
                    .max();
                if let Some(stall) = worst_stall {
                    let _ = coord.apply_speculation_pressure_permille(
                        stall,
                        crate::coord::live::DEFAULT_SPECULATION_SOFT_PRESSURE_PERMILLE,
                        crate::coord::live::DEFAULT_SPECULATION_HARD_PRESSURE_PERMILLE,
                    );
                }
            }
        });
        for worker in &self.workers {
            if let Err(error) = worker.start_listener(Some(Arc::clone(&ready))) {
                // A partial pool is never returned as a successfully started
                // service. Close and join every endpoint already started.
                let _ = self.shutdown();
                return Err(error);
            }
        }
        Ok(())
    }

    fn shutdown(&self) -> io::Result<()> {
        let mut first_error = None;
        for worker in &self.workers {
            if let Err(error) = worker.shutdown() {
                first_error.get_or_insert(error);
            }
        }
        self.availability.notify();
        first_error.map_or(Ok(()), Err)
    }

    fn try_claim(&self, key: &TypedDigest) -> io::Result<PendingActionClaim> {
        let mut actions = self
            .pending
            .lock()
            .map_err(|_| io::Error::other("remote pending-action lock poisoned"))?;
        if actions.contains(key) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another subscriber is preparing this remote action",
            ));
        }
        if actions.len() >= MAX_PENDING_ACTIONS {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "remote action offer and queue capacity exhausted",
            ));
        }
        actions.insert(key.clone());
        Ok(PendingActionClaim {
            actions: Arc::clone(&self.pending),
            key: key.clone(),
            availability: Arc::clone(&self.availability),
        })
    }

    #[cfg(test)]
    fn try_reserve(&self, key: &TypedDigest) -> io::Result<(PoolReservation, PendingActionClaim)> {
        self.try_reserve_for(key, None, None)
    }

    fn try_reserve_for(
        &self,
        key: &TypedDigest,
        request: Option<&Value>,
        sources: Option<&SourceDemand>,
    ) -> io::Result<(PoolReservation, PendingActionClaim)> {
        let claim = self.try_claim(key)?;
        self.try_reserve_worker_excluding_for(&HashSet::new(), request, sources)
            .map(|reservation| (reservation, claim))
    }

    #[cfg(test)]
    fn try_reserve_worker(&self) -> io::Result<PoolReservation> {
        self.try_reserve_worker_excluding(&HashSet::new())
    }

    #[cfg(test)]
    fn try_reserve_worker_excluding(
        &self,
        attempted: &HashSet<String>,
    ) -> io::Result<PoolReservation> {
        self.try_reserve_worker_excluding_for(attempted, None, None)
    }

    fn try_reserve_worker_excluding_for(
        &self,
        attempted: &HashSet<String>,
        request: Option<&Value>,
        sources: Option<&SourceDemand>,
    ) -> io::Result<PoolReservation> {
        match self.probe_worker_excluding(attempted, request, sources)? {
            WorkerProbe::Reserved(reservation) => Ok(reservation),
            WorkerProbe::Waiting(_) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "all remote dependency workers are busy or cooling down",
            )),
            WorkerProbe::RequestWaiting(_) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "no currently ready remote worker supports this request",
            )),
        }
    }

    /// Claim the action before taking a worker. A key-conflict WouldBlock is
    /// distinct from Waiting for physical capacity: another key may still run.
    /// Retain an acquired claim while queued, releasing it on caller loss.
    #[cfg(test)]
    fn probe_claimed_worker(
        &self,
        key: &TypedDigest,
        claim: &mut Option<PendingActionClaim>,
    ) -> io::Result<WorkerProbe> {
        self.probe_claimed_worker_for(key, claim, None, None)
    }

    fn probe_claimed_worker_for(
        &self,
        key: &TypedDigest,
        claim: &mut Option<PendingActionClaim>,
        request: Option<&Value>,
        sources: Option<&SourceDemand>,
    ) -> io::Result<WorkerProbe> {
        if claim.is_none() {
            *claim = Some(self.try_claim(key)?);
        }
        self.probe_worker_excluding(&HashSet::new(), request, sources)
    }

    fn ready_worker_order(
        &self,
        start: usize,
        attempted: &HashSet<String>,
        request: Option<&Value>,
        sources: Option<&SourceDemand>,
        now: Instant,
    ) -> Vec<(usize, PlacementReadiness)> {
        let demand_objects = sources.map_or(0, SourceDemand::len);
        let mut order: Vec<_> = (0..self.workers.len())
            .map(|offset| {
                let index = (start + offset) % self.workers.len();
                (index, self.workers[index].placement_readiness(request))
            })
            .collect();
        let mut measured: Vec<_> = order
            .iter()
            .enumerate()
            .filter_map(|(position, &(index, readiness))| {
                let PlacementReadiness::Ready(generation) = readiness else {
                    return None;
                };
                let worker = &self.workers[index];
                if attempted.contains(worker.worker()) {
                    return None;
                }
                worker.placement_load(generation, now).and_then(|pressure| {
                    let load = pressure.cpu?;
                    let reusable_bytes = sources.map_or(0, |demand| {
                        worker.placement_source_bytes(generation, demand, now)
                    });
                    let toolchain_reuse = worker.placement_toolchain_file_reuse(generation);
                    let eval = evaluate_worker_placement(
                        worker.worker(),
                        generation,
                        load,
                        reusable_bytes,
                        toolchain_reuse,
                        demand_objects,
                        true,
                        AdminIntent::Active,
                        // Older workers provide no disk evidence. Preserve their
                        // ordinary placement without fabricating an exclusion.
                        pressure.free_disk_bytes.unwrap_or(u64::MAX),
                        pressure.memory_psi_permille,
                        pressure.io_psi_permille,
                    );
                    Some((
                        position,
                        (index, readiness),
                        load,
                        reusable_bytes,
                        toolchain_reuse,
                        eval,
                    ))
                })
            })
            .collect();
        // Unknown/expired measurements keep their original round-robin
        // positions; they are neither idle scores nor exclusion evidence.
        // Sort only the measured positions: hard-exclusion-admitted workers
        // precede excluded ones, then normalized load remains primary, followed
        // by observed dependency-output locality, break-even completion and
        // health-policy candidate score, then verified toolchain-file reuse.
        // Equal hints retain round-robin order.
        let positions: Vec<_> = measured
            .iter()
            .map(|(position, _, _, _, _, _)| *position)
            .collect();
        measured.sort_by(
            |(_, _, left_load, left_sources, left_reuse, left_eval),
             (_, _, right_load, right_sources, right_reuse, right_eval)| {
                right_eval
                    .hard_exclusion
                    .is_ok()
                    .cmp(&left_eval.hard_exclusion.is_ok())
                    .then_with(|| left_load.compare(*right_load))
                    .then_with(|| right_sources.cmp(left_sources))
                    .then_with(|| {
                        right_eval
                            .remote_wins_break_even()
                            .cmp(&left_eval.remote_wins_break_even())
                    })
                    .then_with(|| {
                        left_eval
                            .break_even
                            .remote_completion_ms
                            .cmp(&right_eval.break_even.remote_completion_ms)
                    })
                    .then_with(|| {
                        right_eval
                            .admission_score()
                            .cmp(&left_eval.admission_score())
                    })
                    .then_with(|| right_reuse.cmp(left_reuse))
            },
        );
        for (position, (_, candidate, _, _, _, _)) in positions.into_iter().zip(measured) {
            order[position] = candidate;
        }
        // A worker stalled on memory or I/O can look idle by CPU load. Prefer
        // lower observed stalls before the load/locality ranking above, even
        // when its independent CPU probe is unavailable. Only measured
        // positions move; unknown evidence never becomes zero PSI. A separate
        // stable pass also avoids a non-transitive comparator across missing
        // measurements and retains the previous order for equal stalls.
        let mut stalled: Vec<_> = order
            .iter()
            .enumerate()
            .filter_map(|(position, &(index, readiness))| {
                let PlacementReadiness::Ready(generation) = readiness else {
                    return None;
                };
                let worker = &self.workers[index];
                if attempted.contains(worker.worker()) {
                    return None;
                }
                let pressure = worker.placement_load(generation, now)?;
                Some((position, (index, readiness), pressure.stall_permille()?))
            })
            .collect();
        let positions: Vec<_> = stalled.iter().map(|(position, _, _)| *position).collect();
        stalled.sort_by_key(|(_, _, stall)| *stall);
        for (position, (_, candidate, _)) in positions.into_iter().zip(stalled) {
            order[position] = candidate;
        }
        order
    }

    fn probe_worker_excluding(
        &self,
        attempted: &HashSet<String>,
        request: Option<&Value>,
        sources: Option<&SourceDemand>,
    ) -> io::Result<WorkerProbe> {
        // A failed transport probe can briefly own its occupied bit before
        // discovering cooldown. Serialize only these short probes, so another
        // caller cannot mistake that unnotified temporary guard for an active
        // reservation and then sleep through the available capacity.
        let _probe = self
            .probes
            .lock()
            .map_err(|_| io::Error::other("remote worker probe lock poisoned"))?;
        if self.workers.is_empty() {
            return Err(invalid("remote dependency worker pool is empty"));
        }
        // Capture time BEFORE any failed reservation. Querying with a newer
        // time could forget the only expiry wake if cooldown ended between
        // reservation refusal and the queue's wait calculation.
        let observed = Instant::now();
        let mut deadline = None;
        let mut available_state = false;
        let mut candidate = false;
        let mut request_excluded = false;
        let mut request_candidate = false;
        let start = self.next.fetch_add(1, Ordering::Relaxed) % self.workers.len();
        let ready_order = self.ready_worker_order(start, attempted, request, sources, observed);
        // Readiness is a preference, not execution authority. First try every
        // compatible live peer before assigning a job to an absent worker's
        // connection deadline. The second pass reobserves hints, preserving
        // the existing connection path when readiness is unknown or revoked.
        for ready_only in [true, false] {
            for (offset, &ready) in ready_order.iter().enumerate() {
                let (index, readiness) = if ready_only {
                    ready
                } else {
                    let index = (start + offset) % self.workers.len();
                    (index, self.workers[index].placement_readiness(request))
                };
                let worker = &self.workers[index];
                if attempted.contains(worker.worker()) {
                    continue;
                }
                candidate = true;
                let generation = match readiness {
                    PlacementReadiness::Incompatible => {
                        request_excluded = true;
                        continue;
                    }
                    PlacementReadiness::Ready(generation) => Some(generation),
                    PlacementReadiness::Unknown if ready_only => continue,
                    PlacementReadiness::Unknown => None,
                };
                // A compatible busy/cooling worker or an unknown connection
                // can still become usable within the ordinary queue budget.
                // Preserve that possibility even if its hint changes during
                // this probe; a later pass can make a fresh observation.
                request_candidate = true;
                match worker.try_reserve_for(request, generation) {
                    Ok(reservation) => {
                        return Ok(WorkerProbe::Reserved(PoolReservation {
                            reservation: Box::new(reservation),
                            _release: CapacityRelease(Arc::clone(&self.availability)),
                        }));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if let Ok(next) = worker.cooldown_deadline_at(observed) {
                            available_state = true;
                            if let Some(next) = next {
                                deadline = Some(deadline.map_or(next, |at: Instant| at.min(next)));
                            }
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        if !candidate {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "remote failover exhausted distinct configured workers",
            ));
        }
        if request_excluded {
            if !request_candidate {
                // Every candidate currently advertises an incompatible
                // authenticated connection. No execution was admitted, so
                // this request can fall back immediately instead of waiting
                // five minutes for capabilities that may never change. This
                // is not persistent fleet state: the next request probes anew.
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "no currently authenticated remote worker supports this request",
                ));
            }
            return Ok(WorkerProbe::RequestWaiting(deadline));
        }
        if !available_state {
            return Err(io::Error::other(
                "all remote worker connectivity states are unavailable",
            ));
        }
        Ok(WorkerProbe::Waiting(deadline))
    }
}

/// Deterministic `rabs-scheduler` evaluation for one authenticated remote
/// worker candidate, combining hard eligibility exclusions, candidate health
/// scoring, transfer break-even analysis, and critical-path priority scoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkerPlacementEvaluation {
    pub(crate) hard_exclusion: Result<(), HardExclusion>,
    pub(crate) candidate_receipt: CandidateReceipt,
    pub(crate) break_even: BreakEvenReceipt,
    pub(crate) critical_path_score: u64,
}

impl WorkerPlacementEvaluation {
    fn admission_score(&self) -> i32 {
        match self.candidate_receipt.decision {
            AdmissionDecision::Admit { score } => score,
            AdmissionDecision::Exclude { .. } => i32::MIN,
        }
    }

    fn remote_wins_break_even(&self) -> bool {
        self.break_even.decision == BreakEvenDecision::ExecuteRemote
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_worker_placement(
    worker_id: &str,
    generation: u64,
    load: StandbyLoad,
    reusable_source_bytes: u64,
    toolchain_file_reuse: bool,
    demand_objects: usize,
    fresh: bool,
    admin_intent: AdminIntent,
    free_disk_bytes: u64,
    memory_psi_permille: Option<u16>,
    io_psi_permille: Option<u16>,
) -> WorkerPlacementEvaluation {
    let freshness = if fresh {
        Freshness::Fresh
    } else {
        Freshness::StaleByAge
    };
    let source_warmth = reusable_source_bytes
        .saturating_mul(500)
        .checked_div(16 << 20)
        .unwrap_or(0)
        .min(500);
    let cache_warmth_permille =
        u16::try_from(source_warmth.saturating_add(if toolchain_file_reuse { 500 } else { 0 }))
            .unwrap_or(1_000);
    let cpu_util = load.cpu_utilization_permille();
    let queue_depth = load.queue_depth_proxy();

    let snapshot = WorkerPressureSnapshot {
        identity: PeerId(worker_id.to_owned()),
        boot_generation: WorkerBootGeneration(generation),
        incarnation: WorkerIncarnationId(u128::from(generation)),
        captured_at_causal: generation,
        valid_for_ms: 5_000,
        admin_intent,
        eligible: true,
        supported_platforms: vec!["linux-canonical".to_owned()],
        isolation_profiles: vec!["rabs-isolated-worker".to_owned()],
        queue_depth,
        cpu_utilization_permille: cpu_util,
        // The legacy scoring schema requires numeric inputs. Unknown probes
        // contribute no penalty; the independently optional observations above
        // remain authoritative for placement and hard eligibility.
        memory_psi_permille: memory_psi_permille.unwrap_or(0),
        io_psi_permille: io_psi_permille.unwrap_or(0),
        free_disk_bytes,
        cache_warmth_permille,
        toolchain_inventory_digest: TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: "rabs.toolchain-inventory.v1",
            bytes: [0; 32],
        },
        retrieval_reliability_permille: 980,
        cancellation_debt: 0,
        path_quality_permille: 900,
        confidence_permille: 850,
    };

    let envelope = ResourceEnvelope::unobserved_prior();
    let demanded_disk_bytes = envelope
        .temp_space_bytes
        .saturating_add(envelope.disk_write_bytes);
    let demands = ActionDemands {
        required_isolation_profile: "rabs-isolated-worker".to_owned(),
        required_platform: "linux-canonical".to_owned(),
        envelope,
    };

    let fanout = u32::try_from(demand_objects).unwrap_or(u32::MAX);
    let estimate = ActionEstimate {
        arrival_index: 0,
        estimated_duration_ms: 2_500,
        blocked_dependents: fanout.min(32),
        historical_fanout: fanout,
        downstream_path_ms: u64::from(fanout).saturating_mul(150),
        foreground: true,
        metadata_ready_potential: true,
        uncertainty_permille: 200,
        cache: CacheStatus::ColdMiss,
    };
    let critical_path_score = estimate.score();

    let estimated_input_bytes = reusable_source_bytes.max(
        u64::try_from(demand_objects.max(1))
            .unwrap_or(1)
            .saturating_mul(256 << 10),
    );
    let inputs_already_local_permille = u16::try_from(
        reusable_source_bytes
            .saturating_mul(1_000)
            .checked_div(estimated_input_bytes)
            .unwrap_or(0)
            .min(1_000),
    )
    .unwrap_or(0);
    // Single-action execution time on one worker slot; normalized worker
    // contention is modeled separately via `pressure_penalty_ms` and
    // `remote_queue_ms` so equally-loaded heterogeneous workers preserve
    // round-robin fairness.
    let remote_exec_ms = 1_000_u64;
    let break_even = evaluate_break_even(&BreakEvenInputs {
        local_queue_ms: 200,
        local_exec_ms: estimate.expected_duration_ms(),
        remote_queue_ms: u64::from(queue_depth).saturating_mul(50),
        remote_exec_ms,
        input_bytes: estimated_input_bytes,
        inputs_already_local_permille,
        path_bytes_per_ms: 64 << 10,
        path_rtt_ms: 15,
        toolchain_materialization_ms: if toolchain_file_reuse { 0 } else { 400 },
        output_bytes: 2 << 20,
        reliability_penalty_ms: 10,
        pressure_penalty_ms: u64::from(cpu_util) / 4
            + u64::from(memory_psi_permille.max(io_psi_permille).unwrap_or(0)),
        uncertainty_permille: 150,
        subscriber_count: fanout.clamp(1, 16),
    });

    let exclusion_ctx = ExclusionContext {
        freshness,
        evidence_contradictory: false,
        required_platform: "linux-canonical".to_owned(),
        required_sandbox_capabilities: vec!["isolated-worker".to_owned()],
        worker_sandbox_capabilities: vec!["isolated-worker".to_owned()],
        demanded_disk_bytes,
        project_exclusions: Vec::new(),
        retrieval_floor_permille: 900,
        identity_verified: true,
        transfer_break_even_ok: break_even.decision == BreakEvenDecision::ExecuteRemote,
        remote_required: false,
    };
    let hard_exclusion = check_hard_exclusions(&snapshot, &exclusion_ctx);
    let candidate_receipt = evaluate_candidate(&snapshot, freshness, &demands);

    WorkerPlacementEvaluation {
        hard_exclusion,
        candidate_receipt,
        break_even,
        critical_path_score,
    }
}

/// An explicitly configured, bounded pool for the first live dependency class.
#[derive(Debug)]
pub struct RemoteDependencies {
    workers: DependencyWorkerPool,
    state: PathBuf,
    configuration: Value,
    toolchain: Mutex<Option<ToolchainMemo>>,
}

/// The private directory is retained for as long as any upload uses its image.
#[derive(Debug)]
struct RetainedToolchain {
    guard: ToolchainGuard,
    backing: RetainedToolchainBacking,
}

#[derive(Debug)]
enum RetainedToolchainBacking {
    Captured {
        image: Arc<PreparedToolchain>,
        _directory: tempfile::TempDir,
    },
    CanonicalCaptured {
        image: Arc<PreparedToolchain>,
        _owner: Arc<tempfile::TempDir>,
    },
    Shared(Arc<SharedToolchain>),
}

impl RetainedToolchain {
    fn image(&self) -> &PreparedToolchain {
        match &self.backing {
            RetainedToolchainBacking::Captured { image, .. }
            | RetainedToolchainBacking::CanonicalCaptured { image, .. } => image,
            RetainedToolchainBacking::Shared(owner) => owner.image(),
        }
    }

    fn verify_source(&self, source: &Path) -> io::Result<()> {
        match &self.backing {
            RetainedToolchainBacking::Captured { image, .. } => {
                image.verify_source_unchanged(source, || false)
            }
            RetainedToolchainBacking::CanonicalCaptured { image, .. } => {
                if source != image.root() {
                    return Err(invalid(
                        "remote compiler differs from its captured canonical image",
                    ));
                }
                image.verify_retained_generation(|| false)
            }
            RetainedToolchainBacking::Shared(owner) => {
                if source != owner.root() {
                    return Err(invalid(
                        "remote compiler differs from its retained service image",
                    ));
                }
                // This operation selected immutable captured bytes. A later
                // edit to the mutable original cannot change their identity.
                owner.image().verify_retained_generation(|| false)
            }
        }
    }

    fn attach(&self, upload: SourceUpload, request: &Value) -> io::Result<SourceUpload> {
        match &self.backing {
            RetainedToolchainBacking::Captured { image, .. }
            | RetainedToolchainBacking::CanonicalCaptured { image, .. } => {
                upload.with_shared_toolchain(Arc::clone(image), request)
            }
            RetainedToolchainBacking::Shared(owner) => {
                upload.with_retained_toolchain(Arc::clone(owner), request)
            }
        }
    }
}

fn toolchain_staging_directory(state: &Path) -> io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("compiler-");
    // TempDir otherwise inherits 0777 masked by the caller's umask. The
    // retained dataset requires an owner-private parent before its first write.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(state)
}

/// The edge has checked the actual key and the same typed execution context
/// accepted by the worker. Unsupported path/loader shapes cannot fail late
/// after the transport crossed its execution frontier.
#[derive(Debug)]
pub struct RemoteInvocation {
    argv: Vec<String>,
    context: DependencyExecContext,
    requirements: Value,
    source_demand: SourceDemand,
    validation: RemoteValidation,
}

/// The exact complete toolchain and measured runtime selected during keying.
/// Cache hits retain the same witness through materialization, too.
#[derive(Debug, Clone)]
pub(super) struct RemoteValidation {
    retained: Arc<RetainedToolchain>,
    runtime: TypedDigest,
    loader: LoaderDirectoryWitness,
    execution_mode: DependencyExecutionMode,
    canonical_cargo: bool,
    canonical_owner: Option<Arc<tempfile::TempDir>>,
    action_key: TypedDigest,
    committed_workspace_inputs: Option<Arc<CommittedWorkspaceInputs>>,
}

/// A retained canonical remote leaf request, not a class label or a digest memo.
/// Only the verified installation path can construct this proof. Publication
/// and output installation are independently checked before durable qualification.
#[derive(Debug)]
pub(crate) struct QualifiedImmutableDependencyLeaf<'a> {
    validation: &'a RemoteValidation,
    request: &'a LiveDependencyRequest,
    output: RemoteDependencyOutputClass,
}

impl QualifiedImmutableDependencyLeaf<'_> {
    pub(crate) fn action_key(&self) -> &TypedDigest {
        &self.request.key.action_key
    }

    pub(crate) fn descriptor_digest(&self) -> &TypedDigest {
        &self.request.key.descriptor_digest
    }

    pub(crate) fn output_class(&self) -> RemoteDependencyOutputClass {
        self.output
    }

    /// Recheck original observations and remote policy without refreshing any
    /// memo. Callers perform this before taking the coordinator metadata lock.
    pub(crate) fn verify(&self) -> Result<(), String> {
        if immutable_dependency_leaf_shape(
            &self.request.plan,
            &self.request.dependencies.directories,
        ) != Some(self.output)
            || self.request.package.build_script_output.is_some()
            || !self.request.package.generated_files.is_empty()
            || !self.request.package.native.is_empty()
        {
            return Err(
                "immutable dependency qualification requires a pure canonical remote leaf".into(),
            );
        }
        verify_request(self.request)?;
        self.validation.verify(self.request)?;
        self.request.dependencies.verify_unchanged()
    }
}

fn immutable_dependency_leaf_shape(
    plan: &DependencyActionPlan,
    directories: &[DependencyDirectoryFact],
) -> Option<RemoteDependencyOutputClass> {
    let immutable = match plan.source_kind {
        DependencySourceKind::RegistryPackage | DependencySourceKind::GitCheckout => {
            plan.directory_source_manifest.is_none()
        }
        DependencySourceKind::DirectoryPackage => plan.directory_source_manifest.is_some(),
        _ => false,
    };
    if !immutable
        || !plan.canonical_cargo
        || !plan.externs.is_empty()
        || !plan.invocation.externs.is_empty()
        || directories
            .iter()
            .flat_map(|directory| &directory.artifacts)
            .any(|artifact| {
                !rabs_key::live_dependency::is_empty_metadata_artifact(
                    &artifact.path,
                    &artifact.content_digest,
                )
            })
        || plan.generated_root.is_some()
        || !plan.native_roots.is_empty()
        || !plan.invocation.native_libs.is_empty()
        || !matches!(plan.invocation.crate_types.as_slice(), [kind] if matches!(kind.as_str(), "lib" | "rlib"))
        || plan
            .invocation
            .passthrough
            .iter()
            .any(|argument| argument == "--test")
    {
        return None;
    }
    let output = remote_dependency_output_class(&plan.invocation).ok()?;
    use rabs_key::output_declarations::OutputClass;
    let permitted_outputs = plan.outputs.declarations.iter().all(|declaration| {
        !declaration.optional
            && match declaration.class {
                OutputClass::ProvisionalMetadata => declaration.virtual_path.ends_with(".rmeta"),
                OutputClass::DepInfo => declaration.virtual_path.ends_with(".d"),
                OutputClass::File => {
                    output == RemoteDependencyOutputClass::Rlib
                        && declaration.virtual_path.ends_with(".rlib")
                }
                _ => false,
            }
    });
    let required_output = plan
        .outputs
        .declarations
        .iter()
        .any(|declaration| match output {
            RemoteDependencyOutputClass::Metadata => {
                declaration.class == OutputClass::ProvisionalMetadata
            }
            RemoteDependencyOutputClass::Rlib => {
                declaration.class == OutputClass::File
                    && declaration.virtual_path.ends_with(".rlib")
            }
        });
    (permitted_outputs && required_output).then_some(output)
}

impl RemoteValidation {
    /// Unsupported dependency shapes remain ordinary successful installations;
    /// only an eligible leaf attempts to mint the narrower producer capability.
    pub(super) fn immutable_dependency_leaf<'a>(
        &'a self,
        request: &'a LiveDependencyRequest,
    ) -> Result<Option<QualifiedImmutableDependencyLeaf<'a>>, String> {
        if self.committed_workspace_inputs.is_some()
            || committed_dependency_descriptor_policy(&request.key.descriptor).is_some()
            || uses_committed_dependency_namespace(&request.key.descriptor)
            || request.package.build_script_output.is_some()
            || !request.package.generated_files.is_empty()
            || !request.package.native.is_empty()
        {
            return Ok(None);
        }
        let Some(output) =
            immutable_dependency_leaf_shape(&request.plan, &request.dependencies.directories)
        else {
            return Ok(None);
        };
        let proof = QualifiedImmutableDependencyLeaf {
            validation: self,
            request,
            output,
        };
        proof.verify()?;
        Ok(Some(proof))
    }

    /// Authenticate an already retained committed-input capability for the
    /// published installation owner. A descriptor or a new observation cannot
    /// manufacture this proof; ordinary immutable leaves keep their separate
    /// qualification path and never acquire nonempty DAG authority here.
    pub(super) fn verify_committed_producer(
        &self,
        request: &LiveDependencyRequest,
    ) -> Result<Option<CommittedDependencyPolicy>, String> {
        let Some(inputs) = &self.committed_workspace_inputs else {
            if CommittedDependencyPolicy::from_source_kind(request.plan.source_kind).is_some()
                || committed_dependency_descriptor_policy(&request.key.descriptor).is_some()
                || uses_committed_dependency_namespace(&request.key.descriptor)
            {
                return Err("committed producer lost its retained input capability".into());
            }
            return Ok(None);
        };
        inputs.verify(request)?;
        verify_request(request)?;
        self.verify(request)?;
        Ok(Some(inputs.policy()))
    }

    pub(super) fn verify_read_closure(
        &self,
        request: &LiveDependencyRequest,
    ) -> Result<(), String> {
        if self.action_key != request.key.action_key {
            return Err("remote closure witness belongs to another action".into());
        }
        if self.canonical_cargo != request.plan.canonical_cargo
            || self.canonical_cargo != request.canonical_paths.is_some()
        {
            return Err("remote context differs from the retained Cargo namespace".into());
        }
        match (&self.canonical_owner, &request.canonical_paths) {
            (Some(owner), Some(paths)) if Arc::ptr_eq(owner, paths.operation_owner()) => {}
            (None, None) => {}
            _ => return Err("remote context belongs to another canonical operation".into()),
        }
        request.verify_output_contract()?;
        let toolchain =
            visible_toolchain_root(&request.toolchain, request.canonical_paths.as_deref())?;
        let directories = match &request.canonical_paths {
            Some(paths) => paths.dependency_facts(&request.dependencies.directories)?,
            None => request.dependencies.directories.clone(),
        };
        if let Some(inputs) = &self.committed_workspace_inputs {
            request
                .canonical_paths
                .as_ref()
                .ok_or("committed dependency lost its retained Cargo namespace")?
                .require_committed_dependency_library(&request.plan, inputs.policy())?;
            inputs.verify(request)?;
        } else if CommittedDependencyPolicy::from_source_kind(request.plan.source_kind).is_some()
            || committed_dependency_descriptor_policy(&request.key.descriptor).is_some()
            || uses_committed_dependency_namespace(&request.key.descriptor)
        {
            return Err("committed dependency lost its original producer capability".into());
        } else if request.is_execution_only() {
            request
                .canonical_paths
                .as_ref()
                .ok_or("workspace execution lost its retained Cargo graph")?
                .require_workspace_execution(&request.plan)?;
        } else if matches!(
            request.plan.source_kind,
            DependencySourceKind::WorkspaceClosedRlib
                | DependencySourceKind::WorkspaceClosedMetadata
                | DependencySourceKind::WorkspaceGeneratedRlib
                | DependencySourceKind::WorkspaceGeneratedMetadata
                | DependencySourceKind::WorkspaceNativeGeneratedRlib
                | DependencySourceKind::WorkspaceNativeGeneratedMetadata
        ) {
            request
                .canonical_paths
                .as_ref()
                .ok_or("closed workspace library lost its retained Cargo graph")?
                .require_workspace_closed_library(&request.plan)?;
        }
        let shape = if let Some(inputs) = &self.committed_workspace_inputs {
            remote_committed_dependency_shape(
                &request.plan,
                inputs.policy(),
                &directories,
                inputs.dependencies(),
                &toolchain,
            )
        } else {
            match request.plan.source_kind {
                DependencySourceKind::WorkspaceExecutionOnly => {
                    remote_workspace_execution_shape(&request.plan, &directories, &toolchain)
                }
                DependencySourceKind::WorkspaceClosedRlib
                | DependencySourceKind::WorkspaceClosedMetadata
                | DependencySourceKind::WorkspaceGeneratedRlib
                | DependencySourceKind::WorkspaceGeneratedMetadata
                | DependencySourceKind::WorkspaceNativeGeneratedRlib
                | DependencySourceKind::WorkspaceNativeGeneratedMetadata => {
                    remote_closed_workspace_library_shape(&request.plan, &directories, &toolchain)
                }
                _ => remote_dependency_shape(&request.plan, &directories, &toolchain),
            }
        };
        shape.map_err(|error| error.to_string())?;
        verify_execution_policy(
            &request.plan,
            &request.key,
            self.execution_mode,
            self.committed_workspace_inputs
                .as_ref()
                .map(|inputs| inputs.policy()),
        )
    }

    pub(super) fn verify(&self, request: &LiveDependencyRequest) -> Result<(), String> {
        self.verify_read_closure(request)?;
        request.verify_toolchain()?;
        self.retained
            .verify_source(request.toolchain.sysroot())
            .map_err(|error| format!("complete original toolchain changed: {error}"))?;
        self.loader
            .verify_absence(|| false)
            .map_err(|error| format!("original loader directories changed: {error}"))?;
        verify_runtime(request, &self.runtime)?;
        self.loader
            .verify_absence(|| false)
            .map_err(|error| format!("original loader directories changed: {error}"))?;
        self.retained
            .verify_source(request.toolchain.sysroot())
            .map_err(|error| format!("complete original toolchain changed: {error}"))?;
        request.verify_toolchain()?;
        // Both newly produced remote results and remote cache hits call this
        // after synchronous materialization. Checking only runtime/toolchain
        // state would allow changed source, OUT_DIR or Cargo run records to
        // authorize a compiler skip under the earlier input generation.
        let physical = request.io_plan()?;
        verify_package_generation(&request.package, &physical)
    }

    pub(super) fn committed_ancestors(
        &self,
        request: &LiveDependencyRequest,
    ) -> Result<Vec<rabs_cas::publication::ProvisionalAncestorRef>, String> {
        let Some(inputs) = &self.committed_workspace_inputs else {
            if CommittedDependencyPolicy::from_source_kind(request.plan.source_kind).is_some()
                || committed_dependency_descriptor_policy(&request.key.descriptor).is_some()
                || uses_committed_dependency_namespace(&request.key.descriptor)
            {
                return Err("committed dependency lost its producer ancestry capability".into());
            }
            return Ok(Vec::new());
        };
        inputs.verify(request)?;
        let ancestors = inputs.ancestors();
        if inputs.policy().is_terminal_leaf() {
            if !ancestors.is_empty() || !inputs.dependencies().is_empty() {
                return Err("terminal leaf acquired unexpected producer ancestry".into());
            }
            return Ok(ancestors);
        }
        if ancestors.is_empty() {
            return Err("committed dependency has no producer ancestry".into());
        }
        Ok(ancestors)
    }
}

fn execution_mode(plan: &DependencyActionPlan) -> Result<DependencyExecutionMode, String> {
    if matches!(
        plan.source_kind,
        DependencySourceKind::WorkspaceGeneratedDagRlib
            | DependencySourceKind::WorkspaceGeneratedDagMetadata
            | DependencySourceKind::WorkspaceNativeGeneratedDagRlib
            | DependencySourceKind::WorkspaceNativeGeneratedDagMetadata
            | DependencySourceKind::WorkspacePropagatedNativeDagMetadata
            | DependencySourceKind::WorkspacePropagatedNativeDagRlib
    ) {
        let policy = CommittedDependencyPolicy::from_source_kind(plan.source_kind)
            .ok_or("generated workspace DAG lost its committed-input policy")?;
        policy
            .validate_plan(plan)
            .map_err(|error| error.to_string())?;
        return Ok(match policy.output_class() {
            RemoteDependencyOutputClass::Rlib => DependencyExecutionMode::Rlib,
            RemoteDependencyOutputClass::Metadata => DependencyExecutionMode::ClosedMetadata,
        });
    }
    if plan.source_kind == DependencySourceKind::WorkspaceTerminalMetadata {
        if !plan.native_roots.is_empty()
            || !plan.invocation.native_libs.is_empty()
            || plan.invocation.lib_search.iter().any(|path| path.starts_with("native="))
        {
            rabs_key::live_dependency::workspace_dependency_cache::validate_native_terminal_workspace_metadata_plan(plan)
        } else if plan.generated_root.is_some() {
            validate_generated_terminal_workspace_metadata_plan(plan)
        } else {
            validate_terminal_workspace_metadata_plan(plan)
        }
        .map_err(|error| error.to_string())?;
        return Ok(DependencyExecutionMode::ClosedMetadata);
    }
    if matches!(
        plan.source_kind,
        DependencySourceKind::WorkspaceMixedRlib | DependencySourceKind::WorkspaceMixedMetadata
    ) {
        return validate_mixed_workspace_library_plan(plan)
            .map(|output| match output {
                RemoteDependencyOutputClass::Rlib => DependencyExecutionMode::Rlib,
                RemoteDependencyOutputClass::Metadata => DependencyExecutionMode::ClosedMetadata,
            })
            .map_err(|error| error.to_string());
    }
    if plan.source_kind == DependencySourceKind::WorkspaceCommittedMetadata {
        validate_committed_workspace_metadata_plan(plan).map_err(|error| error.to_string())?;
        return Ok(DependencyExecutionMode::ClosedMetadata);
    }
    if matches!(
        plan.source_kind,
        DependencySourceKind::WorkspaceClosedRlib
            | DependencySourceKind::WorkspaceClosedMetadata
            | DependencySourceKind::WorkspaceGeneratedRlib
            | DependencySourceKind::WorkspaceGeneratedMetadata
            | DependencySourceKind::WorkspaceNativeGeneratedRlib
            | DependencySourceKind::WorkspaceNativeGeneratedMetadata
    ) {
        return validate_closed_workspace_library_plan(plan)
            .map(|class| match class {
                ClosedWorkspaceLibraryClass::Rlib
                | ClosedWorkspaceLibraryClass::GeneratedRlib
                | ClosedWorkspaceLibraryClass::NativeGeneratedRlib => DependencyExecutionMode::Rlib,
                ClosedWorkspaceLibraryClass::Metadata
                | ClosedWorkspaceLibraryClass::GeneratedMetadata
                | ClosedWorkspaceLibraryClass::NativeGeneratedMetadata => {
                    DependencyExecutionMode::ClosedMetadata
                }
            })
            .map_err(|error| error.to_string());
    }
    match remote_dependency_output_class(&plan.invocation).map_err(|error| error.to_string())? {
        RemoteDependencyOutputClass::Metadata => Ok(DependencyExecutionMode::Metadata),
        RemoteDependencyOutputClass::Rlib => Ok(DependencyExecutionMode::Rlib),
    }
}

/// The cache policy and the worker's enforced namespace must describe the same
/// output class. A metadata receipt or copied isolation label cannot authorize
/// archives whose assembler reads require the stricter namespace. Closed
/// workspace metadata also requires its independently negotiated strict view;
/// ordinary metadata execution cannot establish that class's cache authority.
fn verify_execution_policy(
    plan: &DependencyActionPlan,
    key: &LiveDependencyKey,
    mode: DependencyExecutionMode,
    committed: Option<CommittedDependencyPolicy>,
) -> Result<(), String> {
    if execution_mode(plan)? != mode {
        return Err("remote output class differs from the enforced execution mode".into());
    }
    let policy = if let Some(committed) = committed {
        committed
            .validate_plan(plan)
            .map_err(|error| error.to_string())?;
        if committed_dependency_descriptor_policy(&key.descriptor) != Some(committed) {
            return Err(
                "remote descriptor differs from its retained committed-input policy".into(),
            );
        }
        remote_committed_dependency_isolation_policy(plan, committed)
    } else {
        if CommittedDependencyPolicy::from_source_kind(plan.source_kind).is_some()
            || committed_dependency_descriptor_policy(&key.descriptor).is_some()
            || uses_committed_dependency_namespace(&key.descriptor)
        {
            return Err("remote committed policy has no retained input capability".into());
        }
        match plan.source_kind {
            DependencySourceKind::WorkspaceExecutionOnly => {
                remote_workspace_execution_isolation_policy(plan)
            }
            DependencySourceKind::WorkspaceClosedRlib
            | DependencySourceKind::WorkspaceClosedMetadata
            | DependencySourceKind::WorkspaceGeneratedRlib
            | DependencySourceKind::WorkspaceGeneratedMetadata
            | DependencySourceKind::WorkspaceNativeGeneratedRlib
            | DependencySourceKind::WorkspaceNativeGeneratedMetadata => {
                let class = validate_closed_workspace_library_plan(plan)
                    .map_err(|error| error.to_string())?;
                if closed_workspace_library_descriptor_class(&key.descriptor) != Some(class) {
                    return Err(
                        "remote workspace descriptor differs from its qualified cache class".into(),
                    );
                }
                remote_closed_workspace_library_isolation_policy(plan)
            }
            _ => remote_dependency_isolation_policy(plan),
        }
    }
    .map_err(|error| error.to_string())?;
    if key.descriptor.sandbox_semantic_policy != policy {
        return Err("remote descriptor does not bind the enforced read-closure policy".into());
    }
    if rabs_key::action_key::compute_action_key(&key.descriptor).final_key != key.action_key
        || rabs_key::hit_verification::descriptor_digest(
            &rabs_key::hit_verification::descriptor_canonical_bytes(&key.descriptor),
        ) != key.descriptor_digest
    {
        return Err("remote action identity differs from its descriptor".into());
    }
    Ok(())
}

// The original compiler AND sysroot spellings select preparation ownership.
// Path equality is never content authority: every returned image is revalidated.
type ToolchainMemo = toolchains::Cache<(PathBuf, PathBuf), RetainedToolchain>;

impl RemoteDependencies {
    /// No variables selects the ordinary local lane. Partial or invalid explicit
    /// configuration refuses daemon startup instead of silently disabling it.
    pub fn from_environment(state: &Path) -> io::Result<Option<Arc<Self>>> {
        Self::from_environment_with_context(state, DEPENDENCY_CONTEXT_VERSION)
    }

    /// The canonical driver owns both the logical-path capability and this
    /// explicit operator configuration. Wrapper input cannot enable the pool.
    pub(crate) fn from_canonical_environment(state: &Path) -> io::Result<Option<Arc<Self>>> {
        Self::from_environment_with_context(state, CANONICAL_DEPENDENCY_CONTEXT_VERSION)
    }

    /// Return whether canonical remote dependency/workspace workers are configured
    /// in the current process environment without starting a listener.
    pub(crate) fn canonical_environment_configured() -> io::Result<bool> {
        let optional = |name: &str| -> io::Result<Option<String>> {
            match std::env::var(name) {
                Ok(value) => Ok(Some(value)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(std::env::VarError::NotUnicode(_)) => Err(invalid(format!("non-UTF-8 {name}"))),
            }
        };
        let [listen, worker, pin] = CONFIG_KEYS.map(optional);
        let (listen, worker, pin) = (listen?, worker?, pin?);
        let pool = optional(POOL_CONFIG_KEY)?;
        Ok(WorkerConfiguration::parse(
            pool.as_deref(),
            [listen.as_deref(), worker.as_deref(), pin.as_deref()],
        )?
        .is_some())
    }

    fn from_environment_with_context(
        state: &Path,
        context_version: &str,
    ) -> io::Result<Option<Arc<Self>>> {
        let optional = |name: &str| -> io::Result<Option<String>> {
            match std::env::var(name) {
                Ok(value) => Ok(Some(value)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(std::env::VarError::NotUnicode(_)) => Err(invalid(format!("non-UTF-8 {name}"))),
            }
        };
        let legacy = CONFIG_KEYS.map(optional);
        let [listen, worker, pin] = legacy;
        let (listen, worker, pin) = (listen?, worker?, pin?);
        let pool = optional(POOL_CONFIG_KEY)?;
        let Some(configured) = WorkerConfiguration::parse(
            pool.as_deref(),
            [listen.as_deref(), worker.as_deref(), pin.as_deref()],
        )?
        else {
            return Ok(None);
        };
        let state = state.join("dependency-workers");
        std::fs::create_dir_all(&state)?;
        let state = std::fs::canonicalize(state)?;
        // PinnedWorkerAdmission namespaces this same root by the exact worker
        // name. Keep that layout when moving a singleton into a pool: its key,
        // boot-generation fences and request high-water history must survive.
        let workers = configured
            .endpoints
            .iter()
            .map(|endpoint| {
                RemoteDependencyTransport::from_environment(
                    endpoint.listen,
                    &endpoint.worker_id,
                    &endpoint.worker_spki_sha256,
                    &state,
                )
                .map(Arc::new)
            })
            .collect::<io::Result<Vec<_>>>()?;
        let mut configuration = configured.value();
        configuration["dependency_context"] = json!(context_version);
        let workers = DependencyWorkerPool::new(workers);
        // Bind before any invocation is admitted. The same pool is shared by
        // persistent service operations, so worker readiness survives idle time.
        workers.start()?;
        Ok(Some(Arc::new(Self {
            workers,
            state,
            configuration,
            toolchain: Mutex::new(None),
        })))
    }

    /// The configured pool size, used to bound the edge's remote execution lane.
    #[must_use]
    pub fn worker_count(&self) -> usize {
        self.workers.workers.len()
    }

    /// Stop idle listeners and join any transport drain before the service
    /// releases its coordinator authority or process-wide state lock.
    pub(crate) fn shutdown(&self) -> io::Result<()> {
        self.workers.shutdown()
    }

    /// The connected daemon's pinned workers, for launcher compatibility checks.
    #[must_use]
    pub fn configuration(&self) -> &Value {
        &self.configuration
    }

    /// Connect live worker standby PSI heartbeats to the coordinator's
    /// speculation brownout controller (bead 16.1 / Q006).
    pub(crate) fn attach_speculation_pressure_sink(
        &self,
        coord: Weak<crate::coord::live::CoordLive>,
    ) {
        self.workers.attach_speculation_pressure_sink(coord);
    }

    /// Worst fresh memory/I/O PSI stall permille observed across currently
    /// ready standby workers. Returns `None` when no fresh probe exists.
    #[must_use]
    pub(crate) fn worst_fresh_stall_permille(&self, now: Instant) -> Option<u16> {
        self.workers.worst_fresh_stall_permille(now)
    }

    /// Pull the current worst fresh standby worker PSI signal and apply it to
    /// the coordinator's speculation brownout controller.
    pub(crate) fn sync_speculation_pressure(
        &self,
        coord: &crate::coord::live::CoordLive,
    ) -> Result<
        Option<rabs_scheduler::speculation_brownout::PressureBand>,
        crate::coord::live::SubmissionRefusal,
    > {
        match self.worst_fresh_stall_permille(Instant::now()) {
            Some(stall) => coord
                .apply_speculation_pressure_permille(
                    stall,
                    crate::coord::live::DEFAULT_SPECULATION_SOFT_PRESSURE_PERMILLE,
                    crate::coord::live::DEFAULT_SPECULATION_HARD_PRESSURE_PERMILLE,
                )
                .map(Some),
            None => Ok(None),
        }
    }

    /// Measure the edge host and bind the separate remote isolation contract.
    /// A refusal leaves the caller's original local key untouched.
    /// `None` means the owned complete-toolchain capture is still preparing;
    /// a waiting caller can retry without acquiring execution authority.
    #[allow(clippy::too_many_arguments)]
    pub fn key(
        &self,
        plan: &DependencyActionPlan,
        toolchain: &ToolchainFacts,
        guard: &ToolchainGuard,
        directories: &[DependencyDirectoryFact],
        inputs: &ActionInputManifest,
        build_script_output: Option<&[u8]>,
        argv: &[String],
        canonical: Option<&CanonicalPaths>,
        committed_workspace_inputs: Option<Arc<CommittedWorkspaceInputs>>,
    ) -> Result<Option<(LiveDependencyKey, RemoteInvocation)>, String> {
        if plan.canonical_cargo != canonical.is_some() {
            return Err("remote canonical key requires its retained driver capability".into());
        }
        let workspace = plan.source_kind.is_workspace();
        if let Some(proof) = &committed_workspace_inputs {
            canonical
                .ok_or("committed dependency requires its retained Cargo namespace")?
                .require_committed_dependency_library(plan, proof.policy())?;
            proof.verify_for_policy(proof.policy())?;
        } else if CommittedDependencyPolicy::from_source_kind(plan.source_kind).is_some() {
            return Err(
                "committed dependency key requires its original producer capability".into(),
            );
        } else if matches!(
            plan.source_kind,
            DependencySourceKind::WorkspaceClosedRlib
                | DependencySourceKind::WorkspaceClosedMetadata
                | DependencySourceKind::WorkspaceGeneratedRlib
                | DependencySourceKind::WorkspaceGeneratedMetadata
                | DependencySourceKind::WorkspaceNativeGeneratedRlib
                | DependencySourceKind::WorkspaceNativeGeneratedMetadata
        ) {
            canonical
                .ok_or("closed workspace library requires its retained Cargo graph")?
                .require_workspace_closed_library(plan)?;
        } else if workspace {
            canonical
                .ok_or("workspace execution requires its retained Cargo graph")?
                .require_workspace_execution(plan)?;
        }
        if argv.first().map(String::as_str) != Some(plan.compiler.as_str()) {
            return Err("remote argv does not name the observed compiler".into());
        }
        let physical = match canonical {
            Some(paths) => std::borrow::Cow::Owned(paths.project_plan(plan)?),
            None => std::borrow::Cow::Borrowed(plan),
        };
        guard.verify_unchanged(Path::new(&physical.compiler))?;
        let root = guard.sysroot();
        let visible_root = visible_toolchain_root(guard, canonical)?;
        let shape = if let Some(proof) = &committed_workspace_inputs {
            remote_committed_dependency_shape(
                plan,
                proof.policy(),
                directories,
                proof.dependencies(),
                &visible_root,
            )
        } else {
            match plan.source_kind {
                DependencySourceKind::WorkspaceExecutionOnly => {
                    remote_workspace_execution_shape(plan, directories, &visible_root)
                }
                DependencySourceKind::WorkspaceClosedRlib
                | DependencySourceKind::WorkspaceClosedMetadata
                | DependencySourceKind::WorkspaceGeneratedRlib
                | DependencySourceKind::WorkspaceGeneratedMetadata
                | DependencySourceKind::WorkspaceNativeGeneratedRlib
                | DependencySourceKind::WorkspaceNativeGeneratedMetadata => {
                    remote_closed_workspace_library_shape(plan, directories, &visible_root)
                }
                _ => remote_dependency_shape(plan, directories, &visible_root),
            }
        };
        shape.map_err(|error| error.to_string())?;
        // Derive resource intent before copying a complete compiler tree. An
        // unrepresentable or differently keyed invocation cannot request work.
        dependency_execution_grant(plan, argv)?;
        let empty_loader = remote_empty_loader_directories(plan, &visible_root)
            .map_err(|error| error.to_string())?;
        let physical_empty_loader = physical_paths(&empty_loader, canonical)?;
        let loader_witness = observe_loader_directories(&physical_empty_loader, || false)
            .map_err(|error| format!("original loader directories: {error}"))?;
        let Some(retained) =
            self.retained_toolchain(guard, Path::new(&physical.compiler), canonical)?
        else {
            return Ok(None);
        };
        // Probe the compiler's complete original lookup order. The worker may
        // omit independently witnessed private aliases from its physical probe,
        // but the source observation must preserve loader selection and errors.
        let loader = original_loader_search_paths(plan, canonical)?;
        let runtime = observe_runtime_cohort(
            Path::new(&physical.compiler),
            root,
            &loader,
            Path::new(&physical.out_dir),
        )
        .map_err(|error| format!("edge runtime cohort: {error}"))?;
        let key = if let Some(proof) = &committed_workspace_inputs {
            remote_committed_dependency_key(
                plan,
                proof.policy(),
                toolchain,
                directories,
                proof.dependencies(),
                inputs,
                build_script_output,
                &visible_root,
                &retained.image().identity().sha256,
                &runtime,
            )
        } else {
            let key_builder = match plan.source_kind {
                DependencySourceKind::WorkspaceExecutionOnly => remote_workspace_execution_key,
                DependencySourceKind::WorkspaceClosedRlib
                | DependencySourceKind::WorkspaceClosedMetadata
                | DependencySourceKind::WorkspaceGeneratedRlib
                | DependencySourceKind::WorkspaceGeneratedMetadata
                | DependencySourceKind::WorkspaceNativeGeneratedRlib
                | DependencySourceKind::WorkspaceNativeGeneratedMetadata => {
                    remote_closed_workspace_library_key
                }
                _ => remote_dependency_key,
            };
            key_builder(
                plan,
                toolchain,
                directories,
                inputs,
                build_script_output,
                &visible_root,
                &retained.image().identity().sha256,
                &runtime,
            )
        }
        .map_err(|error| error.to_string())?;
        let runtime_bytes: [u8; 32] = runtime
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| "runtime cohort digest is not SHA-256")?;
        let artifact_roots = directories
            .iter()
            .enumerate()
            .filter(|(_, directory)| !directory.artifacts.is_empty())
            .map(|(index, directory)| DependencyArtifactRoot {
                path: directory.path.clone(),
                prefix: format!("dependencies/{index:04}"),
            })
            .collect();
        let generated_directories =
            rabs_key::live_dependency::generated_input_directories(plan, inputs)
                .map_err(|error| error.to_string())?;
        let context = if workspace {
            DependencyExecContext::new_canonical_workspace_execution(
                execution_mode(plan)?,
                plan.cwd.clone(),
                plan.out_dir.clone(),
                plan.dependency_dirs.clone(),
                empty_loader,
                artifact_roots,
                plan.generated_root.clone(),
                workspace_input_directories(plan, inputs).map_err(|error| error.to_string())?,
                generated_directories.clone(),
                plan.execution_env.clone(),
                runtime_bytes,
            )
        } else if plan.canonical_cargo {
            DependencyExecContext::new_canonical_cargo_with_generated(
                execution_mode(plan)?,
                plan.source_root.clone(),
                plan.cwd.clone(),
                plan.out_dir.clone(),
                plan.dependency_dirs.clone(),
                empty_loader,
                artifact_roots,
                plan.generated_root.clone(),
                plan.execution_env.clone(),
                runtime_bytes,
            )
        } else {
            DependencyExecContext::new_with_generated_artifacts(
                plan.source_root.clone(),
                plan.cwd.clone(),
                visible_root,
                plan.compiler.clone(),
                plan.out_dir.clone(),
                plan.dependency_dirs.clone(),
                empty_loader,
                artifact_roots,
                plan.generated_root.clone(),
                plan.execution_env.clone(),
                runtime_bytes,
            )
        }
        .map_err(|error| error.to_string())?
        .with_execution_mode(execution_mode(plan)?)
        .with_generated_directories(generated_directories)
        .map_err(|error| error.to_string())?
        .with_native_roots(
            plan.native_roots
                .iter()
                .enumerate()
                .map(|(index, path)| {
                    Ok(DependencyNativeRoot {
                        path: path.clone(),
                        prefix: format!("native/{index:04}"),
                        directories: native_input_directories(plan, inputs, index)
                            .map_err(|error| error.to_string())?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?,
        )
        .map_err(|error| error.to_string())?;
        verify_execution_policy(
            plan,
            &key,
            context.execution_mode(),
            committed_workspace_inputs
                .as_ref()
                .map(|proof| proof.policy()),
        )?;
        loader_witness.verify_absence(|| false).map_err(|error| {
            format!("original loader directories changed during keying: {error}")
        })?;
        guard.verify_unchanged(Path::new(&physical.compiler))?;
        retained
            .verify_source(root)
            .map_err(|error| format!("original toolchain changed during keying: {error}"))?;
        let requirements =
            dependency_execution_requirements(plan, argv, &context, retained.image().identity())?;
        let validation = RemoteValidation {
            retained,
            runtime,
            loader: loader_witness,
            execution_mode: context.execution_mode(),
            canonical_cargo: context.canonical_cargo(),
            canonical_owner: canonical.map(|paths| Arc::clone(paths.operation_owner())),
            action_key: key.action_key.clone(),
            committed_workspace_inputs,
        };
        Ok(Some((
            key,
            RemoteInvocation {
                argv: argv.to_vec(),
                context,
                requirements,
                source_demand: SourceDemand::new(directories.iter().flat_map(|directory| {
                    directory
                        .artifacts
                        .iter()
                        .map(|artifact| &artifact.content_digest)
                })),
                validation,
            },
        )))
    }

    fn retained_toolchain(
        &self,
        guard: &ToolchainGuard,
        compiler: &Path,
        canonical: Option<&CanonicalPaths>,
    ) -> Result<Option<Arc<RetainedToolchain>>, String> {
        guard.verify_unchanged(compiler)?;
        if let Some(owner) = canonical.and_then(CanonicalPaths::retained_toolchain) {
            let retained = Arc::new(RetainedToolchain {
                guard: guard.clone(),
                backing: RetainedToolchainBacking::Shared(Arc::clone(owner)),
            });
            retained
                .verify_source(guard.sysroot())
                .map_err(|error| error.to_string())?;
            // Do not pin these leases in the separate remote memo. Otherwise
            // its idle entries could consume every service-pool slot forever.
            return Ok(Some(retained));
        }
        if let Some(paths) = canonical
            && let Some(image) = paths.captured_toolchain()
        {
            let retained = Arc::new(RetainedToolchain {
                guard: guard.clone(),
                backing: RetainedToolchainBacking::CanonicalCaptured {
                    image: Arc::clone(image),
                    _owner: Arc::clone(paths.captured_toolchain_owner()?),
                },
            });
            retained
                .verify_source(guard.sysroot())
                .map_err(|error| error.to_string())?;
            return Ok(Some(retained));
        }
        let key = (compiler.to_path_buf(), guard.sysroot().to_path_buf());
        let retained = {
            // A contended cache is preparation, never authority or an excuse
            // to block the decision lane behind another compiler's scan.
            let mut memo = match self.toolchain.try_lock() {
                Ok(memo) => memo,
                Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err("toolchain retention lock poisoned".into());
                }
            };
            let state = self.state.clone();
            let capture_guard = guard.clone();
            let capture_compiler = compiler.to_path_buf();
            memo.get_or_insert_with(|| ToolchainMemo::new(toolchains::CAPACITY))
                .poll(key.clone(), move |stopped| {
                    if stopped.load(Ordering::Acquire) {
                        return Err("toolchain capture cancelled".into());
                    }
                    capture_guard.verify_unchanged(&capture_compiler)?;
                    let directory =
                        toolchain_staging_directory(&state).map_err(|error| error.to_string())?;
                    let image = capture_toolchain_with_cloner(
                        capture_guard.sysroot(),
                        &directory.path().join("tree"),
                        None,
                        &ToolchainLimits::default(),
                        || stopped.load(Ordering::Acquire),
                        rabs_cas::materialization::try_verified_reflink,
                    )
                    .map_err(|error| format!("capture complete original toolchain: {error}"))?;
                    capture_guard.verify_unchanged(&capture_compiler)?;
                    image
                        .verify_source_unchanged(capture_guard.sysroot(), || {
                            stopped.load(Ordering::Acquire)
                        })
                        .map_err(|error| error.to_string())?;
                    Ok(RetainedToolchain {
                        guard: capture_guard,
                        backing: RetainedToolchainBacking::Captured {
                            image: Arc::new(image),
                            _directory: directory,
                        },
                    })
                })?
        };
        let Some(retained) = retained else {
            return Ok(None);
        };
        // Retain the generation before releasing the cache lock; eviction can
        // never remove its backing while these filesystem checks or a later
        // upload use it. Validate outside the lock so other ready toolchains
        // make progress. Keep all original checks, not just a cached path hit.
        if retained.guard.verify_unchanged(compiler).is_err()
            || retained.verify_source(guard.sysroot()).is_err()
        {
            let mut memo = self
                .toolchain
                .lock()
                .map_err(|_| "toolchain retention lock poisoned")?;
            if let Some(cache) = memo.as_mut() {
                cache.invalidate(&key, &retained);
            }
            return Ok(None);
        }
        guard.verify_unchanged(compiler)?;
        Ok(Some(retained))
    }
}

impl LiveDependencyLane {
    /// A normal sampled cache hit may serve immediately. A service queues both
    /// shared dependency misses and fresh request-owned workspace executions.
    /// Standalone requests reserve their worker immediately. No alternative
    /// creates a local attempt under a remote isolation key.
    #[must_use]
    pub fn decide_remote(
        &self,
        request: LiveDependencyRequest,
        remote: Arc<RemoteDependencies>,
        invocation: RemoteInvocation,
        shared: Option<Arc<SharedRemoteExecutions>>,
    ) -> LiveDecision {
        if let Err(reason) = invocation
            .validation
            .verify_read_closure(&request)
            .and_then(|()| request.verify_toolchain())
        {
            return LiveDecision::PassThrough(reason);
        }
        let request = if request.is_execution_only() {
            // The action key arbitrates active execution ownership only. Every
            // workspace caller needs its own fresh authenticated compiler run;
            // neither an earlier publication nor a waiting peer is its result.
            request
        } else {
            match self.preview(request, Some(&invocation.validation)) {
                Ok(Ok(pending)) => return LiveDecision::Hit(pending),
                Ok(Err(request)) => request,
                Err(reason) => return LiveDecision::PassThrough(format!("serve-fault: {reason}")),
            }
        };
        // Only an existing service-owned execution may share its current
        // private result. Completed flights reject new joins, which keeps
        // ordinary replay and verification sampling on the path above.
        if let Some(executions) = &shared
            && !request.is_execution_only()
            && let Some(subscription) = executions.try_join(&request.key.action_key)
        {
            return queued_decision(PendingSharedRemote::joined(
                Arc::clone(&self.coord),
                request,
                invocation.validation,
                subscription,
                executions,
            ));
        }
        if request.is_execution_only()
            && let Some(executions) = &shared
        {
            // Each accepted workspace request gets its own bounded queue
            // membership. It acquires the action claim and physical worker
            // only when dispatched; matching keys never join another result.
            // This also lets a second same-key caller wait without holding a
            // worker or repeatedly rebuilding its input observations.
            return queued_decision(PendingSharedRemote::starter(
                Arc::clone(executions),
                PendingRemote {
                    lane: self.clone(),
                    request,
                    remote,
                    invocation,
                    reservation: None,
                    action_claim: None,
                },
            ));
        }
        match self.coord.submitted_actor(&request.key.action_key) {
            Ok(Some(_)) => return LiveDecision::InFlight,
            Ok(None) => {}
            Err(error) => return LiveDecision::PassThrough(format!("remote dispatch: {error:?}")),
        }
        let admitted = if shared.is_some() {
            remote
                .workers
                .try_claim(&request.key.action_key)
                .map(|claim| (None, claim))
        } else {
            remote
                .workers
                .try_reserve_for(
                    &request.key.action_key,
                    Some(&invocation.requirements),
                    Some(&invocation.source_demand),
                )
                .map(|(reservation, claim)| (Some(reservation), claim))
        };
        match admitted {
            Ok((reservation, action_claim)) => {
                let pending = PendingRemote {
                    lane: self.clone(),
                    request,
                    remote,
                    invocation,
                    reservation,
                    action_claim: Some(action_claim),
                };
                match shared {
                    Some(executions) => {
                        queued_decision(PendingSharedRemote::starter(executions, pending))
                    }
                    None => LiveDecision::Remote(pending),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => LiveDecision::InFlight,
            Err(error) => LiveDecision::PassThrough(format!("remote worker: {error}")),
        }
    }
}

fn queued_decision(offer: io::Result<PendingSharedRemote>) -> LiveDecision {
    match offer {
        Ok(pending) => LiveDecision::SharedRemote(pending),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => LiveDecision::InFlight,
        Err(error) => LiveDecision::PassThrough(format!("remote queue admission: {error}")),
    }
}

/// Action ownership retained through publication or request-owned capture.
/// Standalone offers own a worker; service offers receive one at dispatch.
/// A queued workspace request claims its action key only when reaching the
/// FIFO head, preserving fresh serial attempts for matching request keys.
#[derive(Debug)]
pub struct PendingRemote {
    lane: LiveDependencyLane,
    request: LiveDependencyRequest,
    remote: Arc<RemoteDependencies>,
    invocation: RemoteInvocation,
    reservation: Option<PoolReservation>,
    action_claim: Option<PendingActionClaim>,
}

impl PendingRemote {
    #[must_use]
    pub fn action_key(&self) -> &TypedDigest {
        &self.request.key.action_key
    }

    /// Run only on an owned bounded execution thread. The transport must
    /// already have a wrapper's private-execution acknowledgment. A shared
    /// flight supplies its action token, never one subscriber's cancellation.
    pub fn execute(self, cancellation: OperationCancellation) -> RemoteResult {
        match self.execute_inner(cancellation) {
            Ok(pending) => RemoteResult::Ready(pending),
            Err((reason, execution_finished)) => RemoteResult::Failed {
                reason,
                execution_finished,
            },
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_inner(
        self,
        cancellation: OperationCancellation,
    ) -> Result<PendingRemoteInstall, (String, bool)> {
        let Self {
            lane,
            request,
            remote,
            invocation,
            reservation,
            action_claim,
        } = self;
        let settled = |reason: String| (reason, true);
        let _action_claim = action_claim
            .ok_or_else(|| settled("remote action has no admitted action claim".into()))?;
        let reservation = reservation
            .ok_or_else(|| settled("remote action has no admitted worker reservation".into()))?;
        if cancellation.is_cancelled() {
            return Err(settled(
                "remote execution cancelled before preparation".into(),
            ));
        }
        verify_request(&request).map_err(settled)?;
        invocation.validation.verify(&request).map_err(settled)?;
        let retained = Arc::clone(&invocation.validation.retained);
        let paths = request
            .package
            .files
            .iter()
            .map(|(path, _, _)| path.clone())
            .collect::<Vec<_>>();
        // Capture the complete keyed candidate inventory only after private
        // execution was accepted, on this bounded blocking lane. The observer
        // checks every byte digest and both inventory fences; the upload then
        // owns these bytes without reopening the caller's mutable target tree.
        let dependency_artifacts = request
            .dependencies
            .retained_artifacts(|| cancellation.is_cancelled())
            .map_err(settled)?;
        let mut upload = SourceUpload::from_snapshot(
            Arc::clone(&request.package.snapshot),
            PACKAGE_ROOT,
            &paths,
        )
        .map_err(|error| settled(error.to_string()))?;
        if request.plan.generated_root.is_some() {
            let generated_paths = request
                .package
                .generated_files
                .iter()
                .map(|(path, _, _)| path.clone())
                .collect::<Vec<_>>();
            upload = upload
                .with_generated_snapshot(
                    Arc::clone(&request.package.snapshot),
                    GENERATED_ROOT,
                    &generated_paths,
                )
                .map_err(|error| settled(format!("prepare generated inputs: {error}")))?;
        }
        for (index, native) in request.package.native.iter().enumerate() {
            let paths = native
                .files
                .iter()
                .map(|(path, _, _)| path.clone())
                .collect::<Vec<_>>();
            upload = upload
                .with_native_snapshot(
                    Arc::clone(&request.package.snapshot),
                    &native_snapshot_root(index),
                    &paths,
                )
                .map_err(|error| settled(format!("prepare native inputs: {error}")))?;
        }
        let upload = upload
            .with_retained_dependency_artifacts(dependency_artifacts)
            .map_err(|error| settled(error.to_string()))?;
        let mut execution = failover::deliver(
            &lane,
            &request,
            &remote,
            &invocation,
            &retained,
            upload,
            reservation,
            cancellation.clone(),
        )?;
        // Immutable inputs span every bounded placement attempt. The returned
        // owner retains its successful reservation through capture/publication.
        drop(retained);
        let delivery = &execution.delivery;
        let wire = &execution.wire;
        let continuation = execution.continuation.as_ref();
        let owned = &mut execution.owned;
        let attempt = owned
            .attempt
            .as_ref()
            .ok_or_else(|| ("delivery lost its admitted attempt".to_owned(), false))?;
        verify_live_receipt(delivery, wire, attempt.authority.as_ref(), continuation).map_err(
            |reason| {
                (
                    format!(
                        "{reason}; retained remote recovery directory: {}",
                        execution.directory.path().display(),
                    ),
                    false,
                )
            },
        )?;
        owned.execution_finished = true;
        // Complete execution is distinct from remote ACK confirmation. Keep a
        // verified delivery for acknowledgment-only reconciliation when needed.
        execution
            .directory
            .delivery_finished(delivery.acknowledgments_confirmed);
        if cancellation.is_cancelled() {
            return Err(settled(
                "remote execution interest ended after private execution".into(),
            ));
        }
        let attempt = owned
            .attempt
            .as_mut()
            .ok_or_else(|| ("delivery lost its admitted attempt".to_owned(), false))?;
        let (_, stdout) = read_stable(
            &delivery.directory.join("diagnostics/stdout"),
            MAX_TRANSCRIPT_BYTES as u64,
        )
        .map_err(|error| settled(format!("remote stdout: {error}")))?;
        let (_, stderr) = read_stable(
            &delivery.directory.join("diagnostics/stderr"),
            MAX_TRANSCRIPT_BYTES as u64,
        )
        .map_err(|error| settled(format!("remote stderr: {error}")))?;
        let exit_code = delivery.receipt["exit_code"]
            .as_i64()
            .and_then(|code| i32::try_from(code).ok());
        let report = CompletionReport {
            exit_code,
            signal: None,
            stdout,
            stderr,
        };
        // A closed view may reject include_str! of an external host file which
        // stock rustc can read. A failed private compile therefore falls back
        // only after verified drain; it never replaces the stock diagnostics.
        if report.exit_code != Some(0) || !delivery.receipt["stop_reason"].is_null() {
            return Err(settled(
                "private remote compiler did not finish successfully".into(),
            ));
        }
        invocation
            .validation
            .verify(&attempt.request)
            .map_err(settled)?;
        let mut captured = attempt
            .capture_result(
                &report,
                &delivery.directory.join("artifacts"),
                Some(&delivery.receipt),
            )
            .map_err(settled)?;
        // No wrapper waits on an acknowledgment here, and request-owned
        // delivery installs from these objects without publishing them.
        attempt.store_captured(&mut captured).map_err(settled)?;
        let manifest = captured.offer.manifest.clone();
        let manifest_key = captured.manifest_key.clone();
        let canonical_transcript =
            canonicalize_compiler_transcript(&report.stderr, &attempt.request.plan)
                .map_err(|e| settled(e.to_owned()))?;
        // Capture streams can take time. Recheck the complete original dataset
        // and measured runtime after them, before crossing publication.
        invocation
            .validation
            .verify(&attempt.request)
            .map_err(settled)?;
        // Output lengths come from the verified delivery, while identities
        // come from captured CAS bytes. Remote delivery inode signatures are
        // deliberately absent from captured.known and must stay that way.
        let produced = captured_outputs(&manifest, &delivery.receipt["artifact_manifest"]);
        let producer_process = attempt.authority.as_ref().map(|authority| WorkerProcess {
            boot: authority.worker_boot_generation,
            incarnation: authority.worker_incarnation_id,
        });
        let result = if attempt.request.is_execution_only() {
            let result = RequestOwnedResult::new(captured, attempt, delivery, wire, continuation)
                .map_err(settled)?;
            // No H011 offer, transcript index, winner or verification sample is
            // written. Retire the dispatch before releasing the worker, while
            // the affine capture owner keeps every result object pinned.
            attempt.settle_checked().map_err(settled)?;
            RemoteInstallAuthority::RequestOwned(Box::new(result))
        } else {
            let (outcome, _) = attempt.publish_captured(captured).map_err(settled)?;
            if !matches!(
                outcome,
                CompletionOutcome::Committed | CompletionOutcome::Verified
            ) {
                return Err(settled(format!("remote publication: {outcome:?}")));
            }
            // A shared result outlives its producer. Require durable attempt
            // retirement before any subscriber can receive that custody.
            attempt.settle_checked().map_err(settled)?;
            RemoteInstallAuthority::Published
        };
        // AdmittedRemote's session owner drops on return, after result custody and
        // before waiting for permission to write any caller destination. Retain
        // only immutable result custody and this subscriber's input witnesses;
        // the settled execution attempt is not an installation owner.
        let ready = PendingRemoteInstall {
            coord: Arc::clone(&attempt.coord),
            request: attempt.request.clone(),
            output: Arc::new(RemoteOutput {
                manifest,
                manifest_key,
                canonical_transcript,
            }),
            validation: invocation.validation,
            result,
        };
        // Only the actual successful reservation learns these advisory hints,
        // after result custody and durable retirement. Never turn cancellation,
        // a failed capture/publication or an uncertain worker into locality.
        if !cancellation.is_cancelled()
            && let Some(process) = producer_process
        {
            execution.remember_produced_outputs(process, &produced, Instant::now());
        }
        Ok(ready)
    }
}

/// A standalone compiler normally needs one implicit slot, but an explicit
/// -Z threads=N frontend needs an N-slot worker-local jobserver to use its
/// requested parallelism. NUM_JOBS is a keyed compiler environment value,
/// not a per-action resource request; dispatcher descriptors cannot cross hosts.
///
/// This is resource intent, not admission. The worker still caps it to its own
/// reported slots, obtains the existing weighted host lease and supplies only
/// grant-1 transferable tokens. No token is acquired while inputs transfer.
/// Only the shared metadata/archive class and modeled options can request
/// resources; implicit host thread counts still require another policy.
fn dependency_execution_grant(plan: &DependencyActionPlan, argv: &[String]) -> Result<u32, String> {
    execution_mode(plan)?;
    let options = if plan.source_kind.is_workspace() {
        rabs_key::output_derivation::check_workspace_output_options(&plan.invocation)
    } else {
        rabs_key::output_derivation::check_dependency_output_options(&plan.invocation)
    };
    options.map_err(|error| error.to_string())?;
    let presented = rabs_key::invocation::parse(argv, None)
        .map_err(|error| format!("remote resource invocation: {error:?}"))?;
    if argv.first().map(String::as_str) != Some(plan.compiler.as_str())
        || presented.canonical_bytes() != plan.invocation.canonical_bytes()
    {
        return Err("remote execution argv differs from the keyed invocation".into());
    }
    let mut grant = 1;
    for (name, value) in &plan.invocation.unstable {
        if name == "threads" {
            // The shared output adapter above validates every occurrence,
            // including an invalid one later overridden. Preserve rustc's
            // ordered last-value semantics, without rewriting any argument.
            grant = value
                .as_deref()
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|count| *count != 0)
                .ok_or("remote frontend threads require an explicit positive count")?;
        }
    }
    Ok(grant)
}

/// Construct the exact request saved for recovery, authenticated on the wire
/// and checked against the completed delivery receipt. Resource selection must
/// happen here, never by mutating an already journaled or dispatched request.
fn dependency_execution_request(
    plan: &DependencyActionPlan,
    argv: &[String],
    context: &DependencyExecContext,
    source_manifest: Value,
    toolchain: &ToolchainIdentity,
    request_id: u64,
) -> Result<Value, String> {
    let mut request = dependency_execution_requirements(plan, argv, context, toolchain)?;
    request["kind"] = json!("canonical-exec");
    request["request_id"] = json!(request_id);
    request["source_manifest"] = source_manifest;
    request["artifacts"]["unit"] = json!(format!("dependency-{request_id:016x}"));
    Ok(request)
}

/// The same immutable capability fields drive placement and the eventual
/// wire request. This value deliberately has no request ID, artifact unit,
/// source authority, session grant or execution lease; it cannot be dispatched.
fn dependency_execution_requirements(
    plan: &DependencyActionPlan,
    argv: &[String],
    context: &DependencyExecContext,
    toolchain: &ToolchainIdentity,
) -> Result<Value, String> {
    let grant = dependency_execution_grant(plan, argv)?;
    let host = DependencyExecutionHost::from_rustc_host(&plan.host_triple)
        .ok_or("remote dependency compiler host requires a supported native Linux ISA")?;
    if context.execution_mode() != execution_mode(plan)?
        || context.canonical_cargo() != plan.canonical_cargo
        || context.workspace_execution_only() != plan.source_kind.is_workspace()
        || context.generated_root() != plan.generated_root.as_deref()
        || context
            .native_roots()
            .iter()
            .map(|root| &root.path)
            .ne(plan.native_roots.iter())
    {
        return Err(
            "worker context does not enforce this dependency output and generated-input contract"
                .into(),
        );
    }
    Ok(json!({
        "program":plan.compiler, "args":argv[1..],
        "jobserver_grant":grant,
        "source_manifest":null,
        "toolchain_transfer":TOOLCHAIN_TRANSFER_VERSION,
        "toolchain_identity":toolchain_identity_value(toolchain),
        "artifacts":{"files":plan.output_names()},
        "dependency_context":context_value(context),
        "dependency_execution_host":host.as_str(),
    }))
}

fn context_value(context: &DependencyExecContext) -> Value {
    let mut value = json!({
        "version":context.version(),
        "execution_mode":context.execution_mode().as_str(),
        "source_root":context.source_root(), "cwd":context.cwd(),
        "generated_root":context.generated_root(),
        "generated_directories":context.generated_directories(),
        "toolchain_root":context.toolchain_root(), "compiler":context.compiler(),
        "out_dir":context.out_dir(), "dependency_dirs":context.dependency_dirs(),
        "loader_dirs":context.loader_dirs(),
        "artifact_roots":context.artifact_roots().iter().map(|root| json!({
            "path":root.path, "prefix":root.prefix,
        })).collect::<Vec<_>>(),
        "env":context.env(), "runtime_cohort_sha256":hex(context.runtime_cohort_sha256()),
    });
    if context.workspace_execution_only() {
        value["source_directories"] = json!(context.source_directories());
    }
    if !context.native_roots().is_empty() {
        value["native_roots"] = json!(
            context
                .native_roots()
                .iter()
                .map(|root| json!({
                    "path":root.path, "prefix":root.prefix, "directories":root.directories,
                }))
                .collect::<Vec<_>>()
        );
    }
    value
}

/// Release the exact session even if admission, upload, capture or publication
/// fails. A stale owner cannot end a later incarnation's session.
#[derive(Debug)]
struct LiveWorkerSession {
    coord: Arc<CoordLive>,
    offer: WorkerSessionOffer,
    started: u64,
    released: bool,
}

impl LiveWorkerSession {
    fn release_checked(&mut self) -> Result<(), String> {
        if self.released {
            return Ok(());
        }
        if !self.coord.release_worker_session(
            &self.offer.worker_peer_id,
            self.offer.incarnation,
            self.started,
        )? {
            return Err("the exact live worker session could not be released".into());
        }
        self.released = true;
        Ok(())
    }
}

impl Drop for LiveWorkerSession {
    fn drop(&mut self) {
        let _ = self.release_checked();
    }
}

/// Unwind/cancellation defaults to uncertainty. Only the verified receiver can
/// establish that no execution started or that its complete process tree ended.
#[derive(Debug)]
struct AdmittedRemote {
    attempt: Option<ExecutionAttempt>,
    session: Option<LiveWorkerSession>,
    execution_finished: bool,
    retry_admission_failed: bool,
}

impl AdmittedRemote {
    /// Only the returned transport's typed no-execution outcome authorizes
    /// this transition. Keep the actor and its generation while retiring the
    /// exact prior attempt/lease and session before another worker is selected.
    fn prepare_retry(&mut self) -> Result<(), String> {
        if !self.execution_finished || self.retry_admission_failed {
            return Err("remote retry lacks confirmed before-execution ownership".into());
        }
        if let Some(session) = self.session.as_mut() {
            self.retry_admission_failed = true;
            self.attempt
                .as_mut()
                .ok_or("remote retry lost its admitted action")?
                .prepare_retry()?;
            session.release_checked()?;
            self.session = None;
            self.retry_admission_failed = false;
        } else if !self
            .attempt
            .as_ref()
            .is_some_and(ExecutionAttempt::retry_is_settleable)
        {
            self.retry_admission_failed = true;
            return Err("remote retry lost its prepared action lineage".into());
        }
        // A subsequent connection can fail before its admission callback. In
        // that case the retained retry-ready owner has no new session to end.
        Ok(())
    }

    fn settle_checked(&mut self) -> Result<(), String> {
        if !self.execution_finished || self.retry_admission_failed {
            return Err("remote failure retains unresolved attempt ownership".into());
        }
        self.attempt
            .as_mut()
            .ok_or("remote failure lost its admitted action")?
            .settle_checked()?;
        if let Some(session) = self.session.as_mut() {
            session.release_checked()?;
            self.session = None;
        }
        Ok(())
    }
}

impl Drop for AdmittedRemote {
    fn drop(&mut self) {
        if (!self.execution_finished || self.retry_admission_failed)
            && let Some(attempt) = self.attempt.as_mut()
        {
            attempt.abandon();
        }
    }
}

#[cfg(test)]
mod session_release_tests {
    use super::*;
    use crate::janitor::store::mount_and_reconcile;
    use rabs_protocol::generation::{WorkerBootGeneration, WorkerIncarnationId};
    use rabs_protocol::wire_time::PeerId;

    #[test]
    fn stale_session_cannot_supply_checked_retry_release_or_clear_replacement() {
        let directory = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(&directory.path().join("cas")).unwrap());
        let coord = Arc::new(CoordLive::with_cas(cas));
        coord
            .acquire_boot_authority("remote-retry-session-tests")
            .unwrap();
        coord.mark_up();
        let offer = WorkerSessionOffer {
            worker_peer_id: PeerId("37".repeat(32)),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(9),
            reenrollment_proof: None,
        };
        let started = coord.admit_worker_session(&offer).unwrap().1.unwrap();
        let mut stale = LiveWorkerSession {
            coord: Arc::clone(&coord),
            offer: offer.clone(),
            started,
            released: false,
        };
        assert!(
            coord
                .release_worker_session(&offer.worker_peer_id, offer.incarnation, started)
                .unwrap()
        );
        let replacement = coord.admit_worker_session(&offer).unwrap().1.unwrap();
        assert_ne!(replacement, started);
        assert!(stale.release_checked().is_err());
        drop(stale);
        // Both the explicit retry gate and best-effort Drop name the stale
        // exact session. The replacement remains available for its true owner.
        assert!(
            coord
                .release_worker_session(&offer.worker_peer_id, offer.incarnation, replacement)
                .unwrap()
        );
    }
}

fn verify_request(request: &LiveDependencyRequest) -> Result<(), String> {
    request.verify_toolchain()?;
    let physical = request.io_plan()?;
    verify_package_generation(&request.package, &physical)?;
    request.dependencies.verify_unchanged()
}

fn verify_package_generation(
    package: &super::PackageFacts,
    plan: &DependencyActionPlan,
) -> Result<(), String> {
    package
        .verify_unchanged(Path::new(&plan.source_root))
        .and_then(|()| package.verify_generated_disjoint(plan))
        .map_err(|reason| format!("captured dependency inputs changed: {reason}"))
}

/// The plan has already rejected ambiguous loader entries. Keep their exact
/// spelling and order, including non-toolchain roots whose absence is guarded.
fn original_loader_search_paths(
    plan: &DependencyActionPlan,
    canonical: Option<&CanonicalPaths>,
) -> Result<Vec<PathBuf>, String> {
    let paths = plan
        .execution_env
        .iter()
        .find(|(name, _)| name == "LD_LIBRARY_PATH")
        .filter(|(_, value)| !value.is_empty())
        .map(|(_, value)| value.split(':').map(str::to_owned).collect::<Vec<_>>())
        .unwrap_or_default();
    Ok(physical_paths(&paths, canonical)?
        .into_iter()
        .map(PathBuf::from)
        .collect())
}

/// Project only coordinator I/O names. These paths never enter a key, upload
/// context, compiler argv or environment. Every translation revalidates the
/// driver-owned roots and refuses symlink aliases through CanonicalPaths.
fn physical_paths(
    paths: &[String],
    canonical: Option<&CanonicalPaths>,
) -> Result<Vec<String>, String> {
    paths
        .iter()
        .map(|path| match canonical {
            Some(mapping) => mapping
                .physical(Path::new(path))?
                .into_os_string()
                .into_string()
                .map_err(|_| "non-UTF-8 canonical backing path".to_owned()),
            None => Ok(path.clone()),
        })
        .collect()
}

fn visible_toolchain_root(
    guard: &ToolchainGuard,
    canonical: Option<&CanonicalPaths>,
) -> Result<String, String> {
    let root = guard.sysroot();
    if let Some(paths) = canonical {
        if paths.logical(root)? != Path::new("/__rabs/toolchain") {
            return Err("observed compiler is outside the captured canonical toolchain".into());
        }
        Ok("/__rabs/toolchain".into())
    } else {
        root.to_str()
            .map(str::to_owned)
            .ok_or_else(|| "non-UTF-8 original toolchain root".into())
    }
}

fn verify_runtime(request: &LiveDependencyRequest, expected: &TypedDigest) -> Result<(), String> {
    // Runtime observation is separate from the dependency inventory. The
    // installer's final inventory check excludes only this action's exact
    // declared outputs and still detects changed inputs after those writes.
    request.verify_toolchain()?;
    let root = request.toolchain.sysroot();
    let physical = request.io_plan()?;
    let loader = original_loader_search_paths(&request.plan, request.canonical_paths.as_deref())?;
    let actual = observe_runtime_cohort(
        Path::new(&physical.compiler),
        root,
        &loader,
        Path::new(&physical.out_dir),
    )
    .map_err(|error| format!("edge runtime revalidation: {error}"))?;
    if &actual != expected {
        return Err("edge runtime changed during remote dependency execution".into());
    }
    request.verify_toolchain()
}

fn verify_receipt(
    delivery: &Delivery,
    wire: &Value,
    authority: Option<&AttemptAuthority>,
) -> Result<(), String> {
    if delivery.receipt["resumed"] == true {
        return Err("verified delivery does not bind the live authenticated attempt".into());
    }
    verify_attempt_receipt(delivery, wire, authority)
}

/// A generic operator resume never acquires live publication authority. Only
/// private evidence captured by this still-owned attempt's interrupted receive
/// can bridge the original execution to its exact result-only continuation.
fn verify_live_receipt(
    delivery: &Delivery,
    wire: &Value,
    authority: Option<&AttemptAuthority>,
    continuation: Option<&SealedResult>,
) -> Result<(), String> {
    if let Some(sealed) = continuation {
        sealed
            .verify_delivery(delivery, wire)
            .map_err(|error| format!("sealed result continuation: {error}"))?;
        verify_attempt_receipt(delivery, wire, authority)
    } else {
        verify_receipt(delivery, wire, authority)
    }
}

fn verify_attempt_receipt(
    delivery: &Delivery,
    wire: &Value,
    authority: Option<&AttemptAuthority>,
) -> Result<(), String> {
    let authority = authority.ok_or("remote delivery has no execution authority")?;
    let receipt = &delivery.receipt;
    let request_digest = hex(&Sha256::digest(
        serde_json::to_vec(wire).map_err(|error| error.to_string())?,
    ));
    let incarnation = format!("{:032x}", authority.worker_incarnation_id.0);
    if receipt["transport_authenticated"] != true
        || receipt["request_id"] != wire["request_id"]
        || receipt["request_sha256"].as_str() != Some(request_digest.as_str())
        || receipt["worker_spki_sha256"].as_str() != Some(authority.worker_peer_id.0.as_str())
        || receipt["boot_generation"].as_u64() != Some(authority.worker_boot_generation.0)
        || receipt["incarnation"].as_str() != Some(incarnation.as_str())
    {
        return Err("verified delivery does not bind the live authenticated attempt".into());
    }
    Ok(())
}

/// No caller output was touched by either alternative.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum RemoteResult {
    /// Complete private result awaiting a second, manifest-specific consent.
    Ready(PendingRemoteInstall),
    /// Local fallback is permitted only when execution_finished is true.
    Failed {
        reason: String,
        execution_finished: bool,
    },
}

/// A fresh, authenticated, successfully drained execution's immutable output
/// custody. Its private constructor is reached only through the remote receipt
/// boundary. It is neither cloneable nor serializable and grants no action
/// publication, cache lookup, evidence append or recovery execution authority.
#[derive(Debug)]
pub(in crate::coord) struct RequestOwnedResult {
    captured: CapturedLocalResult,
}

impl RequestOwnedResult {
    fn new(
        captured: CapturedLocalResult,
        attempt: &ExecutionAttempt,
        delivery: &Delivery,
        wire: &Value,
        continuation: Option<&SealedResult>,
    ) -> Result<Self, String> {
        if !attempt.request.is_execution_only()
            || !attempt.request.plan.canonical_cargo
            || attempt.request.canonical_paths.is_none()
            || attempt.remote_validation.is_none()
            || delivery.receipt["exit_code"] != 0
            || !delivery.receipt["stop_reason"].is_null()
        {
            return Err(
                "request-owned result requires a successful canonical workspace execution".into(),
            );
        }
        verify_live_receipt(delivery, wire, attempt.authority.as_ref(), continuation)?;
        if attempt.authority.as_ref() != Some(&captured.offer.authority) {
            return Err("request-owned result differs from the admitted execution".into());
        }
        let result = Self { captured };
        result.verify_binding(&attempt.key, &result.captured.manifest_key)?;
        Ok(result)
    }

    pub(in crate::coord) fn manifest(&self) -> &CanonicalActionResultManifest {
        &self.captured.offer.manifest
    }

    pub(in crate::coord) fn authority(&self) -> &AttemptAuthority {
        &self.captured.offer.authority
    }

    pub(in crate::coord) fn verify_binding(
        &self,
        action_key: &TypedDigest,
        manifest_key: &str,
    ) -> Result<(), String> {
        let offer = &self.captured.offer;
        if &offer.authority.action_key != action_key
            || &offer.manifest.action_key != action_key
            || self.captured.manifest_key != manifest_key
            || rabs_cas::metadata_store::digest_key(&offer.manifest_id.0) != manifest_key
            || super::object_id(&rabs_cas::manifest_codec::encode_manifest_v1(
                &offer.manifest,
            ))? != offer.manifest_id.0
        {
            return Err(
                "request-owned output identity differs from the acknowledged capture".into(),
            );
        }
        Ok(())
    }
}

#[derive(Debug)]
enum RemoteInstallAuthority {
    Published,
    RequestOwned(Box<RequestOwnedResult>),
}

impl RemoteInstallAuthority {
    /// Sharing consumes only current published-result custody. An affine
    /// workspace capture cannot acquire publication or replay authority here.
    fn into_shared_output(self, output: Arc<RemoteOutput>) -> Result<Arc<RemoteOutput>, String> {
        match self {
            Self::Published => Ok(output),
            Self::RequestOwned(_) => {
                Err("fresh workspace execution cannot enter a shared result flight".into())
            }
        }
    }
}

#[cfg(test)]
mod request_owned_tests;

/// Captured bytes shared only by subscribers enrolled in the producing flight.
/// The published CAS roots retain artifacts; this owner keeps their exact
/// manifest and transcript without copying the transcript for every delivery.
#[derive(Debug)]
struct RemoteOutput {
    manifest: CanonicalActionResultManifest,
    manifest_key: String,
    canonical_transcript: Vec<u8>,
}

impl RemoteOutput {
    fn verify_binding(&self, request: &LiveDependencyRequest) -> Result<(), String> {
        if self.manifest.action_key != request.key.action_key
            || self.manifest.canonical_descriptor_digest != request.key.descriptor_digest
        {
            return Err("remote result differs from the subscriber's action descriptor".into());
        }
        Ok(())
    }

    fn has_nonempty_metadata(&self) -> bool {
        let Ok(empty) = super::object_id(b"") else {
            return false;
        };
        let mut metadata = self
            .manifest
            .logical_outputs
            .iter()
            .filter(|output| output.role == OutputRole::ProvisionalMetadata);
        metadata
            .next()
            .is_some_and(|output| output.object.0 != empty)
            && metadata.all(|output| output.object.0 != empty)
    }
}

/// A successful current producer, not an arbitrary cache-read capability.
/// Dependency results have H011 publication; workspace results carry only
/// affine custody of this request's fresh verified execution. Both wait for
/// the same wrapper's manifest-specific acknowledgment before target writes.
#[derive(Debug)]
pub struct PendingRemoteInstall {
    coord: Arc<CoordLive>,
    request: LiveDependencyRequest,
    output: Arc<RemoteOutput>,
    validation: RemoteValidation,
    result: RemoteInstallAuthority,
}

impl PendingRemoteInstall {
    #[must_use]
    pub fn action_key(&self) -> &TypedDigest {
        &self.request.key.action_key
    }

    #[must_use]
    pub fn capture(&self) -> &str {
        &self.output.manifest_key
    }

    /// Notification is available only after the actual compiler has completed:
    /// a dependency result has published, while a workspace result retains its
    /// affine execution custody. Neither grants unfinished-producer authority.
    #[must_use]
    pub fn supports_metadata(&self) -> bool {
        if self.request.plan.source_kind == DependencySourceKind::WorkspaceTerminalMetadata {
            return false;
        }
        let owns_result = match &self.result {
            RemoteInstallAuthority::Published => !self.request.is_execution_only(),
            RemoteInstallAuthority::RequestOwned(_) => self.request.is_execution_only(),
        };
        // Successful workspace binary/test checks can declare and announce an
        // intentionally empty .rmeta. Preserve those exact outputs through the
        // whole-result protocol: they cannot pass the nonempty readiness gate.
        // Use the captured content identity, never a crate-name/path heuristic.
        owns_result && self.output.has_nonempty_metadata()
    }

    /// Called only after the wrapper acknowledges this exact captured result.
    /// Dependency publication gates remain active. An execution-only workspace
    /// result uses its consumed request owner and never enters cache serving.
    #[must_use]
    pub fn install(self) -> InstallResult {
        self.install_inner(None)
    }

    /// Forward one exact metadata/dep-info transcript prefix after its files are
    /// verified in place, then return only the suffix on successful completion.
    /// Callback failure and all later faults permanently prohibit local fallback.
    #[must_use]
    pub fn install_with_metadata(
        self,
        mut metadata_ready: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> InstallResult {
        self.install_inner(Some(&mut metadata_ready))
    }

    fn install_inner(self, mut metadata_ready: Option<MetadataReadyCallback<'_>>) -> InstallResult {
        let request = &self.request;
        if let Err(reason) = self
            .output
            .verify_binding(request)
            .and_then(|()| verify_request(request))
            .and_then(|()| self.validation.verify(request))
        {
            return InstallResult::Declined(reason);
        }
        let plan = &request.plan;
        let physical = match request.io_plan() {
            Ok(physical) => physical,
            Err(reason) => return InstallResult::Declined(reason),
        };
        let expected = match request.installation_outputs() {
            Ok(expected) => expected,
            Err(reason) => return InstallResult::Declined(reason),
        };
        let transcript = render_compiler_transcript(&self.output.canonical_transcript, plan);
        let prefix_len = if metadata_ready.is_some() && self.supports_metadata() {
            match metadata_replay_prefix_len(&transcript, plan) {
                Ok(prefix) => prefix,
                Err(reason) => return InstallResult::Declined(reason.into()),
            }
        } else {
            None
        };
        let published = matches!(&self.result, RemoteInstallAuthority::Published);
        let mut metadata_exposed = false;
        let mut verified_head = Vec::new();
        let mut notify = |files: &[PathBuf]| -> Result<(), String> {
            // The complete reserved head is already visible, even if an
            // input check or the exact wrapper acknowledgment subsequently fails.
            metadata_exposed = true;
            verify_request(request)?;
            verified_head = verify_metadata_head(plan, &self.output.manifest, files)?;
            self.validation.verify(request)?;
            verify_request(request)?;
            if published {
                super::remember_committed_metadata(
                    &self.coord,
                    request,
                    &self.output.manifest,
                    &self.output.manifest_key,
                    &verified_head,
                    Some(&self.validation),
                )?;
            }
            for output in &verified_head {
                output.verify_generation()?;
            }
            let callback = metadata_ready.as_mut().ok_or("missing metadata receiver")?;
            callback(&transcript[..prefix_len.ok_or("missing metadata prefix")?])
        };
        let installed_result = match self.result {
            RemoteInstallAuthority::Published => {
                if prefix_len.is_some() {
                    self.coord.serve_produced_result_with_metadata(
                        &request.key.action_key,
                        &self.output.manifest_key,
                        Path::new(&physical.out_dir),
                        &expected,
                        now_micros(),
                        Some(&mut notify),
                    )
                } else {
                    self.coord.serve_produced_result(
                        &request.key.action_key,
                        &self.output.manifest_key,
                        Path::new(&physical.out_dir),
                        &expected,
                        now_micros(),
                    )
                }
            }
            RemoteInstallAuthority::RequestOwned(captured) => {
                match self.coord.install_request_owned_result(
                    *captured,
                    &request.key.action_key,
                    &self.output.manifest_key,
                    Path::new(&physical.out_dir),
                    &expected,
                    || verify_request(request).and_then(|()| self.validation.verify(request)),
                    if prefix_len.is_some() {
                        Some(&mut notify)
                    } else {
                        None
                    },
                ) {
                    Ok(files) => Ok(ServeOutcome::Served { files }),
                    Err(RequestOwnedInstallError::Declined(reason)) => {
                        return InstallResult::Declined(reason);
                    }
                    Err(RequestOwnedInstallError::Fault(reason)) => {
                        return install_fault(reason, metadata_exposed);
                    }
                    Err(RequestOwnedInstallError::MetadataExposed(reason)) => {
                        return InstallResult::ExposedFault(reason);
                    }
                }
            }
        };
        match installed_result {
            Ok(ServeOutcome::Served { files }) => {
                if files.len() != self.output.manifest.logical_outputs.len() {
                    return install_fault(
                        "remote installed output set is incomplete".into(),
                        metadata_exposed,
                    );
                }
                let mut installed = Vec::new();
                for path in files {
                    let output = match committed_output(&self.output.manifest, &path) {
                        Ok(output) => output,
                        Err(reason) => return install_fault(reason, metadata_exposed),
                    };
                    if output.role != OutputRole::DepInfo {
                        match output_after_metadata(&path, &output.object.0, &verified_head) {
                            Ok(output) => installed.push(output),
                            Err(reason) => return install_fault(reason, metadata_exposed),
                        }
                    }
                }
                if let Err(reason) = self.validation.verify(request) {
                    return install_fault(reason, metadata_exposed);
                }
                let result = super::finish_installation(
                    &request.dependencies,
                    &request.package,
                    &physical,
                    transcript[if metadata_exposed {
                        prefix_len.unwrap_or(0)
                    } else {
                        0
                    }..]
                        .to_vec(),
                    installed,
                );
                if published
                    && let Err(reason) = super::remember_committed_installation(
                        &self.coord,
                        request,
                        &self.output.manifest,
                        &self.output.manifest_key,
                        &result,
                        Some(&self.validation),
                    )
                {
                    return install_fault(reason, metadata_exposed);
                }
                match result {
                    InstallResult::Fault(reason) => install_fault(reason, metadata_exposed),
                    result => result,
                }
            }
            Ok(other) if metadata_exposed => {
                InstallResult::ExposedFault(format!("remote install: {other:?}"))
            }
            Ok(other) => InstallResult::Declined(format!("remote install: {other:?}")),
            Err(error) => {
                metadata_exposed |= matches!(error, ServeError::MetadataExposed { .. });
                install_fault(format!("remote install: {error}"), metadata_exposed)
            }
        }
    }
}

#[cfg(test)]
mod worker_pool_tests {
    use super::*;
    use crate::coord::remote_dependency_transport::locality::ProducedObject;
    use rabs_asupersync::worker_transport::TlsFiles;
    use rabs_key::typed_digest::compute;
    use rabs_sandbox::toolchain_transfer::TOOLCHAIN_FILE_REUSE_VERSION;

    #[cfg(target_os = "linux")]
    #[test]
    fn toolchain_staging_is_private_and_accepted_by_dataset_capture() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let state = crate::test_util::private_tempdir();
        let source = crate::test_util::private_tempdir();
        fs::create_dir(source.path().join("bin")).unwrap();
        let bytes = b"fixture compiler bytes; never executed";
        fs::write(source.path().join("bin/rustc"), bytes).unwrap();
        fs::set_permissions(
            source.path().join("bin/rustc"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let directory = toolchain_staging_directory(state.path()).unwrap();
        assert_eq!(
            fs::metadata(directory.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let limits = ToolchainLimits::default();
        let expected =
            rabs_sandbox::toolchain_dataset::fingerprint_toolchain(source.path(), &limits, || {
                false
            })
            .unwrap();
        let image = capture_toolchain(
            source.path(),
            &directory.path().join("tree"),
            Some(&expected),
            &limits,
            || false,
        )
        .unwrap();
        assert_eq!(image.identity(), &expected);
        assert_eq!(fs::read(image.root().join("bin/rustc")).unwrap(), bytes);
        image
            .verify_source_unchanged(source.path(), || false)
            .unwrap();

        // Keep the strict capture boundary: a public parent is still refused
        // before any output directory or compiler bytes can be created.
        let public = state.path().join("public");
        fs::create_dir(&public).unwrap();
        fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();
        let destination = public.join("refused");
        let failure = capture_toolchain(
            source.path(),
            &destination,
            Some(&expected),
            &limits,
            || false,
        )
        .unwrap_err();
        assert!(
            failure
                .to_string()
                .contains("toolchain destination parent must be private")
        );
        assert!(!destination.exists());
    }

    #[test]
    fn captured_compiler_lease_keeps_uploaded_sdk_after_runtime_paths_drop() {
        use std::fs;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let source = crate::test_util::private_tempdir();
        fs::create_dir(source.path().join("bin")).unwrap();
        let bytes = b"retained dataset bytes; never executed";
        fs::write(source.path().join("bin/rustc"), bytes).unwrap();
        fs::set_permissions(
            source.path().join("bin/rustc"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let inputs = Arc::new(crate::test_util::private_tempdir());
        let runtime = Arc::new(crate::test_util::private_tempdir());
        let input_root = inputs.path().to_path_buf();
        let runtime_root = runtime.path().to_path_buf();
        let image = Arc::new(
            capture_toolchain(
                source.path(),
                &input_root.join("toolchain"),
                None,
                &ToolchainLimits::default(),
                || false,
            )
            .unwrap(),
        );
        let mappings = [
            ("/__rabs/workspace", input_root.join("source")),
            ("/__rabs/toolchain", image.root().to_path_buf()),
            ("/__rabs/cargo-home", runtime_root.join("cargo-home")),
            ("/__rabs/out/cargo", runtime_root.join("target")),
            ("/__rabs/home", runtime_root.join("home")),
        ]
        .into_iter()
        .map(|(logical, backing)| {
            if logical != "/__rabs/toolchain" {
                fs::DirBuilder::new().mode(0o700).create(&backing).unwrap();
            }
            (PathBuf::from(logical), backing)
        })
        .collect();
        let paths = CanonicalPaths::new_with_input_owner(
            Arc::clone(&runtime),
            Arc::clone(&inputs),
            mappings,
        )
        .unwrap()
        .with_captured_toolchain(Some(Arc::clone(&image)))
        .unwrap();
        assert!(Arc::ptr_eq(paths.operation_owner(), &runtime));
        assert!(Arc::ptr_eq(
            paths.captured_toolchain_owner().unwrap(),
            &inputs
        ));
        let lease = RetainedToolchainBacking::CanonicalCaptured {
            image: Arc::clone(paths.captured_toolchain().unwrap()),
            _owner: Arc::clone(paths.captured_toolchain_owner().unwrap()),
        };
        drop((paths, runtime, inputs, image));
        assert!(!runtime_root.exists());
        assert_eq!(
            fs::read(input_root.join("toolchain/bin/rustc")).unwrap(),
            bytes
        );
        let RetainedToolchainBacking::CanonicalCaptured { image, .. } = &lease else {
            unreachable!()
        };
        image.verify_retained_generation(|| false).unwrap();
        drop(lease);
        assert!(!input_root.exists());
    }

    fn endpoint(index: u16) -> Value {
        json!({
            "listen":format!("127.0.0.1:{}", 9000 + index),
            "worker_id":format!("worker-{index}"),
            "worker_spki_sha256":format!("{index:064x}"),
        })
    }

    fn configured(entries: &[Value]) -> io::Result<WorkerConfiguration> {
        WorkerConfiguration::parse(Some(&json!(entries).to_string()), [None; 3])
            .map(|configuration| configuration.expect("explicit pool"))
    }

    pub(super) fn pool(state: &Path, count: u16) -> DependencyWorkerPool {
        let configured = configured(&(1..=count).map(endpoint).collect::<Vec<_>>()).unwrap();
        DependencyWorkerPool::new(
            configured
                .endpoints
                .into_iter()
                .map(|endpoint| {
                    Arc::new(
                        RemoteDependencyTransport::new(
                            endpoint.listen,
                            endpoint.worker_id,
                            parse_worker_pin(&endpoint.worker_spki_sha256).unwrap(),
                            state.to_path_buf(),
                            TlsFiles {
                                ca: PathBuf::from("/private/ca.pem"),
                                certificate: PathBuf::from("/private/coord.pem"),
                                private_key: PathBuf::from("/private/coord.key"),
                            },
                        )
                        .unwrap(),
                    )
                })
                .collect(),
        )
    }

    fn key(index: u8) -> TypedDigest {
        compute("rabs.test.worker-pool.v1", &[index])
    }

    /// Selection tests inject evidence at the already-authenticated owner
    /// boundary. Native transport acceptance independently proves that only a
    /// pinned peer can publish it; these fixtures grant no durable admission.
    pub(super) fn scheduling_hello() -> Value {
        json!({
            "canonical":true, "slots":4, "boot_generation":1,
            "incarnation":"00000000000000000000000000000001",
            "recovery_protocols":["request-journal-v1"],
            "output_transfers":["ranges-v1"], "artifact_transfers":["files-v1"],
            "source_transfers":["source-files-v1"],
            "toolchain_datasets":["toolchain-dataset-v1"],
            "toolchain_transfers":[TOOLCHAIN_TRANSFER_VERSION],
            "execution_leases":[rabs_protocol::lease_semantics::REQUEST_EXECUTION_LEASE_VERSION],
            "dependency_contexts":[CANONICAL_DEPENDENCY_CONTEXT_VERSION,
                rabs_sandbox::dependency_context::CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION],
            "dependency_execution_modes":["rlib", "closed-metadata"],
            "dependency_execution_hosts":[DependencyExecutionHost::LinuxX86_64.as_str()],
        })
    }

    pub(super) fn scheduling_request(closed_metadata: bool) -> Value {
        let (version, mode) = if closed_metadata {
            (
                rabs_sandbox::dependency_context::CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION,
                "closed-metadata",
            )
        } else {
            (CANONICAL_DEPENDENCY_CONTEXT_VERSION, "rlib")
        };
        json!({
            "program":"/__rabs/toolchain/bin/rustc", "args":["src/lib.rs"],
            "source_manifest":null, "toolchain_identity":null,
            "toolchain_transfer":TOOLCHAIN_TRANSFER_VERSION,
            "artifacts":{"files":["libunit.rmeta"]},
            "dependency_context":{"version":version,"execution_mode":mode},
            "dependency_execution_host":DependencyExecutionHost::LinuxX86_64.as_str(),
        })
    }

    pub(super) fn remember_output(
        pool: &DependencyWorkerPool,
        worker: usize,
        hello: &Value,
        object: &TypedDigest,
        bytes: u64,
        observed: Instant,
    ) {
        // Like scheduling_hello, this injects evidence at the completion-owner
        // boundary. It does not execute a compiler or mint publication authority.
        let reservation = pool.workers[worker].try_reserve().unwrap();
        reservation.remember_produced_outputs(
            WorkerProcess::from_hello(hello).unwrap(),
            &[ProducedObject {
                object: object.clone(),
                bytes,
            }],
            observed,
        );
    }

    #[test]
    fn measured_staging_headroom_excludes_full_peers_on_every_reservation_pass() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let request = scheduling_request(false);
        let mut full = scheduling_hello();
        full["free_disk_mib"] = json!(0);
        let mut roomy = scheduling_hello();
        roomy["free_disk_mib"] = json!(320);
        let first = pool.workers[0].advertise_for_test(&full);
        let second = pool.workers[1].advertise_for_test(&roomy);
        let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
        assert_eq!(reserved.worker(), "worker-2");
        // The fallback pass cannot pick the full peer while its sibling is busy.
        assert_eq!(
            pool.try_reserve_for(&key(2), Some(&request), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop((reserved, claim, second));
        let second = pool.workers[1].advertise_for_test(&full);
        assert_eq!(
            pool.try_reserve_for(&key(3), Some(&request), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        drop(first);
        let stale = Instant::now()
            - rabs_protocol::worker_standby::LOAD_MAX_AGE
            - std::time::Duration::from_secs(1);
        let _older = pool.workers[0].advertise_at_for_test(&full, stale);
        let (available, _claim) = pool.try_reserve_for(&key(4), Some(&request), None).unwrap();
        assert_eq!(available.worker(), "worker-1");
        drop(second);
    }

    #[test]
    fn measured_memory_headroom_excludes_without_cpu_evidence_and_recovers_when_stale() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let request = scheduling_request(false);
        let mut constrained = scheduling_hello();
        constrained["load_x100"] = Value::Null;
        constrained["memory_available_mib"] = json!(1023);
        constrained["memory_psi_permille"] = json!(0);
        let mut roomy = scheduling_hello();
        roomy["load_x100"] = json!("unavailable");
        roomy["memory_available_mib"] = json!(1024);
        let first = pool.workers[0].advertise_for_test(&constrained);
        let second = pool.workers[1].advertise_for_test(&roomy);
        let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
        assert_eq!(reserved.worker(), "worker-2");
        assert_eq!(
            pool.try_reserve_for(&key(2), Some(&request), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop((reserved, claim, second));
        let second = pool.workers[1].advertise_for_test(&constrained);
        assert_eq!(
            pool.try_reserve_for(&key(3), Some(&request), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert!(pool.pending.lock().unwrap().is_empty());
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        drop(first);
        let stale = Instant::now()
            - rabs_protocol::worker_standby::LOAD_MAX_AGE
            - std::time::Duration::from_secs(1);
        let older = pool.workers[0].advertise_at_for_test(&constrained, stale);
        let (available, claim) = pool.try_reserve_for(&key(4), Some(&request), None).unwrap();
        assert_eq!(available.worker(), "worker-1");
        drop((available, claim, older, second));
    }

    #[test]
    fn actual_memory_and_io_stalls_precede_cpu_load_without_scoring_unknown_as_idle() {
        let request = scheduling_request(true);
        for field in ["memory_psi_permille", "io_psi_permille"] {
            let state = crate::test_util::private_tempdir();
            let pool = pool(state.path(), 3);
            let mut stalled = scheduling_hello();
            stalled["load_x100"] = json!(0);
            stalled[field] = json!(800);
            stalled["toolchain_file_reuses"] = json!([TOOLCHAIN_FILE_REUSE_VERSION]);
            let unknown = scheduling_hello();
            let mut unstalled = scheduling_hello();
            unstalled["load_x100"] = json!(400);
            unstalled[field] = json!(0);
            let first = pool.workers[0].advertise_for_test(&stalled);
            let second = pool.workers[1].advertise_for_test(&unknown);
            let third = pool.workers[2].advertise_for_test(&unstalled);
            let order =
                pool.ready_worker_order(0, &HashSet::new(), Some(&request), None, Instant::now());
            assert_eq!(
                order.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
                [2, 1, 0],
                "{field}"
            );
            let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
            assert_eq!(reserved.worker(), "worker-3", "{field}");
            drop((reserved, claim, first, second, third));
            assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn observed_stalls_work_without_cpu_samples_and_expire_with_the_connection() {
        let request = scheduling_request(true);
        for expired in [false, true] {
            let pool = pool(Path::new("/private/psi-only-worker-pool"), 2);
            let mut stalled = scheduling_hello();
            stalled["memory_psi_permille"] = json!(900);
            let mut unstalled = scheduling_hello();
            unstalled["memory_psi_permille"] = json!(0);
            let received = if expired {
                Instant::now()
                    - rabs_protocol::worker_standby::LOAD_MAX_AGE
                    - std::time::Duration::from_secs(1)
            } else {
                Instant::now()
            };
            let first = pool.workers[0].advertise_at_for_test(&stalled, received);
            let second = pool.workers[1].advertise_for_test(&unstalled);
            let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
            assert_eq!(
                reserved.worker(),
                if expired { "worker-1" } else { "worker-2" }
            );
            drop((reserved, claim, first, second));
        }
    }

    #[test]
    fn malformed_memory_and_psi_samples_do_not_make_workers_ineligible() {
        let request = scheduling_request(true);
        for invalid in [Value::Null, json!("unknown"), json!(-1), json!(u64::MAX)] {
            let pool = pool(Path::new("/private/unknown-memory-worker-pool"), 2);
            let mut unknown = scheduling_hello();
            unknown["memory_available_mib"] = invalid.clone();
            unknown["memory_psi_permille"] = invalid.clone();
            unknown["io_psi_permille"] = invalid;
            let mut idle = scheduling_hello();
            idle["memory_available_mib"] = json!(4096);
            idle["memory_psi_permille"] = json!(0);
            idle["io_psi_permille"] = json!(0);
            let first = pool.workers[0].advertise_for_test(&unknown);
            let second = pool.workers[1].advertise_for_test(&idle);
            let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
            assert_eq!(reserved.worker(), "worker-1");
            drop((reserved, claim, first, second));
        }
    }

    #[test]
    fn authenticated_ready_worker_precedes_an_absent_endpoint_without_durable_admission() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let advertisement = pool.workers[1].advertise_for_test(&scheduling_hello());
        let request = scheduling_request(true);
        let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
        assert_eq!(reserved.worker(), "worker-2");
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        // Preference must not manufacture a second physical slot, and an
        // absent endpoint still retains the ordinary bounded connection path.
        let (unknown, other_claim) = pool.try_reserve_for(&key(2), Some(&request), None).unwrap();
        assert_eq!(unknown.worker(), "worker-1");
        assert_eq!(
            pool.try_reserve_for(&key(3), Some(&request), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop((reserved, claim, unknown, other_claim, advertisement));
        assert!(pool.pending.lock().unwrap().is_empty());
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
    }

    #[test]
    fn authenticated_pressure_prefers_lower_load_per_cpu_without_granting_extra_capacity() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let request = scheduling_request(true);
        let mut single_cpu = scheduling_hello();
        single_cpu["slots"] = json!(1);
        single_cpu["load_x100"] = json!(100);
        let mut four_cpus = scheduling_hello();
        four_cpus["load_x100"] = json!(200);
        let first = pool.workers[0].advertise_for_test(&single_cpu);
        let second = pool.workers[1].advertise_for_test(&four_cpus);
        // The second worker has higher absolute load but half the load per
        // advertised CPU. Plain round-robin would choose worker-1 first.
        let (preferred, preferred_claim) =
            pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
        assert_eq!(preferred.worker(), "worker-2");
        let (other, other_claim) = pool.try_reserve_for(&key(2), Some(&request), None).unwrap();
        assert_eq!(other.worker(), "worker-1");
        assert_eq!(
            pool.try_reserve_for(&key(3), Some(&request), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        drop((
            preferred,
            preferred_claim,
            other,
            other_claim,
            first,
            second,
        ));
        assert!(pool.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn equal_pressure_prefers_authenticated_toolchain_file_reuse() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let request = scheduling_request(true);
        let mut ordinary = scheduling_hello();
        ordinary["load_x100"] = json!(100);
        let mut reusable = scheduling_hello();
        reusable["load_x100"] = json!(100);
        reusable["toolchain_file_reuses"] = json!([TOOLCHAIN_FILE_REUSE_VERSION]);
        let first = pool.workers[0].advertise_for_test(&ordinary);
        let second = pool.workers[1].advertise_for_test(&reusable);

        // Equal normalized load would otherwise preserve round-robin and pick
        // worker-1 first. Reuse is only an advisory tie-breaker; every ordinary
        // request, capability and transfer verification still runs afterward.
        let (preferred, preferred_claim) =
            pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
        assert_eq!(preferred.worker(), "worker-2");
        let (other, other_claim) = pool.try_reserve_for(&key(2), Some(&request), None).unwrap();
        assert_eq!(other.worker(), "worker-1");
        drop((
            preferred,
            preferred_claim,
            other,
            other_claim,
            first,
            second,
        ));
    }

    #[test]
    fn equal_pressure_prefers_matching_output_bytes_and_busy_producers_yield_capacity() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let request = scheduling_request(true);
        let small = compute("rabs.object.sha256.v1", b"small metadata");
        let large = compute("rabs.object.sha256.v1", b"large archive");
        let demand = SourceDemand::new([&small, &large, &large]);
        let mut first_hello = scheduling_hello();
        first_hello["load_x100"] = json!(100);
        first_hello["toolchain_file_reuses"] = json!([TOOLCHAIN_FILE_REUSE_VERSION]);
        let mut second_hello = scheduling_hello();
        second_hello["load_x100"] = json!(100);
        let first = pool.workers[0].advertise_for_test(&first_hello);
        let second = pool.workers[1].advertise_for_test(&second_hello);
        remember_output(&pool, 0, &first_hello, &small, 37, Instant::now());
        remember_output(&pool, 1, &second_hello, &large, 9000, Instant::now());

        let (producer, producer_claim) = pool
            .try_reserve_for(&key(1), Some(&request), Some(&demand))
            .unwrap();
        assert_eq!(producer.worker(), "worker-2");
        let (spare, spare_claim) = pool
            .try_reserve_for(&key(2), Some(&request), Some(&demand))
            .unwrap();
        assert_eq!(spare.worker(), "worker-1");
        assert_eq!(
            pool.try_reserve_for(&key(3), Some(&request), Some(&demand))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        drop((producer, producer_claim, spare, spare_claim));

        // A different request gains no preference from unrelated large outputs.
        let only_small = SourceDemand::new([&small]);
        let (matching, claim) = pool
            .try_reserve_for(&key(4), Some(&request), Some(&only_small))
            .unwrap();
        assert_eq!(matching.worker(), "worker-1");
        drop((matching, claim, first, second));
        assert!(pool.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn output_locality_never_overrides_pressure_unknown_samples_or_capabilities() {
        let object = compute("rabs.object.sha256.v1", b"retained archive");
        let demand = SourceDemand::new([&object]);
        let request = scheduling_request(false);
        for case in [
            "higher-load",
            "unknown-load",
            "expired-load",
            "incompatible",
        ] {
            let pool = pool(Path::new("/private/locality-load-pool"), 2);
            let mut ordinary = scheduling_hello();
            ordinary["load_x100"] = if case == "unknown-load" {
                Value::Null
            } else {
                json!(100)
            };
            let mut producer = scheduling_hello();
            producer["load_x100"] = if case == "higher-load" {
                json!(200)
            } else {
                json!(0)
            };
            if case == "incompatible" {
                producer["dependency_execution_modes"] = json!(["closed-metadata"]);
            }
            let first_at = if case == "expired-load" {
                Instant::now()
                    - rabs_protocol::worker_standby::LOAD_MAX_AGE
                    - std::time::Duration::from_secs(1)
            } else {
                Instant::now()
            };
            let first = pool.workers[0].advertise_at_for_test(&ordinary, first_at);
            let second = pool.workers[1].advertise_for_test(&producer);
            remember_output(&pool, 1, &producer, &object, 9000, Instant::now());
            let (selected, claim) = pool
                .try_reserve_for(&key(1), Some(&request), Some(&demand))
                .unwrap();
            assert_eq!(selected.worker(), "worker-1", "{case}");
            drop((selected, claim, first, second));
        }
    }

    #[test]
    fn output_locality_survives_standby_reconnect_but_not_worker_restart_or_expiry() {
        let pool = pool(Path::new("/private/locality-process-pool"), 2);
        let object = compute("rabs.object.sha256.v1", b"retained metadata");
        let demand = SourceDemand::new([&object]);
        let request = scheduling_request(true);
        let mut hello = scheduling_hello();
        hello["load_x100"] = json!(100);
        let first = pool.workers[0].advertise_for_test(&hello);
        let second = pool.workers[1].advertise_for_test(&hello);
        let PlacementReadiness::Ready(old_generation) =
            pool.workers[1].placement_readiness(Some(&request))
        else {
            panic!("missing authenticated readiness");
        };
        remember_output(&pool, 1, &hello, &object, 9000, Instant::now());
        drop(second);
        assert_eq!(
            pool.workers[1].placement_source_bytes(old_generation, &demand, Instant::now()),
            0
        );
        let reconnected = pool.workers[1].advertise_for_test(&hello);
        assert_eq!(
            pool.workers[1].placement_source_bytes(old_generation, &demand, Instant::now()),
            0
        );
        let (selected, claim) = pool
            .try_reserve_for(&key(1), Some(&request), Some(&demand))
            .unwrap();
        assert_eq!(selected.worker(), "worker-2");
        drop((selected, claim, reconnected));

        hello["boot_generation"] = json!(2);
        hello["incarnation"] = json!("00000000000000000000000000000002");
        let restarted = pool.workers[1].advertise_for_test(&hello);
        let PlacementReadiness::Ready(new_generation) =
            pool.workers[1].placement_readiness(Some(&request))
        else {
            panic!("missing restarted readiness");
        };
        assert_eq!(
            pool.workers[1].placement_source_bytes(new_generation, &demand, Instant::now()),
            0
        );
        // Expired observations from the correct process also give no score.
        remember_output(
            &pool,
            1,
            &hello,
            &object,
            9000,
            Instant::now() - std::time::Duration::from_secs(601),
        );
        assert_eq!(
            pool.workers[1].placement_source_bytes(new_generation, &demand, Instant::now()),
            0
        );
        drop((first, restarted));
    }

    #[test]
    fn equal_output_locality_keeps_round_robin_and_alternate_worker_exclusions() {
        let pool = pool(Path::new("/private/locality-fairness-pool"), 3);
        let object = compute("rabs.object.sha256.v1", b"shared metadata");
        let additional = compute("rabs.object.sha256.v1", b"additional archive");
        let demand = SourceDemand::new([&object, &additional]);
        let request = scheduling_request(true);
        let mut hello = scheduling_hello();
        hello["load_x100"] = json!(100);
        let advertisements = pool
            .workers
            .iter()
            .map(|worker| worker.advertise_for_test(&hello))
            .collect::<Vec<_>>();
        for index in 0..3 {
            remember_output(&pool, index, &hello, &object, 73, Instant::now());
        }
        for (index, expected) in ["worker-1", "worker-2", "worker-3", "worker-1"]
            .into_iter()
            .enumerate()
        {
            let (selected, claim) = pool
                .try_reserve_for(
                    &key(u8::try_from(index).unwrap()),
                    Some(&request),
                    Some(&demand),
                )
                .unwrap();
            assert_eq!(selected.worker(), expected);
            drop((selected, claim));
        }
        // The next round-robin start is worker-2, but worker-3 has more matching
        // bytes. An attempted worker remains excluded regardless of its score.
        remember_output(&pool, 2, &hello, &additional, 9000, Instant::now());
        let attempted = HashSet::from(["worker-1".to_owned()]);
        let selected = pool
            .try_reserve_worker_excluding_for(&attempted, Some(&request), Some(&demand))
            .unwrap();
        assert_eq!(selected.worker(), "worker-3");
        let spare = pool
            .try_reserve_worker_excluding_for(&attempted, Some(&request), Some(&demand))
            .unwrap();
        assert_eq!(spare.worker(), "worker-2");
        drop((selected, spare, advertisements));
    }

    #[test]
    fn equal_normalized_pressure_preserves_round_robin_and_failover_exclusions() {
        let pool = pool(Path::new("/private/equal-load-worker-pool"), 2);
        let request = scheduling_request(true);
        let mut first_hello = scheduling_hello();
        first_hello["slots"] = json!(1);
        first_hello["load_x100"] = json!(50);
        let mut second_hello = scheduling_hello();
        second_hello["load_x100"] = json!(200);
        let first = pool.workers[0].advertise_for_test(&first_hello);
        let second = pool.workers[1].advertise_for_test(&second_hello);
        for (index, expected) in ["worker-1", "worker-2", "worker-1", "worker-2"]
            .into_iter()
            .enumerate()
        {
            let (reserved, claim) = pool
                .try_reserve_for(&key(u8::try_from(index).unwrap()), Some(&request), None)
                .unwrap();
            assert_eq!(reserved.worker(), expected);
            drop((reserved, claim));
        }
        let excluded = HashSet::from(["worker-1".to_owned()]);
        let reserved = pool
            .try_reserve_worker_excluding_for(&excluded, Some(&request), None)
            .unwrap();
        assert_eq!(reserved.worker(), "worker-2");
        drop((reserved, first, second));
    }

    #[test]
    fn unknown_and_expired_pressure_keep_ready_workers_in_round_robin() {
        for (sample, expired) in [
            (Value::Null, false),
            (json!("unknown"), false),
            (json!(99999), true),
        ] {
            let pool = pool(Path::new("/private/unknown-load-worker-pool"), 2);
            let request = scheduling_request(true);
            let mut first_hello = scheduling_hello();
            first_hello["load_x100"] = sample;
            let mut second_hello = scheduling_hello();
            second_hello["load_x100"] = json!(0);
            let received = if expired {
                Instant::now()
                    - rabs_protocol::worker_standby::LOAD_MAX_AGE
                    - std::time::Duration::from_secs(1)
            } else {
                Instant::now()
            };
            let first = pool.workers[0].advertise_at_for_test(&first_hello, received);
            let second = pool.workers[1].advertise_for_test(&second_hello);
            for (index, expected) in ["worker-1", "worker-2"].into_iter().enumerate() {
                let (reserved, claim) = pool
                    .try_reserve_for(&key(u8::try_from(index).unwrap()), Some(&request), None)
                    .unwrap();
                assert_eq!(reserved.worker(), expected);
                drop((reserved, claim));
            }
            drop((first, second));
        }
    }

    #[test]
    fn incompatible_authenticated_peers_do_not_hide_a_compatible_ready_worker() {
        let request = scheduling_request(false);
        for (field, incompatible) in [
            ("dependency_contexts", json!([])),
            ("dependency_execution_modes", json!(["closed-metadata"])),
            ("toolchain_datasets", json!([])),
            ("toolchain_transfers", json!([])),
            ("source_transfers", json!([])),
            ("execution_leases", json!([])),
            ("artifact_transfers", json!([])),
            ("slots", json!(0)),
        ] {
            let pool = pool(Path::new("/private/compatible-worker-pool"), 2);
            let mut hello = scheduling_hello();
            hello[field] = incompatible;
            hello["load_x100"] = json!(0);
            let unsuitable = pool.workers[0].advertise_for_test(&hello);
            let mut compatible = scheduling_hello();
            compatible["load_x100"] = json!(u64::MAX);
            let suitable = pool.workers[1].advertise_for_test(&compatible);
            assert_eq!(
                pool.workers[0].placement_readiness(Some(&request)),
                PlacementReadiness::Incompatible,
                "{field}"
            );
            let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
            assert_eq!(reserved.worker(), "worker-2", "{field}");
            drop((reserved, claim, unsuitable, suitable));
        }
    }

    #[test]
    fn compiler_host_placement_skips_missing_or_foreign_authenticated_hosts() {
        let mut request = scheduling_request(true);
        request["args"] = json!(["--target=aarch64-unknown-linux-gnu", "src/lib.rs"]);
        for advertised in [
            None,
            Some(json!([DependencyExecutionHost::LinuxAarch64.as_str()])),
            Some(json!(DependencyExecutionHost::LinuxX86_64.as_str())),
        ] {
            let state = crate::test_util::private_tempdir();
            let pool = pool(state.path(), 2);
            let mut hello = scheduling_hello();
            if let Some(advertised) = advertised {
                hello["dependency_execution_hosts"] = advertised;
            } else {
                hello
                    .as_object_mut()
                    .unwrap()
                    .remove("dependency_execution_hosts");
            }
            let unsuitable = pool.workers[0].advertise_for_test(&hello);
            let suitable = pool.workers[1].advertise_for_test(&scheduling_hello());
            assert_eq!(
                pool.workers[0].placement_readiness(Some(&request)),
                PlacementReadiness::Incompatible,
            );
            let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
            assert_eq!(reserved.worker(), "worker-2");
            assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
            drop((reserved, claim, unsuitable, suitable));
            assert!(pool.pending.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn foreign_compiler_host_fleet_refuses_without_a_request_id_or_sticky_exclusion() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let mut request = scheduling_request(true);
        request["args"] = json!(["--target=aarch64-unknown-linux-gnu", "src/lib.rs"]);
        let mut foreign = scheduling_hello();
        foreign["dependency_execution_hosts"] =
            json!([DependencyExecutionHost::LinuxAarch64.as_str()]);
        let first = pool.workers[0].advertise_for_test(&foreign);
        let second = pool.workers[1].advertise_for_test(&foreign);
        assert_eq!(
            pool.try_reserve_for(&key(1), Some(&request), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported,
        );
        assert!(pool.pending.lock().unwrap().is_empty());
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);

        // A later authenticated offer can execute the compiler, even though
        // Cargo's output target remains the other architecture.
        drop(second);
        let replacement = pool.workers[1].advertise_for_test(&scheduling_hello());
        let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&request), None).unwrap();
        assert_eq!(reserved.worker(), "worker-2");
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        drop((reserved, claim, first, replacement));
        assert!(pool.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn placement_uses_the_exact_mode_and_revocation_restores_unknown_connectivity() {
        let pool = pool(Path::new("/private/exact-mode-worker-pool"), 1);
        let mut metadata_only = scheduling_hello();
        metadata_only["canonical"] = json!(false);
        metadata_only["dependency_execution_modes"] = json!(["closed-metadata"]);
        let advertisement = pool.workers[0].advertise_for_test(&metadata_only);
        let archive = scheduling_request(false);
        let metadata = scheduling_request(true);
        let mut archive_claim = None;
        assert_eq!(
            pool.probe_claimed_worker_for(&key(1), &mut archive_claim, Some(&archive), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        let (reserved, metadata_claim) = pool
            .try_reserve_for(&key(2), Some(&metadata), None)
            .unwrap();
        assert_eq!(reserved.worker(), "worker-1");
        assert!(pool.try_claim(&key(1)).is_err());
        drop((reserved, metadata_claim, advertisement));
        assert_eq!(
            pool.workers[0].placement_readiness(Some(&archive)),
            PlacementReadiness::Unknown
        );
        let WorkerProbe::Reserved(reconnected) = pool
            .probe_claimed_worker_for(&key(1), &mut archive_claim, Some(&archive), None)
            .unwrap()
        else {
            panic!("revoked capability evidence must not exclude the next connection");
        };
        drop((reconnected, archive_claim));
        assert!(pool.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn incompatible_fleet_refuses_only_this_request_without_allocating_worker_history() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let mut metadata_only = scheduling_hello();
        metadata_only["dependency_execution_modes"] = json!(["closed-metadata"]);
        let first = pool.workers[0].advertise_for_test(&metadata_only);
        let second = pool.workers[1].advertise_for_test(&metadata_only);
        let archive = scheduling_request(false);
        assert_eq!(
            pool.try_reserve_for(&key(1), Some(&archive), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert!(pool.pending.lock().unwrap().is_empty());
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);

        // The refusal must neither blacklist a worker nor retain the action
        // claim. A new compatible connection may serve the same action.
        drop(second);
        let replacement = pool.workers[1].advertise_for_test(&scheduling_hello());
        let (reserved, claim) = pool.try_reserve_for(&key(1), Some(&archive), None).unwrap();
        assert_eq!(reserved.worker(), "worker-2");
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        drop((reserved, claim, first, replacement));
        assert!(pool.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn incompatible_peer_does_not_refuse_busy_compatible_or_unknown_alternatives() {
        for advertised in [false, true] {
            let pool = pool(Path::new("/private/eligible-worker-wait"), 2);
            let mut metadata_only = scheduling_hello();
            metadata_only["dependency_execution_modes"] = json!(["closed-metadata"]);
            let first = pool.workers[0].advertise_for_test(&metadata_only);
            let second =
                advertised.then(|| pool.workers[1].advertise_for_test(&scheduling_hello()));
            let archive = scheduling_request(false);
            let (busy, busy_claim) = pool.try_reserve_for(&key(1), Some(&archive), None).unwrap();
            assert_eq!(busy.worker(), "worker-2");
            let mut queued_claim = None;
            assert!(matches!(
                pool.probe_claimed_worker_for(&key(2), &mut queued_claim, Some(&archive), None)
                    .unwrap(),
                WorkerProbe::RequestWaiting(None)
            ));
            assert!(queued_claim.is_some());
            drop((busy, busy_claim));
            let WorkerProbe::Reserved(reserved) = pool
                .probe_claimed_worker_for(&key(2), &mut queued_claim, Some(&archive), None)
                .unwrap()
            else {
                panic!("the queued request must use the released eligible endpoint");
            };
            assert_eq!(reserved.worker(), "worker-2");
            drop((reserved, queued_claim, first, second));
            assert!(pool.pending.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn incompatible_alternates_do_not_wait_for_an_already_attempted_compatible_worker() {
        let pool = pool(Path::new("/private/incompatible-alternate-workers"), 2);
        let first = pool.workers[0].advertise_for_test(&scheduling_hello());
        let mut metadata_only = scheduling_hello();
        metadata_only["dependency_execution_modes"] = json!(["closed-metadata"]);
        let second = pool.workers[1].advertise_for_test(&metadata_only);
        let archive = scheduling_request(false);
        assert_eq!(
            pool.try_reserve_worker_excluding_for(
                &HashSet::from(["worker-1".to_owned()]),
                Some(&archive),
                None,
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Unsupported
        );
        assert!(pool.pending.lock().unwrap().is_empty());
        drop((first, second));
    }

    #[test]
    fn failover_prefers_a_ready_compatible_peer_without_revisiting_attempted_workers() {
        let pool = pool(Path::new("/private/ready-failover-pool"), 3);
        let first = pool.workers[0].advertise_for_test(&scheduling_hello());
        let third = pool.workers[2].advertise_for_test(&scheduling_hello());
        let request = scheduling_request(true);
        let mut attempted = HashSet::from(["worker-1".to_owned()]);
        let selected = pool
            .try_reserve_worker_excluding_for(&attempted, Some(&request), None)
            .unwrap();
        assert_eq!(selected.worker(), "worker-3");
        attempted.extend(["worker-2".to_owned(), "worker-3".to_owned()]);
        assert_eq!(
            pool.try_reserve_worker_excluding_for(&attempted, Some(&request), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        drop((selected, first, third));
    }

    #[test]
    fn singleton_configuration_is_unchanged_and_pool_preserves_order() {
        assert!(
            WorkerConfiguration::parse(None, [None; 3])
                .unwrap()
                .is_none()
        );
        let pin = format!("{:064x}", 1);
        let singleton = WorkerConfiguration::parse(
            None,
            [Some("127.0.0.1:9001"), Some("worker-1"), Some(&pin)],
        )
        .unwrap()
        .unwrap();
        let expected = json!({
            "remote_protocol":1, "dependency_context":DEPENDENCY_CONTEXT_VERSION,
            "listen":"127.0.0.1:9001", "worker_id":"worker-1", "worker_spki_sha256":pin,
        });
        assert_eq!(singleton.value(), expected);

        let entries = [endpoint(2), endpoint(1)];
        let configuration = configured(&entries).unwrap();
        assert_eq!(
            configuration.value(),
            json!({
                "remote_protocol":1, "dependency_context":DEPENDENCY_CONTEXT_VERSION,
                "workers":entries,
            })
        );
        let mut ipv6 = endpoint(3);
        ipv6["listen"] = json!("[0:0:0:0:0:0:0:1]:9003");
        assert_eq!(
            configured(&[ipv6]).unwrap().value()["workers"][0]["listen"],
            "[::1]:9003"
        );
    }

    #[test]
    fn explicit_pool_refuses_incomplete_ambiguous_and_unbounded_configuration() {
        for count in [0, MAX_DEPENDENCY_WORKERS + 1] {
            let entries = (1..=count)
                .map(|index| endpoint(u16::try_from(index).unwrap()))
                .collect::<Vec<_>>();
            assert!(configured(&entries).is_err());
        }
        assert!(
            configured(
                &(1..=u16::try_from(MAX_DEPENDENCY_WORKERS).unwrap())
                    .map(endpoint)
                    .collect::<Vec<_>>()
            )
            .is_ok()
        );
        for text in ["", "null", "{}", "[null]", "[{}]", "[true]"] {
            assert!(
                WorkerConfiguration::parse(Some(text), [None; 3]).is_err(),
                "{text}"
            );
        }
        assert!(
            WorkerConfiguration::parse(Some(&" ".repeat(MAX_WORKER_CONFIG_BYTES + 1)), [None; 3])
                .is_err()
        );
        let valid = json!([endpoint(1)]).to_string();
        for index in 0..3 {
            let mut legacy = [None; 3];
            legacy[index] = Some("");
            assert!(WorkerConfiguration::parse(Some(&valid), legacy).is_err());
            assert!(WorkerConfiguration::parse(None, legacy).is_err());
        }
        for (field, value) in [
            ("extra", json!(true)),
            ("listen", json!("127.0.0.1:0")),
            ("listen", json!("worker.example:9001")),
            ("listen", json!(9001)),
            ("worker_id", json!("")),
            ("worker_id", json!("worker\nname")),
            ("worker_id", json!("w".repeat(1025))),
            ("worker_id", json!("é".repeat(513))),
            ("worker_spki_sha256", json!("00".repeat(32))),
            ("worker_spki_sha256", json!("AB".repeat(32))),
            ("worker_spki_sha256", json!("1")),
        ] {
            let mut entry = endpoint(1);
            entry[field] = value;
            assert!(configured(&[entry]).is_err(), "{field}");
        }
        let repeated = format!(
            "[{{\"listen\":\"127.0.0.1:9001\",\"listen\":\"127.0.0.1:9002\",\"worker_id\":\"worker\",\"worker_spki_sha256\":\"{}\"}}]",
            "01".repeat(32)
        );
        assert!(WorkerConfiguration::parse(Some(&repeated), [None; 3]).is_err());
    }

    #[test]
    fn pool_rejects_duplicate_endpoints_and_worker_key_aliases() {
        for field in ["listen", "worker_id", "worker_spki_sha256"] {
            let first = endpoint(1);
            let mut second = endpoint(2);
            second[field] = first[field].clone();
            assert!(configured(&[first, second]).is_err(), "{field}");
        }
        let mut first = endpoint(1);
        let mut second = endpoint(2);
        first["listen"] = json!("[0:0:0:0:0:0:0:1]:9001");
        second["listen"] = json!("[::1]:9001");
        assert!(configured(&[first, second]).is_err());
    }

    #[test]
    fn independent_actions_fill_the_pool_and_busy_workers_are_skipped() {
        let pool = pool(Path::new("/private/worker-pool"), 3);
        let first = pool.try_reserve(&key(1)).unwrap();
        let second = pool.try_reserve(&key(2)).unwrap();
        let third = pool.try_reserve(&key(3)).unwrap();
        assert_eq!(
            [first.0.worker(), second.0.worker(), third.0.worker()],
            ["worker-1", "worker-2", "worker-3"]
        );
        assert_eq!(
            pool.try_reserve(&key(4)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(
            !pool.pending.lock().unwrap().contains(&key(4)),
            "a full pool must release the unoffered action claim"
        );
        drop(second);
        let fourth = pool.try_reserve(&key(4)).unwrap();
        assert_eq!(fourth.0.worker(), "worker-2");
        drop((first, third, fourth));
        assert!(pool.pending.lock().unwrap().is_empty());
        // Every dropped pre-execution offer restores real worker capacity.
        let all = (5..=7)
            .map(|index| pool.try_reserve(&key(index)).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn queued_action_claims_are_bounded_without_reserving_workers() {
        let pool = pool(Path::new("/private/queued-worker-pool"), 1);
        let claims = (0..MAX_PENDING_ACTIONS)
            .map(|index| pool.try_claim(&key(u8::try_from(index).unwrap())).unwrap())
            .collect::<Vec<_>>();
        let extra = compute("rabs.test.worker-pool.v1", b"overflow");
        assert_eq!(
            pool.try_claim(&extra).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // Hundreds of retained offers own no worker, durable request ID or
        // lease; the actual worker remains exclusively reservable at dispatch.
        let worker = pool.try_reserve_worker().unwrap();
        assert_eq!(worker.worker(), "worker-1");
        assert_eq!(
            pool.try_reserve_worker().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(worker);
        drop(claims);
        assert!(pool.pending.lock().unwrap().is_empty());
        assert!(pool.try_claim(&extra).is_ok());
    }

    #[test]
    fn queued_same_key_request_waits_for_claim_release_without_blocking_other_workers() {
        let pool = pool(Path::new("/private/queued-workspace-pool"), 2);
        let signal = Arc::new(shared::QueueSignal::default());
        pool.availability.watch(&signal);
        let mut first_claim = None;
        let WorkerProbe::Reserved(first) = pool
            .probe_claimed_worker(&key(1), &mut first_claim)
            .unwrap()
        else {
            panic!("first workspace request should own a worker");
        };
        let mut successor_claim = None;
        assert_eq!(
            pool.probe_claimed_worker(&key(1), &mut successor_claim)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(successor_claim.is_none());
        // Key contention is not worker saturation: unrelated ready work must
        // still be able to occupy the spare worker in the same dispatch pass.
        let mut unrelated_claim = None;
        let WorkerProbe::Reserved(unrelated) = pool
            .probe_claimed_worker(&key(2), &mut unrelated_claim)
            .unwrap()
        else {
            panic!("a same-key waiter must not strand spare capacity");
        };
        assert_ne!(first.worker(), unrelated.worker());
        drop(first);
        let after_worker_release = signal.version();
        assert_eq!(
            pool.probe_claimed_worker(&key(1), &mut successor_claim)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(signal.version(), after_worker_release);
        drop(first_claim);
        assert_ne!(signal.version(), after_worker_release);
        let WorkerProbe::Reserved(successor) = pool
            .probe_claimed_worker(&key(1), &mut successor_claim)
            .unwrap()
        else {
            panic!("the successor must resume after its key is actually free");
        };
        assert_ne!(successor.worker(), unrelated.worker());
        drop((successor, successor_claim, unrelated, unrelated_claim));
        assert!(pool.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn cancelled_queued_claim_releases_its_key_without_acquiring_a_busy_worker() {
        let pool = pool(Path::new("/private/cancelled-workspace-pool"), 1);
        let blocker = pool.try_reserve(&key(1)).unwrap();
        let signal = Arc::new(shared::QueueSignal::default());
        pool.availability.watch(&signal);
        let mut queued_claim = None;
        assert!(matches!(
            pool.probe_claimed_worker(&key(2), &mut queued_claim)
                .unwrap(),
            WorkerProbe::Waiting(_)
        ));
        assert!(queued_claim.is_some());
        assert_eq!(pool.pending.lock().unwrap().len(), 2);
        let observed = signal.version();
        // Dropping a cancelled FIFO entry drops this claim. No request ID,
        // worker lease, native producer or transport ever belonged to it.
        drop(queued_claim);
        assert_ne!(signal.version(), observed);
        let replacement = pool.try_claim(&key(2)).unwrap();
        assert!(pool.try_reserve_worker().is_err());
        assert_eq!(blocker.0.worker(), "worker-1");
        drop((replacement, blocker));
        assert!(pool.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn alternate_placement_never_revisits_released_workers_or_releases_action_claim() {
        let pool = pool(Path::new("/private/failover-worker-pool"), 3);
        let action = key(42);
        let claim = pool.try_claim(&action).unwrap();
        let mut attempted = HashSet::new();
        for expected in ["worker-1", "worker-2", "worker-3"] {
            let reservation = pool.try_reserve_worker_excluding(&attempted).unwrap();
            assert_eq!(reservation.worker(), expected);
            assert!(attempted.insert(reservation.worker().to_owned()));
            // A prior worker is genuinely available again. Exclusion must
            // follow this producer's history, not incidental occupancy/cooldown.
            drop(reservation);
            assert_eq!(
                pool.try_claim(&action).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(
            pool.try_reserve_worker_excluding(&attempted)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound,
        );
        drop(claim);
        assert!(pool.try_claim(&action).is_ok());
        assert!(pool.try_reserve_worker().is_ok());
    }

    #[test]
    fn older_affine_reservation_wakes_queue_only_after_actual_capacity_returns() {
        use std::sync::mpsc;
        use std::time::Duration;

        let pool = Arc::new(pool(Path::new("/private/queued-worker-pool"), 1));
        let (reservation, claim) = pool.try_reserve(&key(1)).unwrap();
        let signal = Arc::new(shared::QueueSignal::default());
        // The queue did not exist when this affine workspace job reserved its
        // slot. The pool's release guard must notify later observers too.
        pool.availability.watch(&signal);
        let observed = signal.version();
        assert!(pool.try_reserve_worker().is_err());
        assert_eq!(
            signal.version(),
            observed,
            "failed probes must not self-wake"
        );
        let waiter_signal = Arc::clone(&signal);
        let waiter_pool = Arc::clone(&pool);
        let (ready, waiting) = mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            ready.send(()).unwrap();
            waiter_signal.wait(observed, Some(deadline));
            assert!(
                Instant::now() < deadline,
                "worker release did not wake the queue"
            );
            waiter_pool.try_reserve_worker().unwrap()
        });
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(reservation);
        assert_ne!(signal.version(), observed);
        let next = waiter.join().unwrap();
        assert_eq!(next.worker(), "worker-1");
        assert!(
            pool.try_claim(&key(1)).is_err(),
            "release must retain the action claim"
        );
        drop((next, claim));
        assert!(pool.try_claim(&key(1)).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn recovery_records_the_selected_worker_without_ambiguous_pool_membership() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let first = pool.try_reserve(&key(1)).unwrap();
        let selected = pool.try_reserve(&key(2)).unwrap();
        let mut expected = endpoint(2);
        expected["remote_protocol"] = json!(1);
        expected["dependency_context"] = json!(DEPENDENCY_CONTEXT_VERSION);
        assert_eq!(
            selected.0.worker_configuration(DEPENDENCY_CONTEXT_VERSION),
            expected
        );

        let request = json!({"kind":"canonical-exec", "request_id":17,
            "program":"/toolchain/bin/rustc", "args":["src/lib.rs"]});
        let action_key = rabs_cas::metadata_store::digest_key(&key(2));
        let mut directory = recovery::ResultDirectory::new(state.path()).unwrap();
        directory
            .record_request(
                &request,
                &action_key,
                &selected.0.worker_configuration(DEPENDENCY_CONTEXT_VERSION),
            )
            .unwrap();
        let retained = directory.path().to_path_buf();
        drop(directory);
        drop((first, selected, pool));

        let record: Value =
            serde_json::from_slice(&std::fs::read(retained.join("recovery.json")).unwrap())
                .unwrap();
        assert_eq!(record["remote_configuration"], expected);
        assert!(record["remote_configuration"].get("workers").is_none());
        assert_eq!(record["action_key"], action_key);
        assert_eq!(record["publication_authorized"], false);
        assert_eq!(record["reexecute"], false);
        assert_eq!(
            std::fs::read(retained.join("request.json")).unwrap(),
            serde_json::to_vec(&request).unwrap()
        );
    }

    #[test]
    fn same_action_cannot_dispatch_twice_even_before_worker_authentication() {
        let pool = pool(Path::new("/private/worker-pool"), 2);
        let (first_worker, first_claim) = pool.try_reserve(&key(1)).unwrap();
        assert_eq!(
            pool.try_reserve(&key(1)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(
            pool.try_reserve(&key(2)).is_ok(),
            "duplicate did not occupy the other worker"
        );
        drop(first_worker);
        assert_eq!(
            pool.try_reserve(&key(1)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "releasing worker capacity does not release the action's publication claim"
        );
        drop(first_claim);
        assert!(pool.try_reserve(&key(1)).is_ok());

        let first = pool.try_reserve(&key(7)).unwrap();
        let mut other_domain = key(7);
        other_domain.domain = "rabs.test.other-domain.v1";
        assert!(
            pool.try_reserve(&other_domain).is_ok(),
            "claims use the entire typed identity"
        );
        drop(first);
    }

    #[test]
    fn concurrent_duplicate_subscribers_consume_exactly_one_worker() {
        let pool = pool(Path::new("/private/worker-pool"), 3);
        let start = std::sync::Barrier::new(12);
        let reserved = std::sync::Barrier::new(12);
        let successes = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..12 {
                scope.spawn(|| {
                    start.wait();
                    let result = pool.try_reserve(&key(1));
                    if result.is_ok() {
                        successes.fetch_add(1, Ordering::Relaxed);
                    }
                    reserved.wait();
                    if let Err(error) = &result {
                        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                    }
                    drop(result);
                });
            }
        });
        assert_eq!(successes.load(Ordering::Relaxed), 1);
        assert!(pool.pending.lock().unwrap().is_empty());
        let capacity = (1..=3)
            .map(|index| pool.try_reserve(&key(index)).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(capacity.len(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn workers_have_independent_durable_admission_but_preserve_singleton_history() {
        let state = crate::test_util::private_tempdir();
        let pool = pool(state.path(), 2);
        let (mut first, first_claim) = pool.try_reserve(&key(1)).unwrap();
        let (mut second, second_claim) = pool.try_reserve(&key(2)).unwrap();
        let first_id = first.allocate_request_id().unwrap();
        let second_id = second.allocate_request_id().unwrap();
        assert!(
            first_id > 0 && second_id > 0,
            "different stores can be held concurrently"
        );
        let singleton = Arc::clone(&pool.workers[0]);
        drop((first, first_claim, second, second_claim));
        let mut returned_singleton = singleton.try_reserve().unwrap();
        assert!(
            returned_singleton.allocate_request_id().unwrap() > first_id,
            "changing pool membership must not reset the worker request high-water mark"
        );
        drop(returned_singleton);
        let mut independent = pool.workers[1].try_reserve().unwrap();
        assert!(independent.allocate_request_id().unwrap() > second_id);
    }
}

#[cfg(all(test, unix))]
mod installed_input_generation_tests {
    use super::super::{object_id, output_role};
    use super::*;
    use crate::edge::live_facts::{LiveFacts, PackageFacts};
    use crate::janitor::store::{LiveCas, mount_and_reconcile};
    use rabs_cas::blob_store::{DurabilityPolicy, PutLimits, put_if_absent};
    use rabs_cas::materialization::{
        MaterializationMode, PlannedActionOutput, materialize_action_outputs_prepared,
    };
    use rabs_key::live_dependency::{LiveRustcRequest, plan_dependency_action};
    use rabs_key::output_declarations::OutputClass;
    use rabs_protocol::raw_bytes::RawBytes;

    // Real capture and CAS materialization exercise the completion boundary.
    // Fixture artifact bytes do not claim compiler, daemon or TLS execution.
    struct MaterializedInputs {
        _directory: tempfile::TempDir,
        plan: DependencyActionPlan,
        package: Arc<PackageFacts>,
        cas: LiveCas,
        outputs: Vec<PlannedActionOutput>,
    }

    impl MaterializedInputs {
        fn new(populated: bool) -> Self {
            let directory = crate::test_util::private_tempdir();
            let cargo = directory.path().join("cargo");
            let source = cargo.join("registry/src/install-index/consumer-1.0.0");
            let output = directory.path().join("target/debug/deps");
            let generated = directory
                .path()
                .join("target/debug/build/consumer-unit/out");
            for root in [&source, &output, &generated] {
                std::fs::create_dir_all(root).unwrap();
            }
            std::fs::write(source.join("lib.rs"), b"pub const VALUE: u32 = 17;").unwrap();
            if populated {
                std::fs::write(
                    generated.join("value.rs"),
                    b"pub const GENERATED: u32 = 17;",
                )
                .unwrap();
            }
            let unit = generated.parent().unwrap();
            std::fs::write(unit.join("output"), b"cargo::rustc-cfg=generated\n").unwrap();
            std::fs::write(unit.join("root-output"), generated.to_str().unwrap()).unwrap();
            let argv = vec![
                "/toolchain/bin/rustc".into(),
                source.join("lib.rs").to_str().unwrap().into(),
                "--crate-name=consumer".into(),
                "--crate-type=lib".into(),
                "--emit=dep-info,metadata".into(),
                "--cap-lints=allow".into(),
                "--error-format=json".into(),
                format!("--out-dir={}", output.display()),
            ];
            let env = vec![
                ("CARGO_HOME".into(), cargo.to_str().unwrap().into()),
                ("CARGO_MANIFEST_DIR".into(), source.to_str().unwrap().into()),
                ("CARGO_PKG_NAME".into(), "consumer".into()),
                ("OUT_DIR".into(), generated.to_str().unwrap().into()),
            ];
            let plan = plan_dependency_action(
                LiveRustcRequest {
                    argv: &argv,
                    cwd: source.to_str().unwrap(),
                    env: &env,
                },
                "x86_64-unknown-linux-gnu",
            )
            .unwrap();
            let package = LiveFacts::new()
                .package(&source, plan.source_kind, Some(&generated))
                .unwrap();
            let cas = mount_and_reconcile(&directory.path().join("cas")).unwrap();
            let outputs = plan
                .outputs
                .declarations
                .iter()
                .map(|declaration| {
                    let bytes = if declaration.class == OutputClass::DepInfo {
                        b"libconsumer.rmeta: lib.rs\n".as_slice()
                    } else {
                        b"verified replacement metadata".as_slice()
                    };
                    let object = object_id(bytes).unwrap();
                    let mut store = cas.store().lock().unwrap();
                    put_if_absent(
                        cas.layout(),
                        &mut *store,
                        &object,
                        &mut &bytes[..],
                        PutLimits::default(),
                        DurabilityPolicy::FULL,
                    )
                    .unwrap();
                    PlannedActionOutput {
                        role: output_role(declaration.class),
                        virtual_path: RawBytes::new(declaration.virtual_path.as_bytes().to_vec()),
                        object,
                        destination: output.join(&declaration.virtual_path),
                    }
                })
                .collect();
            Self {
                _directory: directory,
                plan,
                package,
                cas,
                outputs,
            }
        }

        fn materialize(&self, during_tail: impl Fn()) -> Result<(), String> {
            verify_package_generation(&self.package, &self.plan)?;
            let mut store = self.cas.store().lock().unwrap();
            let receipt = materialize_action_outputs_prepared(
                &mut *store,
                &self.outputs,
                MaterializationMode::PrivateCopy,
                std::time::SystemTime::now(),
                &|output, _| {
                    if output.role == OutputRole::DepInfo {
                        assert_eq!(
                            std::fs::read(Path::new(&self.plan.out_dir).join("libconsumer.rmeta"))
                                .unwrap(),
                            b"verified replacement metadata"
                        );
                        during_tail();
                    }
                    Ok(())
                },
            )
            .map_err(|error| format!("materialization failed: {error:?}"))?;
            assert_eq!(receipt.installed.len(), 2);
            drop(store);
            // The production RemoteValidation uses this same final check for
            // both produced-result and cache-hit installation completion.
            verify_package_generation(&self.package, &self.plan)
        }
    }

    #[test]
    fn declared_materialization_preserves_populated_and_empty_generated_inputs() {
        for populated in [false, true] {
            let fixture = MaterializedInputs::new(populated);
            assert!(fixture.materialize(|| {}).is_ok());
            assert_eq!(
                fixture.package.generated_files.len(),
                usize::from(populated)
            );
        }
    }

    #[test]
    fn changes_during_materialization_refuse_the_original_source_generation() {
        for mutation in [
            "source",
            "generated",
            "new-generated",
            "stdout",
            "root-output",
        ] {
            let fixture = MaterializedInputs::new(mutation != "new-generated");
            let generated = Path::new(fixture.plan.generated_root.as_ref().unwrap());
            let result = fixture.materialize(|| {
                let (path, bytes): (PathBuf, &[u8]) = match mutation {
                    "source" => (
                        Path::new(&fixture.plan.source_root).join("lib.rs"),
                        b"changed source",
                    ),
                    "generated" => (generated.join("value.rs"), b"changed generated input"),
                    "new-generated" => (
                        generated.join("introduced.rs"),
                        b"new formerly absent input",
                    ),
                    "stdout" => (
                        generated.parent().unwrap().join("output"),
                        b"cargo::rustc-cfg=changed\n",
                    ),
                    "root-output" => (
                        generated.parent().unwrap().join("root-output"),
                        b"/another/generated/root",
                    ),
                    _ => unreachable!(),
                };
                std::fs::write(path, bytes).unwrap();
            });
            assert!(
                result
                    .unwrap_err()
                    .starts_with("captured dependency inputs changed:"),
                "changed input generation was accepted: {mutation}"
            );
        }
    }

    #[test]
    fn post_materialization_output_alias_cannot_reuse_unchanged_generated_bytes() {
        use std::os::unix::fs::symlink;
        let fixture = MaterializedInputs::new(true);
        fixture.materialize(|| {}).unwrap();
        let generated = Path::new(fixture.plan.generated_root.as_ref().unwrap());
        std::fs::rename(
            &fixture.plan.out_dir,
            fixture._directory.path().join("retained-output"),
        )
        .unwrap();
        symlink(generated, &fixture.plan.out_dir).unwrap();
        fixture
            .package
            .verify_unchanged(Path::new(&fixture.plan.source_root))
            .unwrap();
        assert!(verify_package_generation(&fixture.package, &fixture.plan).is_err());
    }
}

#[cfg(test)]
mod execution_resource_tests {
    use super::*;
    use rabs_key::live_dependency::{LiveRustcRequest, plan_dependency_action};
    use rabs_key::typed_digest::compute;

    const PACKAGE: &str = "/home/rabs/.cargo/registry/src/test-index/parallel-1.0.0";
    const OUTPUT: &str = "/work/target/debug/deps";

    struct Fixture {
        argv: Vec<String>,
        plan: DependencyActionPlan,
        context: DependencyExecContext,
        toolchain: ToolchainIdentity,
    }

    impl Fixture {
        fn new(extra: &[&str]) -> Self {
            Self::with_outputs(extra, "dep-info,metadata")
        }

        fn with_outputs(extra: &[&str], emit: &str) -> Self {
            let mut argv = vec![
                "/toolchain/bin/rustc".into(),
                format!("{PACKAGE}/src/lib.rs"),
                "--crate-name=parallel".into(),
                "--crate-type=lib".into(),
                format!("--emit={emit}"),
                "--cap-lints=allow".into(),
                "--error-format=json".into(),
                "--json=artifacts".into(),
                format!("--out-dir={OUTPUT}"),
                "-L".into(),
                format!("dependency={OUTPUT}"),
            ];
            argv.extend(extra.iter().map(|value| (*value).to_owned()));
            let env = vec![
                ("HOME".into(), "/home/rabs".into()),
                ("CARGO_MANIFEST_DIR".into(), PACKAGE.into()),
                ("CARGO_PKG_NAME".into(), "parallel".into()),
                ("NUM_JOBS".into(), "128".into()),
                ("RUSTFLAGS".into(), "-Zthreads=64".into()),
            ];
            let plan = plan_dependency_action(
                LiveRustcRequest {
                    argv: &argv,
                    cwd: PACKAGE,
                    env: &env,
                },
                "x86_64-unknown-linux-gnu",
            )
            .unwrap();
            let context = DependencyExecContext::new(
                plan.source_root.clone(),
                plan.cwd.clone(),
                "/toolchain".into(),
                plan.compiler.clone(),
                plan.out_dir.clone(),
                plan.dependency_dirs.clone(),
                plan.execution_env.clone(),
                [0x11; 32],
            )
            .unwrap();
            Self {
                argv,
                plan,
                context,
                toolchain: ToolchainIdentity {
                    sha256: [0x22; 32],
                    files: 2,
                    bytes: 100,
                },
            }
        }

        fn request(&self) -> Result<Value, String> {
            // These synthetic inventory identities exercise request assembly,
            // not source/toolchain verification, compiler execution or TLS.
            dependency_execution_request(
                &self.plan,
                &self.argv,
                &self.context,
                json!({"fixture":"unexecuted-source-manifest"}),
                &self.toolchain,
                17,
            )
        }

        fn canonical() -> Self {
            Self::canonical_with_outputs("dep-info,metadata")
        }

        fn canonical_with_outputs(emit: &str) -> Self {
            Self::canonical_with_generated(emit, None)
        }

        fn canonical_with_generated(emit: &str, generated_root: Option<&str>) -> Self {
            let package = "/__rabs/cargo-home/registry/src/index/parallel-1.0.0";
            let output = "/__rabs/out/cargo/debug/deps";
            let argv = vec![
                "/__rabs/toolchain/bin/rustc".into(),
                format!("{package}/src/lib.rs"),
                "--crate-name=parallel".into(),
                "--crate-type=lib".into(),
                format!("--emit={emit}"),
                "--cap-lints=allow".into(),
                "--error-format=json".into(),
                "--json=artifacts".into(),
                format!("--out-dir={output}"),
                "-L".into(),
                format!("dependency={output}"),
            ];
            let mut env = vec![
                ("HOME".into(), "/__rabs/home".into()),
                ("CARGO_HOME".into(), "/__rabs/cargo-home".into()),
                ("CARGO_MANIFEST_DIR".into(), package.into()),
                ("CARGO_PKG_NAME".into(), "parallel".into()),
                (
                    "LD_LIBRARY_PATH".into(),
                    format!("{output}:/__rabs/out/cargo/debug:/__rabs/toolchain/lib"),
                ),
            ];
            if let Some(root) = generated_root {
                env.push(("OUT_DIR".into(), root.into()));
            }
            let plan = rabs_key::live_dependency::plan_canonical_remote_dependency_action(
                LiveRustcRequest {
                    argv: &argv,
                    cwd: package,
                    env: &env,
                },
                "x86_64-unknown-linux-gnu",
                None,
            )
            .unwrap();
            let context = DependencyExecContext::new_canonical_cargo_with_generated(
                execution_mode(&plan).unwrap(),
                plan.source_root.clone(),
                plan.cwd.clone(),
                plan.out_dir.clone(),
                plan.dependency_dirs.clone(),
                remote_empty_loader_directories(&plan, "/__rabs/toolchain").unwrap(),
                Vec::new(),
                plan.generated_root.clone(),
                plan.execution_env.clone(),
                [0x11; 32],
            )
            .unwrap();
            Self {
                argv,
                plan,
                context,
                toolchain: ToolchainIdentity {
                    sha256: [0x22; 32],
                    files: 2,
                    bytes: 100,
                },
            }
        }

        fn workspace_metadata(crate_type: Option<&str>, harness: bool) -> Self {
            let mut argv = vec![
                "/__rabs/toolchain/bin/rustc".into(),
                "member/src/main.rs".into(),
                "--crate-name=workspace_app".into(),
                "--emit=dep-info,metadata".into(),
                "--error-format=json".into(),
                "--json=artifacts".into(),
                "--out-dir=/__rabs/out/cargo/debug/deps".into(),
                "-Ldependency=/__rabs/out/cargo/debug/deps".into(),
                "-Zthreads=3".into(),
            ];
            if let Some(kind) = crate_type {
                argv.push(format!("--crate-type={kind}"));
            }
            if harness {
                argv.push("--test".into());
            }
            let env = vec![
                ("HOME".into(), "/__rabs/home".into()),
                ("CARGO_HOME".into(), "/__rabs/cargo-home".into()),
                (
                    "CARGO_MANIFEST_DIR".into(),
                    "/__rabs/workspace/member".into(),
                ),
                ("CARGO_PKG_NAME".into(), "workspace_app".into()),
                ("CARGO_PRIMARY_PACKAGE".into(), "1".into()),
            ];
            let plan = rabs_key::live_dependency::plan_canonical_workspace_execution(
                LiveRustcRequest {
                    argv: &argv,
                    cwd: "/__rabs/workspace",
                    env: &env,
                },
                "x86_64-unknown-linux-gnu",
            )
            .unwrap();
            let context = DependencyExecContext::new_canonical_workspace_execution(
                DependencyExecutionMode::Metadata,
                plan.cwd.clone(),
                plan.out_dir.clone(),
                plan.dependency_dirs.clone(),
                Vec::new(),
                Vec::new(),
                None,
                vec!["member".into(), "member/src".into()],
                Vec::new(),
                plan.execution_env.clone(),
                [0x11; 32],
            )
            .unwrap();
            Self {
                argv,
                plan,
                context,
                toolchain: ToolchainIdentity {
                    sha256: [0x22; 32],
                    files: 2,
                    bytes: 100,
                },
            }
        }
    }

    fn workspace_metadata_key_facts(
        plan: &DependencyActionPlan,
    ) -> (ActionInputManifest, ToolchainFacts) {
        use rabs_protocol::input_evidence::{
            DirectoryEnumeration, INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, PositiveInput,
        };
        use rabs_protocol::raw_bytes::RawBytes;
        use rabs_protocol::result_identity::ObjectId;

        let input = "member/src/main.rs";
        let inputs = ActionInputManifest {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            inputs: vec![PositiveInput {
                virtual_path: RawBytes::new(plan.input_virtual_path(input).into_bytes()),
                object: ObjectId(rabs_key::typed_digest::compute(
                    "rabs.test.v1",
                    input.as_bytes(),
                )),
                file_type: InputFileType::Regular,
                executable: false,
                symlink_resolution: Vec::new(),
            }],
            directory_enumerations: [("", "member"), ("member", "src"), ("member/src", "main.rs")]
                .into_iter()
                .map(|(directory, member)| DirectoryEnumeration {
                    virtual_path: RawBytes::new(
                        if directory.is_empty() {
                            plan.source_virtual_root()
                        } else {
                            plan.input_virtual_path(directory)
                        }
                        .into_bytes(),
                    ),
                    entries: vec![RawBytes::from(member)],
                })
                .collect(),
            ..ActionInputManifest::default()
        };
        let toolchain = ToolchainFacts {
            compiler_binary_digest: rabs_key::typed_digest::compute("rabs.test.v1", b"rustc"),
            verbose_version: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu\nLLVM version: 21"
                .into(),
            sysroot_root_digest: rabs_key::typed_digest::compute("rabs.test.v1", b"sysroot"),
            runtime_libraries: Vec::new(),
        };
        (inputs, toolchain)
    }

    #[test]
    fn immutable_leaf_eligibility_requires_canonical_purity_and_every_retained_candidate() {
        use rabs_key::extern_resolution::DependencyArtifactKind;
        use rabs_key::live_dependency::{ExternFact, PlannedExtern};
        use rabs_key::output_declarations::{OutputClass, OutputDeclaration};

        for (emit, output) in [
            ("dep-info,metadata", RemoteDependencyOutputClass::Metadata),
            ("dep-info,metadata,link", RemoteDependencyOutputClass::Rlib),
        ] {
            let fixture = Fixture::canonical_with_outputs(emit);
            let plan = &fixture.plan;
            let empty = vec![DependencyDirectoryFact {
                path: plan.out_dir.clone(),
                artifacts: Vec::new(),
            }];
            assert_eq!(immutable_dependency_leaf_shape(plan, &empty), Some(output));
            for source in [
                DependencySourceKind::RegistryPackage,
                DependencySourceKind::GitCheckout,
            ] {
                let mut immutable = plan.clone();
                immutable.source_kind = source;
                assert_eq!(
                    immutable_dependency_leaf_shape(&immutable, &empty),
                    Some(output)
                );
            }
            let mut directory_source = plan.clone();
            directory_source.source_kind = DependencySourceKind::DirectoryPackage;
            assert_eq!(
                immutable_dependency_leaf_shape(&directory_source, &empty),
                None
            );
            directory_source.directory_source_manifest = Some(rabs_key::typed_digest::compute(
                "rabs.test.v1",
                b"verified directory checksum manifest",
            ));
            assert_eq!(
                immutable_dependency_leaf_shape(&directory_source, &empty),
                Some(output)
            );

            let artifact = ExternFact {
                path: format!("{}/libimplicit.rmeta", plan.out_dir),
                content_digest: rabs_key::typed_digest::compute(
                    "rabs.test.v1",
                    b"implicit candidate",
                ),
            };
            let mut implicit = empty.clone();
            implicit[0].artifacts.push(artifact.clone());
            assert!(plan.externs.is_empty());
            assert!(plan.invocation.externs.is_empty());
            assert_eq!(immutable_dependency_leaf_shape(plan, &implicit), None);
            let mut inert = implicit.clone();
            inert[0].artifacts[0].content_digest = super::super::object_id(b"").unwrap();
            assert_eq!(immutable_dependency_leaf_shape(plan, &inert), Some(output));
            inert[0].artifacts[0].path = format!("{}/libimplicit.rlib", plan.out_dir);
            assert_eq!(immutable_dependency_leaf_shape(plan, &inert), None);
            for mutation in 0..12 {
                let mut changed = plan.clone();
                match mutation {
                    0 => changed.canonical_cargo = false,
                    1 => changed.externs.push(PlannedExtern::File {
                        name: "implicit".into(),
                        path: artifact.path.clone(),
                        kind: DependencyArtifactKind::Rmeta,
                    }),
                    2 => {
                        changed.generated_root =
                            Some("/__rabs/out/cargo/debug/build/leaf/out".into())
                    }
                    3 => changed
                        .native_roots
                        .push("/__rabs/out/cargo/debug/build/native/out".into()),
                    4 => changed.invocation.crate_types = vec!["proc-macro".into()],
                    5 => changed.invocation.passthrough.push("--test".into()),
                    6 => changed.source_kind = DependencySourceKind::WorkspaceExecutionOnly,
                    7 => changed.outputs.declarations.push(OutputDeclaration {
                        virtual_path: "extra.s".into(),
                        class: OutputClass::File,
                        optional: false,
                    }),
                    8 => changed.outputs.declarations[0].optional = true,
                    9 => changed.outputs.declarations.clear(),
                    10 => changed
                        .invocation
                        .externs
                        .push(("implicit".into(), Some(artifact.path.clone()))),
                    _ => changed
                        .invocation
                        .native_libs
                        .push("static=unmodeled".into()),
                }
                assert_eq!(
                    immutable_dependency_leaf_shape(&changed, &empty),
                    None,
                    "{emit}: {mutation}"
                );
            }
            assert_eq!(
                immutable_dependency_leaf_shape(&Fixture::with_outputs(&[], emit).plan, &[]),
                None,
                "ordinary path-preserving dependency authority cannot qualify a canonical producer",
            );
            assert_eq!(
                immutable_dependency_leaf_shape(
                    &Fixture::canonical_with_generated(
                        emit,
                        Some("/__rabs/out/cargo/debug/build/leaf/out")
                    )
                    .plan,
                    &empty,
                ),
                None,
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn immutable_leaf_constructor_refuses_unverified_runtime_wrong_owner_and_changed_inputs() {
        use crate::edge::live_facts::{FactsMiss, LiveFacts};
        use rabs_protocol::input_evidence::{
            INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, PositiveInput,
        };
        use rabs_protocol::raw_bytes::RawBytes;
        use rabs_protocol::result_identity::ObjectId;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use std::time::Duration;

        // The filesystem snapshots, dependency observations and compiler
        // identity probes are real. The tiny probe script is not a compiler
        // or a measured ELF runtime, and must never mint a leaf capability.
        let owner = Arc::new(crate::test_util::private_tempdir());
        let mappings = [
            "/__rabs/workspace",
            "/__rabs/cargo-home",
            "/__rabs/toolchain",
            "/__rabs/out/cargo",
            "/__rabs/home",
        ]
        .into_iter()
        .enumerate()
        .map(|(index, root)| {
            let backing = owner.path().join(index.to_string());
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&backing)
                .unwrap();
            (PathBuf::from(root), backing)
        })
        .collect();
        let paths = CanonicalPaths::new(Arc::clone(&owner), mappings).unwrap();
        let fixture = Fixture::canonical();
        let physical = paths.project_plan(&fixture.plan).unwrap();
        let source = Path::new(&physical.source_root);
        let toolchain = owner.path().join("2");
        let compiler = toolchain.join("bin/rustc");
        for directory in [
            source.join("src"),
            PathBuf::from(&physical.out_dir),
            toolchain.join("bin"),
            toolchain.join("lib/rustlib/x86_64-unknown-linux-gnu/lib"),
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        std::fs::write(source.join("src/lib.rs"), b"pub const VALUE:u32=42;\n").unwrap();
        std::fs::write(
            toolchain.join("lib/libdriver.so"),
            b"identity-probe runtime fixture",
        )
        .unwrap();
        std::fs::write(
            toolchain.join("lib/rustlib/x86_64-unknown-linux-gnu/lib/libcore.rlib"),
            b"identity-probe sysroot fixture",
        )
        .unwrap();
        std::fs::write(
            &compiler,
            concat!(
                "#!/bin/sh\ncase \"$*\" in\n",
                "'-vV') printf 'rustc fixture\\nhost: x86_64-unknown-linux-gnu\\n';;\n",
                "'--print sysroot') printf '%s\\n' \"${0%/bin/rustc}\";;\n",
                "*) exit 64;;\nesac\n",
            ),
        )
        .unwrap();
        std::fs::set_permissions(&compiler, std::fs::Permissions::from_mode(0o700)).unwrap();
        let facts = LiveFacts::new();
        let package = facts
            .package(source, fixture.plan.source_kind, None)
            .unwrap();
        let dependencies = facts.dependencies(&physical).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let toolchain_facts = loop {
            match facts.toolchain(&compiler, &[]) {
                Ok(facts) => break facts,
                Err(FactsMiss::Pending) => {
                    assert!(Instant::now() < deadline, "identity probe did not settle");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("identity-probe toolchain: {error}"),
            }
        };
        let guard = facts.toolchain_guard(&compiler, &toolchain_facts).unwrap();
        let inputs = ActionInputManifest {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            inputs: package
                .files
                .iter()
                .map(|(relative, digest, executable)| PositiveInput {
                    virtual_path: RawBytes::new(
                        fixture.plan.input_virtual_path(relative).into_bytes(),
                    ),
                    object: ObjectId(digest.clone()),
                    file_type: InputFileType::Regular,
                    executable: *executable,
                    symlink_resolution: Vec::new(),
                })
                .collect(),
            ..ActionInputManifest::default()
        };
        let retained_directory = toolchain_staging_directory(owner.path()).unwrap();
        let image = Arc::new(
            capture_toolchain(
                &toolchain,
                &retained_directory.path().join("tree"),
                None,
                &ToolchainLimits::default(),
                || false,
            )
            .unwrap(),
        );
        let runtime = rabs_key::typed_digest::compute(
            rabs_key::live_dependency::remote::RUNTIME_COHORT_DOMAIN,
            b"deliberately unmeasured runtime",
        );
        let key_directories = paths.dependency_facts(&dependencies.directories).unwrap();
        let key = remote_dependency_key(
            &fixture.plan,
            &toolchain_facts,
            &key_directories,
            &inputs,
            None,
            "/__rabs/toolchain",
            &image.identity().sha256,
            &runtime,
        )
        .unwrap();
        let validation = RemoteValidation {
            retained: Arc::new(RetainedToolchain {
                guard: guard.clone(),
                backing: RetainedToolchainBacking::Captured {
                    image,
                    _directory: retained_directory,
                },
            }),
            runtime,
            loader: observe_loader_directories(
                &physical_paths(
                    &remote_empty_loader_directories(&fixture.plan, "/__rabs/toolchain").unwrap(),
                    Some(&paths),
                )
                .unwrap(),
                || false,
            )
            .unwrap(),
            execution_mode: DependencyExecutionMode::Metadata,
            canonical_cargo: true,
            canonical_owner: Some(Arc::clone(paths.operation_owner())),
            action_key: key.action_key.clone(),
            committed_workspace_inputs: None,
        };
        let request = LiveDependencyRequest {
            key,
            plan: fixture.plan,
            inputs,
            package,
            dependencies,
            toolchain: guard,
            externs: Vec::new(),
            canonical_paths: Some(Arc::clone(&paths)),
        };
        validation.verify_read_closure(&request).unwrap();
        assert!(
            validation
                .verify_committed_producer(&request)
                .unwrap()
                .is_none()
        );
        let mut claimed_dag = request.clone();
        claimed_dag.key.descriptor.key_epoch = 11;
        claimed_dag.key.action_key =
            rabs_key::action_key::compute_action_key(&claimed_dag.key.descriptor).final_key;
        claimed_dag.key.descriptor_digest = rabs_key::hit_verification::descriptor_digest(
            &rabs_key::hit_verification::descriptor_canonical_bytes(&claimed_dag.key.descriptor),
        );
        let mut claimed_validation = validation.clone();
        claimed_validation.action_key = claimed_dag.key.action_key.clone();
        assert!(
            claimed_validation
                .verify_committed_producer(&claimed_dag)
                .is_err()
        );
        assert!(
            claimed_validation
                .verify_read_closure(&claimed_dag)
                .is_err()
        );
        assert!(
            claimed_validation
                .immutable_dependency_leaf(&claimed_dag)
                .unwrap()
                .is_none()
        );
        assert!(claimed_dag.verify_read_closure().is_err());
        let error = validation.immutable_dependency_leaf(&request).unwrap_err();
        assert!(error.starts_with("edge runtime revalidation:"), "{error}");

        let mut other_action = request.clone();
        other_action.key.action_key.bytes[0] ^= 1;
        assert_eq!(
            validation
                .immutable_dependency_leaf(&other_action)
                .unwrap_err(),
            "remote closure witness belongs to another action"
        );
        for other_owner in [None, Some(Arc::new(crate::test_util::private_tempdir()))] {
            let mut other = validation.clone();
            other.canonical_owner = other_owner;
            assert_eq!(
                other.immutable_dependency_leaf(&request).unwrap_err(),
                "remote context belongs to another canonical operation"
            );
        }
        let mut local = request.clone();
        local.key = rabs_key::live_dependency::canonical_cargo_dependency_key(
            &local.plan,
            &toolchain_facts,
            &[],
            &key_directories,
            None,
            &local.inputs,
        )
        .unwrap();
        let mut local_claim = validation.clone();
        local_claim.action_key = local.key.action_key.clone();
        assert_eq!(
            local_claim.immutable_dependency_leaf(&local).unwrap_err(),
            "remote descriptor does not bind the enforced read-closure policy"
        );
        let mut unsupported = request.clone();
        unsupported.plan.canonical_cargo = false;
        assert!(
            validation
                .immutable_dependency_leaf(&unsupported)
                .unwrap()
                .is_none()
        );
        let implicit = Path::new(&physical.out_dir).join("libimplicit.rmeta");
        std::fs::write(&implicit, b"unreferenced but visible candidate").unwrap();
        let mut captured_candidate = request.clone();
        captured_candidate.dependencies = facts.dependencies(&physical).unwrap();
        assert!(
            validation
                .immutable_dependency_leaf(&captured_candidate)
                .unwrap()
                .is_none()
        );
        assert!(
            validation.immutable_dependency_leaf(&request).is_err(),
            "the original empty candidate observation must not refresh itself"
        );
        std::fs::rename(&implicit, owner.path().join("retired-candidate")).unwrap();
        let source_file = source.join("src/lib.rs");
        let replacement = owner.path().join("same-byte-source");
        std::fs::write(&replacement, std::fs::read(&source_file).unwrap()).unwrap();
        std::fs::rename(&replacement, &source_file).unwrap();
        let error = validation.immutable_dependency_leaf(&request).unwrap_err();
        assert!(
            error.starts_with("captured dependency inputs changed:"),
            "{error}"
        );
    }

    #[test]
    fn mixed_workspace_modes_require_distinct_policy_and_preserve_exact_worker_context() {
        use rabs_key::live_dependency::workspace_dependency_cache::{
            CommittedWorkspaceDependency, plan_committed_workspace_metadata,
            plan_committed_workspace_rlib, plan_mixed_workspace_library,
        };
        use rabs_key::live_dependency::{ExternFact, plan_canonical_workspace_execution};
        use rabs_protocol::raw_bytes::RawBytes;
        use rabs_protocol::result_identity::ObjectId;

        // rabs-key workspace_dependency_cache MIXED_METADATA_KEY_EPOCH and
        // MIXED_RLIB_KEY_EPOCH (renumbered with the v2 domains in 8d17703).
        for (emit, mode, epoch) in [
            (
                "dep-info,metadata",
                DependencyExecutionMode::ClosedMetadata,
                21,
            ),
            ("dep-info,metadata,link", DependencyExecutionMode::Rlib, 20),
        ] {
            let mut fixture = Fixture::workspace_metadata(Some("lib"), false);
            let path = format!("{}/libupstream.rmeta", fixture.plan.out_dir);
            fixture
                .argv
                .retain(|argument| !argument.starts_with("--emit="));
            fixture.argv.extend([
                format!("--emit={emit}"),
                format!("--extern=upstream={path}"),
            ]);
            let fresh = plan_canonical_workspace_execution(
                LiveRustcRequest {
                    argv: &fixture.argv,
                    env: &fixture.plan.execution_env,
                    cwd: &fixture.plan.cwd,
                },
                &fixture.plan.host_triple,
            )
            .unwrap();
            fixture.plan = plan_mixed_workspace_library(&fresh).unwrap();
            assert_eq!(execution_mode(&fixture.plan).unwrap(), mode);
            fixture.context = DependencyExecContext::new_canonical_workspace_execution(
                mode,
                fixture.plan.cwd.clone(),
                fixture.plan.out_dir.clone(),
                fixture.plan.dependency_dirs.clone(),
                Vec::new(),
                vec![DependencyArtifactRoot {
                    path: fixture.plan.out_dir.clone(),
                    prefix: "dependencies/0000".into(),
                }],
                None,
                fixture.context.source_directories().to_vec(),
                Vec::new(),
                fixture.plan.execution_env.clone(),
                [0x11; 32],
            )
            .unwrap();
            assert_eq!(fixture.request().unwrap()["args"], json!(fixture.argv[1..]));
            let digest =
                |bytes: &[u8]| rabs_key::typed_digest::compute("rabs.test.mixed-mode.v1", bytes);
            let dependencies = vec![CommittedWorkspaceDependency {
                path: path.clone(),
                producer_action: digest(b"action"),
                producer_descriptor: digest(b"descriptor"),
                producer_manifest: digest(b"manifest"),
                role: OutputRole::ProvisionalMetadata,
                virtual_path: RawBytes::from("libupstream.rmeta"),
                object: ObjectId(digest(b"complete metadata")),
            }];
            let directories = vec![DependencyDirectoryFact {
                path: fixture.plan.out_dir.clone(),
                artifacts: vec![ExternFact {
                    path,
                    content_digest: dependencies[0].object.0.clone(),
                }],
            }];
            let (inputs, toolchain) = workspace_metadata_key_facts(&fixture.plan);
            let runtime = rabs_key::typed_digest::compute(
                rabs_key::live_dependency::remote::RUNTIME_COHORT_DOMAIN,
                b"runtime",
            );
            let key = remote_mixed_workspace_library_key(
                &fixture.plan,
                &toolchain,
                &directories,
                &dependencies,
                &inputs,
                None,
                "/__rabs/toolchain",
                &fixture.toolchain.sha256,
                &runtime,
            )
            .unwrap();
            assert_eq!(key.descriptor.key_epoch, epoch);
            let policy = CommittedDependencyPolicy::from_source_kind(fixture.plan.source_kind);
            verify_execution_policy(&fixture.plan, &key, mode, policy).unwrap();
            assert!(verify_execution_policy(&fixture.plan, &key, mode, None).is_err());
            for other in [
                DependencyExecutionMode::Metadata,
                DependencyExecutionMode::ClosedMetadata,
                DependencyExecutionMode::Rlib,
            ] {
                if other != mode {
                    assert!(verify_execution_policy(&fixture.plan, &key, other, policy).is_err());
                    let context = fixture.context.clone();
                    fixture.context = context.clone().with_execution_mode(other);
                    assert!(fixture.request().is_err());
                    fixture.context = context;
                }
            }
            let (old, old_key) = if mode == DependencyExecutionMode::Rlib {
                let old = plan_committed_workspace_rlib(&fresh).unwrap();
                let key = remote_committed_workspace_rlib_key(
                    &old,
                    &toolchain,
                    &directories,
                    &dependencies,
                    &inputs,
                    None,
                    "/__rabs/toolchain",
                    &fixture.toolchain.sha256,
                    &runtime,
                )
                .unwrap();
                (old, key)
            } else {
                let old = plan_committed_workspace_metadata(&fresh).unwrap();
                let key = remote_committed_workspace_metadata_key(
                    &old,
                    &toolchain,
                    &directories,
                    &dependencies,
                    &inputs,
                    None,
                    "/__rabs/toolchain",
                    &fixture.toolchain.sha256,
                    &runtime,
                )
                .unwrap();
                (old, key)
            };
            assert!(verify_execution_policy(&fixture.plan, &old_key, mode, policy).is_err());
            assert!(verify_execution_policy(&old, &key, mode, policy).is_err());
            assert!(verify_execution_policy(&fresh, &key, mode, policy).is_err());
            let dag_policy = if mode == DependencyExecutionMode::Rlib {
                CommittedDependencyPolicy::WorkspaceDagRlib
            } else {
                CommittedDependencyPolicy::WorkspaceDagMetadata
            };
            let dag = remote_committed_dependency_key(
                &fixture.plan,
                dag_policy,
                &toolchain,
                &directories,
                &dependencies,
                &inputs,
                None,
                "/__rabs/toolchain",
                &fixture.toolchain.sha256,
                &runtime,
            )
            .unwrap();
            verify_execution_policy(&fixture.plan, &dag, mode, Some(dag_policy)).unwrap();
            assert!(verify_execution_policy(&fixture.plan, &dag, mode, policy).is_err());
            assert!(verify_execution_policy(&fixture.plan, &dag, mode, None).is_err());
            assert!(verify_execution_policy(&fixture.plan, &key, mode, Some(dag_policy)).is_err());
            for other in [
                DependencyExecutionMode::Metadata,
                DependencyExecutionMode::ClosedMetadata,
                DependencyExecutionMode::Rlib,
            ] {
                if other != mode {
                    assert!(
                        verify_execution_policy(&fixture.plan, &dag, other, Some(dag_policy))
                            .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn immutable_dag_requires_retained_policy_and_keeps_existing_worker_modes() {
        use rabs_key::live_dependency::ExternFact;
        use rabs_key::live_dependency::workspace_dependency_cache::CommittedWorkspaceDependency;
        use rabs_protocol::input_evidence::{DirectoryEnumeration, InputFileType, PositiveInput};
        use rabs_protocol::raw_bytes::RawBytes;
        use rabs_protocol::result_identity::ObjectId;

        let generated_root = "/__rabs/out/cargo/debug/build/parallel-generated/out";
        for (emit, mode, policy, generated, native) in [
            (
                "dep-info,metadata",
                DependencyExecutionMode::Metadata,
                CommittedDependencyPolicy::ImmutableDagMetadata,
                false,
                false,
            ),
            (
                "dep-info,metadata,link",
                DependencyExecutionMode::Rlib,
                CommittedDependencyPolicy::ImmutableDagRlib,
                false,
                false,
            ),
            (
                "dep-info,metadata",
                DependencyExecutionMode::Metadata,
                CommittedDependencyPolicy::GeneratedImmutableDagMetadata,
                true,
                false,
            ),
            (
                "dep-info,metadata,link",
                DependencyExecutionMode::Rlib,
                CommittedDependencyPolicy::GeneratedImmutableDagRlib,
                true,
                false,
            ),
            (
                "dep-info,metadata",
                DependencyExecutionMode::Metadata,
                CommittedDependencyPolicy::GeneratedImmutableDagMetadata,
                true,
                true,
            ),
            (
                "dep-info,metadata,link",
                DependencyExecutionMode::Rlib,
                CommittedDependencyPolicy::GeneratedImmutableDagRlib,
                true,
                true,
            ),
        ] {
            let mut fixture =
                Fixture::canonical_with_generated(emit, generated.then_some(generated_root));
            let candidate = format!("{}/libupstream.rmeta", fixture.plan.out_dir);
            fixture.argv.push(format!("--extern=upstream={candidate}"));
            if native {
                fixture
                    .argv
                    .push(format!("-Lnative={generated_root}/native"));
                fixture.argv.push("-lstatic=generated".into());
            }
            fixture.plan = rabs_key::live_dependency::plan_canonical_remote_dependency_action(
                LiveRustcRequest {
                    argv: &fixture.argv,
                    cwd: &fixture.plan.cwd,
                    env: &fixture.plan.execution_env,
                },
                &fixture.plan.host_triple,
                None,
            )
            .unwrap();
            assert_eq!(execution_mode(&fixture.plan).unwrap(), mode);
            fixture.context = DependencyExecContext::new_canonical_cargo_with_generated(
                mode,
                fixture.plan.source_root.clone(),
                fixture.plan.cwd.clone(),
                fixture.plan.out_dir.clone(),
                fixture.plan.dependency_dirs.clone(),
                remote_empty_loader_directories(&fixture.plan, "/__rabs/toolchain").unwrap(),
                vec![DependencyArtifactRoot {
                    path: fixture.plan.out_dir.clone(),
                    prefix: "dependencies/0000".into(),
                }],
                fixture.plan.generated_root.clone(),
                fixture.plan.execution_env.clone(),
                [0x11; 32],
            )
            .unwrap()
            .with_generated_directories(if generated {
                vec!["empty".into(), "native".into()]
            } else {
                Vec::new()
            })
            .unwrap();
            assert!(fixture.plan.native_roots.is_empty());
            let wire = fixture.request().unwrap();
            assert_eq!(wire["args"], json!(fixture.argv[1..]));
            assert_eq!(
                wire["dependency_context"]["execution_mode"],
                if mode == DependencyExecutionMode::Metadata {
                    "metadata"
                } else {
                    "rlib"
                }
            );
            assert_eq!(
                wire["dependency_context"]["generated_root"],
                json!(fixture.plan.generated_root)
            );
            assert_eq!(
                wire["dependency_context"]["generated_directories"],
                if generated {
                    json!(["empty", "native"])
                } else {
                    json!([])
                }
            );
            let digest =
                |bytes: &[u8]| rabs_key::typed_digest::compute("rabs.test.immutable-dag.v1", bytes);
            let dependencies = vec![CommittedWorkspaceDependency {
                path: candidate.clone(),
                producer_action: digest(b"action"),
                producer_descriptor: digest(b"descriptor"),
                producer_manifest: digest(b"manifest"),
                role: OutputRole::ProvisionalMetadata,
                virtual_path: RawBytes::from("libupstream.rmeta"),
                object: ObjectId(digest(b"exact committed metadata")),
            }];
            let directories = vec![DependencyDirectoryFact {
                path: fixture.plan.out_dir.clone(),
                artifacts: vec![ExternFact {
                    path: candidate,
                    content_digest: dependencies[0].object.0.clone(),
                }],
            }];
            let (mut inputs, toolchain) = workspace_metadata_key_facts(&fixture.plan);
            inputs.inputs[0].virtual_path =
                RawBytes::new(fixture.plan.input_virtual_path("src/lib.rs").into_bytes());
            inputs.directory_enumerations.clear();
            if generated {
                for (path, bytes) in [
                    ("config.rs", b"generated Rust configuration".as_slice()),
                    (
                        "native/libgenerated.a",
                        b"captured native archive".as_slice(),
                    ),
                ] {
                    inputs.inputs.push(PositiveInput {
                        virtual_path: RawBytes::new(
                            fixture.plan.generated_input_virtual_path(path).into_bytes(),
                        ),
                        object: ObjectId(digest(bytes)),
                        file_type: InputFileType::Regular,
                        executable: false,
                        symlink_resolution: Vec::new(),
                    });
                }
                inputs.directory_enumerations = vec![
                    DirectoryEnumeration {
                        virtual_path: RawBytes::new(
                            fixture.plan.generated_virtual_root().into_bytes(),
                        ),
                        entries: vec![
                            RawBytes::from("config.rs"),
                            RawBytes::from("empty"),
                            RawBytes::from("native"),
                        ],
                    },
                    DirectoryEnumeration {
                        virtual_path: RawBytes::new(
                            fixture
                                .plan
                                .generated_input_virtual_path("empty")
                                .into_bytes(),
                        ),
                        entries: Vec::new(),
                    },
                    DirectoryEnumeration {
                        virtual_path: RawBytes::new(
                            fixture
                                .plan
                                .generated_input_virtual_path("native")
                                .into_bytes(),
                        ),
                        entries: vec![RawBytes::from("libgenerated.a")],
                    },
                ];
            }
            let build_script_output = generated.then_some(b"".as_slice());
            let runtime = rabs_key::typed_digest::compute(
                rabs_key::live_dependency::remote::RUNTIME_COHORT_DOMAIN,
                b"runtime",
            );
            let key = remote_committed_dependency_key(
                &fixture.plan,
                policy,
                &toolchain,
                &directories,
                &dependencies,
                &inputs,
                build_script_output,
                "/__rabs/toolchain",
                &fixture.toolchain.sha256,
                &runtime,
            )
            .unwrap();
            verify_execution_policy(&fixture.plan, &key, mode, Some(policy)).unwrap();
            assert!(verify_execution_policy(&fixture.plan, &key, mode, None).is_err());
            assert_eq!(
                immutable_dependency_leaf_shape(&fixture.plan, &directories),
                None
            );
            for other in [
                DependencyExecutionMode::Metadata,
                DependencyExecutionMode::ClosedMetadata,
                DependencyExecutionMode::Rlib,
            ] {
                if mode != other {
                    assert!(
                        verify_execution_policy(&fixture.plan, &key, other, Some(policy)).is_err()
                    );
                    let saved = fixture.context.clone();
                    fixture.context = saved.clone().with_execution_mode(other);
                    assert!(fixture.request().is_err());
                    fixture.context = saved;
                }
            }
            let ordinary = remote_dependency_key(
                &fixture.plan,
                &toolchain,
                &directories,
                &inputs,
                build_script_output,
                "/__rabs/toolchain",
                &fixture.toolchain.sha256,
                &runtime,
            )
            .unwrap();
            assert!(verify_execution_policy(&fixture.plan, &ordinary, mode, Some(policy)).is_err());
            verify_execution_policy(&fixture.plan, &ordinary, mode, None).unwrap();
        }
    }

    #[test]
    fn closed_workspace_metadata_requires_its_own_context_and_complete_cache_descriptor() {
        use rabs_key::live_dependency::workspace_cache::plan_closed_workspace_library;

        let mut fixture = Fixture::workspace_metadata(Some("lib"), false);
        let fresh = fixture.plan.clone();
        fixture.plan = plan_closed_workspace_library(&fresh).unwrap();
        assert!(
            fixture.request().is_err(),
            "the existing workspace metadata namespace cannot authorize closed metadata caching"
        );
        fixture.context = fixture
            .context
            .with_execution_mode(DependencyExecutionMode::ClosedMetadata);
        let request = fixture.request().unwrap();
        assert_eq!(request["args"], json!(fixture.argv[1..]));
        assert_eq!(request["jobserver_grant"], 3);
        assert_eq!(
            request["dependency_context"]["execution_mode"],
            "closed-metadata"
        );
        assert_eq!(
            request["dependency_context"]["version"],
            rabs_sandbox::dependency_context::CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION
        );
        assert_eq!(
            request["artifacts"]["files"],
            json!(["libworkspace_app.rmeta", "workspace_app.d"])
        );

        let plan = &fixture.plan;
        let directories = plan
            .dependency_dirs
            .iter()
            .map(|path| DependencyDirectoryFact {
                path: path.clone(),
                artifacts: Vec::new(),
            })
            .collect::<Vec<_>>();
        let (inputs, toolchain) = workspace_metadata_key_facts(plan);
        let key = remote_closed_workspace_library_key(
            plan,
            &toolchain,
            &directories,
            &inputs,
            None,
            "/__rabs/toolchain",
            &fixture.toolchain.sha256,
            &rabs_key::typed_digest::compute(
                rabs_key::live_dependency::remote::RUNTIME_COHORT_DOMAIN,
                b"runtime",
            ),
        )
        .unwrap();
        assert!(
            verify_execution_policy(plan, &key, DependencyExecutionMode::ClosedMetadata, None)
                .is_ok()
        );
        for mode in [
            DependencyExecutionMode::Metadata,
            DependencyExecutionMode::Rlib,
        ] {
            assert!(verify_execution_policy(plan, &key, mode, None).is_err());
        }
        assert!(
            verify_execution_policy(&fresh, &key, DependencyExecutionMode::ClosedMetadata, None)
                .is_err()
        );
        // Rehashing a changed descriptor cannot turn private workspace policy
        // or an unknown epoch into the separately admitted closed cache class.
        for mutation in 0..3 {
            let mut changed = key.clone();
            match mutation {
                0 => {
                    changed.descriptor.sandbox_semantic_policy =
                        remote_workspace_execution_isolation_policy(&fresh).unwrap()
                }
                1 => changed.descriptor.execution_semantics.bytes[0] ^= 1,
                _ => changed.descriptor.key_epoch += 1,
            }
            changed.action_key =
                rabs_key::action_key::compute_action_key(&changed.descriptor).final_key;
            changed.descriptor_digest = rabs_key::hit_verification::descriptor_digest(
                &rabs_key::hit_verification::descriptor_canonical_bytes(&changed.descriptor),
            );
            assert!(
                verify_execution_policy(
                    plan,
                    &changed,
                    DependencyExecutionMode::ClosedMetadata,
                    None
                )
                .is_err()
            );
        }
    }

    #[test]
    fn propagated_native_metadata_dispatch_requires_exact_roots_closed_mode_and_ancestry() {
        use rabs_key::live_dependency::workspace_dependency_cache::{
            CommittedWorkspaceDependency, plan_propagated_native_workspace_dag_metadata,
        };
        use rabs_key::live_dependency::{ExternFact, plan_canonical_workspace_execution};
        use rabs_protocol::input_evidence::{DirectoryEnumeration, InputFileType, PositiveInput};
        use rabs_protocol::raw_bytes::RawBytes;
        use rabs_protocol::result_identity::ObjectId;

        // Real planner, key and wire assemblers with explicit inventory facts;
        // physical capture and installed producer authority have separate tests.
        for (own_generated, static_flag) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let native = "/__rabs/out/cargo/debug/build/provider/out";
            let own = "/__rabs/out/cargo/debug/build/workspace_app/out";
            let mut fixture = Fixture::workspace_metadata(Some("lib"), false);
            let dependency_path = format!("{}/libupstream.rmeta", fixture.plan.out_dir);
            fixture.argv.extend([
                format!("--extern=upstream={dependency_path}"),
                format!("-Lnative={native}/native"),
            ]);
            if static_flag {
                fixture.argv.push("-lstatic=provider".into());
            }
            let mut env = fixture.plan.execution_env.clone();
            if own_generated {
                env.push(("OUT_DIR".into(), own.into()));
            }
            let fresh = plan_canonical_workspace_execution(
                LiveRustcRequest {
                    argv: &fixture.argv,
                    cwd: &fixture.plan.cwd,
                    env: &env,
                },
                &fixture.plan.host_triple,
            );
            if !own_generated && static_flag {
                assert_eq!(
                    fresh.unwrap_err(),
                    rabs_key::live_dependency::LiveRefusal::MissingEnv("OUT_DIR"),
                    "direct native directives require their own Cargo build-script owner"
                );
                continue;
            }
            let fresh = fresh.unwrap();
            fixture.plan = plan_propagated_native_workspace_dag_metadata(&fresh).unwrap();
            let plan = &fixture.plan;
            let policy = CommittedDependencyPolicy::PropagatedNativeWorkspaceDagMetadata;
            assert_eq!(
                execution_mode(plan).unwrap(),
                DependencyExecutionMode::ClosedMetadata
            );
            fixture.context = DependencyExecContext::new_canonical_workspace_execution(
                DependencyExecutionMode::ClosedMetadata,
                plan.cwd.clone(),
                plan.out_dir.clone(),
                plan.dependency_dirs.clone(),
                Vec::new(),
                vec![DependencyArtifactRoot {
                    path: plan.out_dir.clone(),
                    prefix: "dependencies/0000".into(),
                }],
                plan.generated_root.clone(),
                fixture.context.source_directories().to_vec(),
                Vec::new(),
                plan.execution_env.clone(),
                [0x11; 32],
            )
            .unwrap();
            assert!(
                fixture.request().is_err(),
                "the native input mount cannot be omitted"
            );
            fixture.context = fixture
                .context
                .with_native_roots(vec![DependencyNativeRoot {
                    path: native.into(),
                    prefix: "native/0000".into(),
                    directories: vec!["empty".into(), "native".into()],
                }])
                .unwrap();
            let request = fixture.request().unwrap();
            assert_eq!(request["args"], json!(fixture.argv[1..]));
            assert_eq!(
                request["dependency_context"]["execution_mode"],
                "closed-metadata"
            );
            assert_eq!(
                request["dependency_context"]["native_roots"],
                json!([{
                    "path":native, "prefix":"native/0000", "directories":["empty","native"]
                }])
            );
            assert_eq!(
                request["dependency_context"]["generated_root"],
                json!(plan.generated_root)
            );
            assert_eq!(request["artifacts"]["files"], json!(plan.output_names()));
            let (mut inputs, toolchain) = workspace_metadata_key_facts(plan);
            let digest = |bytes: &[u8]| compute("rabs.test.propagated-native.v1", bytes);
            for (path, bytes) in [
                (
                    plan.native_input_virtual_path(0, "native/libprovider.a"),
                    b"static input".as_slice(),
                ),
                (
                    plan.native_record_virtual_path(0),
                    b"completed Cargo native record".as_slice(),
                ),
            ] {
                inputs.inputs.push(PositiveInput {
                    virtual_path: RawBytes::new(path.into_bytes()),
                    object: ObjectId(digest(bytes)),
                    file_type: InputFileType::Regular,
                    executable: false,
                    symlink_resolution: Vec::new(),
                });
            }
            for (path, entries) in [
                (plan.native_input_virtual_root(0), vec!["empty", "native"]),
                (plan.native_input_virtual_path(0, "empty"), Vec::new()),
                (
                    plan.native_input_virtual_path(0, "native"),
                    vec!["libprovider.a"],
                ),
            ] {
                inputs.directory_enumerations.push(DirectoryEnumeration {
                    virtual_path: RawBytes::new(path.into_bytes()),
                    entries: entries.into_iter().map(RawBytes::from).collect(),
                });
            }
            if own_generated {
                inputs.directory_enumerations.push(DirectoryEnumeration {
                    virtual_path: RawBytes::new(plan.generated_virtual_root().into_bytes()),
                    entries: Vec::new(),
                });
            }
            let dependency = CommittedWorkspaceDependency {
                path: dependency_path,
                producer_action: digest(b"action"),
                producer_descriptor: digest(b"descriptor"),
                producer_manifest: digest(b"manifest"),
                role: OutputRole::ProvisionalMetadata,
                virtual_path: RawBytes::from("libupstream.rmeta"),
                object: ObjectId(digest(b"exact committed metadata")),
            };
            let directories = vec![DependencyDirectoryFact {
                path: plan.out_dir.clone(),
                artifacts: vec![ExternFact {
                    path: dependency.path.clone(),
                    content_digest: dependency.object.0.clone(),
                }],
            }];
            let runtime = compute(
                rabs_key::live_dependency::remote::RUNTIME_COHORT_DOMAIN,
                b"runtime",
            );
            let key_for =
                |inputs: &ActionInputManifest, dependencies: &[CommittedWorkspaceDependency]| {
                    remote_committed_dependency_key(
                        plan,
                        policy,
                        &toolchain,
                        &directories,
                        dependencies,
                        inputs,
                        own_generated.then_some(b"".as_slice()),
                        "/__rabs/toolchain",
                        &fixture.toolchain.sha256,
                        &runtime,
                    )
                };
            let dependencies = vec![dependency];
            let key = key_for(&inputs, &dependencies).unwrap();
            assert_eq!(key.descriptor.key_epoch, 36);
            verify_execution_policy(
                plan,
                &key,
                DependencyExecutionMode::ClosedMetadata,
                Some(policy),
            )
            .unwrap();
            assert!(
                key_for(&inputs, &[]).is_err(),
                "captured bytes cannot supply producer authority"
            );
            let mut missing_record = inputs.clone();
            missing_record.inputs.retain(|input| {
                input.virtual_path.as_bytes() != plan.native_record_virtual_path(0).as_bytes()
            });
            assert!(key_for(&missing_record, &dependencies).is_err());
            for other in [
                None,
                Some(CommittedDependencyPolicy::WorkspaceDagMetadata),
                Some(CommittedDependencyPolicy::NativeGeneratedWorkspaceDagMetadata),
            ] {
                assert!(
                    verify_execution_policy(
                        plan,
                        &key,
                        DependencyExecutionMode::ClosedMetadata,
                        other
                    )
                    .is_err()
                );
            }
            for mode in [
                DependencyExecutionMode::Metadata,
                DependencyExecutionMode::Rlib,
            ] {
                assert!(verify_execution_policy(plan, &key, mode, Some(policy)).is_err());
                fixture.context = fixture.context.clone().with_execution_mode(mode);
                assert!(fixture.request().is_err());
            }
        }
    }

    #[test]
    fn generated_workspace_profiles_require_exact_context_contract_and_committed_capability() {
        use rabs_key::live_dependency::plan_canonical_workspace_execution;
        use rabs_key::live_dependency::workspace_cache::plan_closed_workspace_library;
        use rabs_key::live_dependency::workspace_dependency_cache::{
            CommittedWorkspaceDependency, plan_generated_terminal_workspace_metadata,
            plan_generated_workspace_dag_library,
        };
        use rabs_protocol::input_evidence::{DirectoryEnumeration, InputFileType, PositiveInput};
        use rabs_protocol::raw_bytes::RawBytes;
        use rabs_protocol::result_identity::ObjectId;

        // This boundary exercises actual request/key/policy assemblers. Real
        // retained trees and record generations are tested in canonical.rs;
        // these inventory facts do not assert compiler or TLS execution.
        for (archive, dag, native, terminal) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (true, true, false, false),
            (true, false, true, false),
            (true, true, true, false),
            (false, false, true, false),
            (false, true, true, false),
            (false, false, false, true),
            (false, true, false, true),
        ] {
            let root = "/__rabs/out/cargo/debug/build/workspace_app-123/out";
            let mut fixture =
                Fixture::workspace_metadata(Some(if terminal { "bin" } else { "lib" }), false);
            let dependency_path = format!("{}/libupstream.rmeta", fixture.plan.out_dir);
            if dag {
                fixture
                    .argv
                    .push(format!("--extern=upstream={dependency_path}"));
            }
            if archive {
                *fixture
                    .argv
                    .iter_mut()
                    .find(|arg| arg.starts_with("--emit="))
                    .unwrap() = "--emit=dep-info,metadata,link".into();
            }
            if native {
                fixture.argv.extend([
                    format!("-Lnative={root}/nested"),
                    "-lstatic=generated".into(),
                ]);
            }
            let mut env = fixture.plan.execution_env.clone();
            env.extend([
                ("OUT_DIR".into(), root.into()),
                ("BUILD_LABEL".into(), "pinned".into()),
            ]);
            let fresh = plan_canonical_workspace_execution(
                LiveRustcRequest {
                    argv: &fixture.argv,
                    cwd: &fixture.plan.cwd,
                    env: &env,
                },
                &fixture.plan.host_triple,
            )
            .unwrap();
            fixture.plan = if terminal {
                plan_generated_terminal_workspace_metadata(&fresh)
            } else if dag {
                plan_generated_workspace_dag_library(&fresh)
            } else {
                plan_closed_workspace_library(&fresh)
            }
            .unwrap();
            let policy = if terminal {
                Some(if dag {
                    CommittedDependencyPolicy::GeneratedWorkspaceTerminalMetadata
                } else {
                    CommittedDependencyPolicy::GeneratedWorkspaceTerminalLeafMetadata
                })
            } else {
                CommittedDependencyPolicy::from_source_kind(fixture.plan.source_kind)
            };
            assert_eq!(policy.is_some(), dag || terminal);
            let mode = if archive {
                DependencyExecutionMode::Rlib
            } else {
                DependencyExecutionMode::ClosedMetadata
            };
            assert_eq!(execution_mode(&fixture.plan).unwrap(), mode);
            fixture.context = fixture.context.with_execution_mode(mode);
            assert!(
                fixture.request().is_err(),
                "the correct execution mode with an absent generated mount authorized reuse"
            );
            fixture.context = DependencyExecContext::new_canonical_workspace_execution(
                mode,
                fixture.plan.cwd.clone(),
                fixture.plan.out_dir.clone(),
                fixture.plan.dependency_dirs.clone(),
                Vec::new(),
                if dag {
                    vec![DependencyArtifactRoot {
                        path: fixture.plan.out_dir.clone(),
                        prefix: "dependencies/0000".into(),
                    }]
                } else {
                    Vec::new()
                },
                Some(root.into()),
                fixture.context.source_directories().to_vec(),
                vec!["empty".into(), "nested".into()],
                fixture.plan.execution_env.clone(),
                [0x11; 32],
            )
            .unwrap();
            let request = fixture.request().unwrap();
            assert_eq!(request["args"], json!(fixture.argv[1..]));
            assert_eq!(request["dependency_context"]["generated_root"], root);
            assert_eq!(
                request["dependency_context"]["generated_directories"],
                json!(["empty", "nested"])
            );
            assert_eq!(
                request["dependency_context"]["env"],
                json!(fixture.plan.execution_env)
            );
            assert_eq!(
                request["dependency_context"]["execution_mode"],
                if archive { "rlib" } else { "closed-metadata" }
            );
            assert_eq!(
                request["dependency_context"]["version"],
                fixture.context.version()
            );
            assert_eq!(
                request["artifacts"]["files"],
                json!(fixture.plan.output_names())
            );
            assert_eq!(
                request["dependency_context"]["artifact_roots"],
                if dag {
                    json!([{"path":fixture.plan.out_dir,"prefix":"dependencies/0000"}])
                } else {
                    json!([])
                },
            );
            let exact = fixture.context.clone();
            let other_root = "/__rabs/out/cargo/debug/build/workspace_app-456/out";
            let mut other_env = fixture.plan.execution_env.clone();
            for (name, value) in &mut other_env {
                if name == "OUT_DIR" {
                    *value = other_root.into();
                }
            }
            fixture.context = DependencyExecContext::new_canonical_workspace_execution(
                mode,
                fixture.plan.cwd.clone(),
                fixture.plan.out_dir.clone(),
                fixture.plan.dependency_dirs.clone(),
                Vec::new(),
                exact.artifact_roots().to_vec(),
                Some(other_root.into()),
                exact.source_directories().to_vec(),
                exact.generated_directories().to_vec(),
                other_env,
                [0x11; 32],
            )
            .unwrap();
            assert!(
                fixture.request().is_err(),
                "another Cargo run supplied the generated mount"
            );
            fixture.context = exact;

            let plan = &fixture.plan;
            let digest = |bytes: &[u8]| {
                rabs_key::typed_digest::compute("rabs.test.generated-dag-mode.v1", bytes)
            };
            let dependencies = if dag {
                vec![CommittedWorkspaceDependency {
                    path: dependency_path.clone(),
                    producer_action: digest(b"committed producer action"),
                    producer_descriptor: digest(b"committed producer descriptor"),
                    producer_manifest: digest(b"committed producer manifest"),
                    role: OutputRole::ProvisionalMetadata,
                    virtual_path: RawBytes::from("libupstream.rmeta"),
                    object: ObjectId(digest(b"complete producer metadata bytes")),
                }]
            } else {
                Vec::new()
            };
            let directories = plan
                .dependency_dirs
                .iter()
                .map(|path| DependencyDirectoryFact {
                    path: path.clone(),
                    artifacts: dependencies
                        .iter()
                        .filter(|dependency| {
                            Path::new(&dependency.path).parent() == Some(Path::new(path))
                        })
                        .map(|dependency| rabs_key::live_dependency::ExternFact {
                            path: dependency.path.clone(),
                            content_digest: dependency.object.0.clone(),
                        })
                        .collect(),
                })
                .collect::<Vec<_>>();
            let (mut inputs, toolchain) = workspace_metadata_key_facts(plan);
            inputs.inputs.push(PositiveInput {
                virtual_path: RawBytes::new(
                    plan.generated_input_virtual_path("nested/value.rs")
                        .into_bytes(),
                ),
                object: ObjectId(rabs_key::typed_digest::compute(
                    "rabs.test.generated-mode.v1",
                    b"pub const VALUE: usize = 42;",
                )),
                file_type: InputFileType::Regular,
                executable: false,
                symlink_resolution: Vec::new(),
            });
            inputs.directory_enumerations.extend(
                [
                    (plan.generated_virtual_root(), vec!["empty", "nested"]),
                    (plan.generated_input_virtual_path("empty"), Vec::new()),
                    (
                        plan.generated_input_virtual_path("nested"),
                        vec!["value.rs"],
                    ),
                ]
                .into_iter()
                .map(|(path, entries)| DirectoryEnumeration {
                    virtual_path: RawBytes::new(path.into_bytes()),
                    entries: entries.into_iter().map(RawBytes::from).collect(),
                }),
            );
            if native {
                inputs.inputs.push(PositiveInput {
                    virtual_path: RawBytes::new(
                        plan.generated_input_virtual_path("nested/libgenerated.a")
                            .into_bytes(),
                    ),
                    object: ObjectId(digest(b"exact retained static archive")),
                    file_type: InputFileType::Regular,
                    executable: false,
                    symlink_resolution: Vec::new(),
                });
                inputs
                    .directory_enumerations
                    .last_mut()
                    .unwrap()
                    .entries
                    .insert(0, RawBytes::from("libgenerated.a"));
            }
            let runtime = rabs_key::typed_digest::compute(
                rabs_key::live_dependency::remote::RUNTIME_COHORT_DOMAIN,
                b"runtime",
            );
            let key = if let Some(policy) = policy {
                remote_committed_dependency_key(
                    plan,
                    policy,
                    &toolchain,
                    &directories,
                    &dependencies,
                    &inputs,
                    Some(b"cargo::rustc-env=BUILD_LABEL=pinned\n"),
                    "/__rabs/toolchain",
                    &fixture.toolchain.sha256,
                    &runtime,
                )
            } else {
                remote_closed_workspace_library_key(
                    plan,
                    &toolchain,
                    &directories,
                    &inputs,
                    Some(b"cargo::rustc-env=BUILD_LABEL=pinned\n"),
                    "/__rabs/toolchain",
                    &fixture.toolchain.sha256,
                    &runtime,
                )
            }
            .unwrap();
            assert_eq!(
                key.descriptor.key_epoch,
                match (archive, dag, native, terminal) {
                    (true, false, true, false) => 30,
                    (true, true, true, false) => 31,
                    (false, false, true, false) => 32,
                    (false, true, true, false) => 33,
                    (true, false, false, false) => 26,
                    (false, false, false, false) => 27,
                    (true, true, false, false) => 28,
                    (false, true, false, false) => 29,
                    (false, false, false, true) => 34,
                    (false, true, false, true) => 35,
                    _ => unreachable!("unsupported generated-terminal fixture"),
                }
            );
            verify_execution_policy(plan, &key, mode, policy).unwrap();
            assert!(verify_execution_policy(&fresh, &key, mode, policy).is_err());
            if dag || terminal {
                assert!(
                    verify_execution_policy(plan, &key, mode, None).is_err(),
                    "a generated descriptor replaced its retained input capability"
                );
                for other in [
                    CommittedDependencyPolicy::WorkspaceDagRlib,
                    CommittedDependencyPolicy::WorkspaceDagMetadata,
                    CommittedDependencyPolicy::GeneratedWorkspaceDagRlib,
                    CommittedDependencyPolicy::GeneratedWorkspaceDagMetadata,
                    CommittedDependencyPolicy::NativeGeneratedWorkspaceDagRlib,
                    CommittedDependencyPolicy::NativeGeneratedWorkspaceDagMetadata,
                    CommittedDependencyPolicy::WorkspaceTerminalLeafMetadata,
                    CommittedDependencyPolicy::WorkspaceTerminalMetadata,
                    CommittedDependencyPolicy::GeneratedWorkspaceTerminalLeafMetadata,
                    CommittedDependencyPolicy::GeneratedWorkspaceTerminalMetadata,
                ] {
                    if Some(other) != policy {
                        assert!(verify_execution_policy(plan, &key, mode, Some(other)).is_err());
                    }
                }
            }
            for mutation in 0..3 {
                let mut changed = key.clone();
                match mutation {
                    0 => {
                        changed.descriptor.sandbox_semantic_policy =
                            remote_workspace_execution_isolation_policy(&fresh).unwrap()
                    }
                    1 => changed.descriptor.execution_semantics.bytes[0] ^= 1,
                    _ => changed.descriptor.key_epoch = if archive { 16 } else { 17 },
                }
                changed.action_key =
                    rabs_key::action_key::compute_action_key(&changed.descriptor).final_key;
                changed.descriptor_digest = rabs_key::hit_verification::descriptor_digest(
                    &rabs_key::hit_verification::descriptor_canonical_bytes(&changed.descriptor),
                );
                assert!(verify_execution_policy(plan, &changed, mode, policy).is_err());
            }
            for other in [
                DependencyExecutionMode::Metadata,
                DependencyExecutionMode::Rlib,
                DependencyExecutionMode::ClosedMetadata,
            ] {
                if other != mode {
                    assert!(verify_execution_policy(plan, &key, other, policy).is_err());
                    let exact = fixture.context.clone();
                    fixture.context = exact.clone().with_execution_mode(other);
                    assert!(fixture.request().is_err());
                    fixture.context = exact;
                }
            }
        }
    }

    #[test]
    fn committed_workspace_metadata_requires_closed_mode_and_its_exact_provenance_descriptor() {
        use rabs_key::live_dependency::workspace_cache::plan_closed_workspace_library;
        use rabs_key::live_dependency::workspace_dependency_cache::{
            CommittedWorkspaceDependency, plan_committed_workspace_metadata,
            plan_committed_workspace_rlib,
        };
        use rabs_key::live_dependency::{ExternFact, plan_canonical_workspace_execution};
        use rabs_protocol::raw_bytes::RawBytes;
        use rabs_protocol::result_identity::ObjectId;

        // These facts exercise the actual key, mode and request assemblers.
        // They supply no installed-producer, TLS or live execution authority.
        let mut fixture = Fixture::workspace_metadata(Some("lib"), false);
        let leaf_fresh = fixture.plan.clone();
        let path = format!("{}/libupstream.rmeta", fixture.plan.out_dir);
        fixture.argv.push(format!("--extern=upstream={path}"));
        let fresh = plan_canonical_workspace_execution(
            LiveRustcRequest {
                argv: &fixture.argv,
                cwd: &leaf_fresh.cwd,
                env: &leaf_fresh.execution_env,
            },
            &leaf_fresh.host_triple,
        )
        .unwrap();
        fixture.plan = plan_committed_workspace_metadata(&fresh).unwrap();
        assert_eq!(
            execution_mode(&fixture.plan).unwrap(),
            DependencyExecutionMode::ClosedMetadata
        );
        assert!(
            fixture.request().is_err(),
            "ordinary Metadata cannot authorize committed metadata"
        );
        let strict = DependencyExecContext::new_canonical_workspace_execution(
            DependencyExecutionMode::ClosedMetadata,
            fixture.plan.cwd.clone(),
            fixture.plan.out_dir.clone(),
            fixture.plan.dependency_dirs.clone(),
            Vec::new(),
            vec![DependencyArtifactRoot {
                path: fixture.plan.out_dir.clone(),
                prefix: "dependencies/0000".into(),
            }],
            None,
            fixture.context.source_directories().to_vec(),
            Vec::new(),
            fixture.plan.execution_env.clone(),
            [0x11; 32],
        )
        .unwrap();
        for mode in [
            DependencyExecutionMode::Metadata,
            DependencyExecutionMode::Rlib,
        ] {
            fixture.context = strict.clone().with_execution_mode(mode);
            assert!(fixture.request().is_err(), "{mode:?}");
        }
        fixture.context = strict;
        let request = fixture.request().unwrap();
        assert_eq!(request["args"], json!(fixture.argv[1..]));
        assert_eq!(request["jobserver_grant"], 3);
        assert_eq!(
            request["dependency_context"]["execution_mode"],
            "closed-metadata"
        );
        assert_eq!(
            request["dependency_context"]["version"],
            rabs_sandbox::dependency_context::CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION
        );
        assert_eq!(
            request["dependency_context"]["artifact_roots"],
            json!([
                {"path":fixture.plan.out_dir,"prefix":"dependencies/0000"}
            ])
        );

        let digest =
            |bytes: &[u8]| rabs_key::typed_digest::compute("rabs.test.committed-mode.v1", bytes);
        let dependency = CommittedWorkspaceDependency {
            path: path.clone(),
            producer_action: digest(b"producer action"),
            producer_descriptor: digest(b"producer descriptor"),
            producer_manifest: digest(b"producer manifest"),
            role: OutputRole::ProvisionalMetadata,
            virtual_path: RawBytes::from("libupstream.rmeta"),
            object: ObjectId(digest(b"exact metadata")),
        };
        let directories = vec![DependencyDirectoryFact {
            path: fixture.plan.out_dir.clone(),
            artifacts: vec![ExternFact {
                path,
                content_digest: dependency.object.0.clone(),
            }],
        }];
        let dependencies = vec![dependency];
        let (inputs, toolchain) = workspace_metadata_key_facts(&fixture.plan);
        let runtime = rabs_key::typed_digest::compute(
            rabs_key::live_dependency::remote::RUNTIME_COHORT_DOMAIN,
            b"runtime",
        );
        let key = remote_committed_workspace_metadata_key(
            &fixture.plan,
            &toolchain,
            &directories,
            &dependencies,
            &inputs,
            None,
            "/__rabs/toolchain",
            &fixture.toolchain.sha256,
            &runtime,
        )
        .unwrap();
        assert_eq!(key.descriptor.key_epoch, 19);
        let policy = Some(CommittedDependencyPolicy::WorkspaceMetadata);
        assert!(
            verify_execution_policy(
                &fixture.plan,
                &key,
                DependencyExecutionMode::ClosedMetadata,
                policy
            )
            .is_ok()
        );
        for mode in [
            DependencyExecutionMode::Metadata,
            DependencyExecutionMode::Rlib,
        ] {
            assert!(verify_execution_policy(&fixture.plan, &key, mode, policy).is_err());
        }
        let leaf = plan_closed_workspace_library(&leaf_fresh).unwrap();
        let leaf_key = remote_closed_workspace_library_key(
            &leaf,
            &toolchain,
            &[DependencyDirectoryFact {
                path: leaf.out_dir.clone(),
                artifacts: Vec::new(),
            }],
            &inputs,
            None,
            "/__rabs/toolchain",
            &fixture.toolchain.sha256,
            &runtime,
        )
        .unwrap();
        let mut archive_fresh = fresh.clone();
        archive_fresh.invocation.emit.push("link".into());
        archive_fresh.outputs = rabs_key::output_derivation::derive_workspace_output_declarations(
            &archive_fresh.invocation,
            &archive_fresh.host_triple,
        )
        .unwrap();
        let archive = plan_committed_workspace_rlib(&archive_fresh).unwrap();
        let archive_key = remote_committed_workspace_rlib_key(
            &archive,
            &toolchain,
            &directories,
            &dependencies,
            &inputs,
            None,
            "/__rabs/toolchain",
            &fixture.toolchain.sha256,
            &runtime,
        )
        .unwrap();
        for other in [&leaf_key, &archive_key] {
            assert!(
                verify_execution_policy(
                    &fixture.plan,
                    other,
                    DependencyExecutionMode::ClosedMetadata,
                    policy,
                )
                .is_err()
            );
        }
        assert!(
            verify_execution_policy(&leaf, &key, DependencyExecutionMode::ClosedMetadata, policy)
                .is_err()
        );
        assert!(
            verify_execution_policy(&archive, &key, DependencyExecutionMode::Rlib, policy).is_err()
        );
        for mutation in 0..4 {
            let mut changed = key.clone();
            match mutation {
                0 => changed.descriptor.key_epoch = 6,
                1 => changed.descriptor.projection_epoch += 1,
                2 => {
                    changed.descriptor.sandbox_semantic_policy =
                        leaf_key.descriptor.sandbox_semantic_policy.clone()
                }
                _ => {
                    changed.descriptor.execution_semantics =
                        archive_key.descriptor.execution_semantics.clone()
                }
            }
            changed.action_key =
                rabs_key::action_key::compute_action_key(&changed.descriptor).final_key;
            changed.descriptor_digest = rabs_key::hit_verification::descriptor_digest(
                &rabs_key::hit_verification::descriptor_canonical_bytes(&changed.descriptor),
            );
            assert!(
                verify_execution_policy(
                    &fixture.plan,
                    &changed,
                    DependencyExecutionMode::ClosedMetadata,
                    policy,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn workspace_metadata_requests_preserve_harness_argv_outputs_and_frontend_grants() {
        for (kind, harness) in [(Some("bin"), false), (Some("lib"), true), (None, true)] {
            let mut fixture = Fixture::workspace_metadata(kind, harness);
            let request = fixture.request().unwrap();
            assert_eq!(request["args"], json!(fixture.argv[1..]));
            assert_eq!(request["jobserver_grant"], 3);
            assert_eq!(request["dependency_context"]["execution_mode"], "metadata");
            assert_eq!(
                request["dependency_context"]["version"],
                rabs_sandbox::dependency_context::CANONICAL_WORKSPACE_CONTEXT_VERSION
            );
            assert_eq!(
                request["artifacts"]["files"],
                json!(["libworkspace_app.rmeta", "workspace_app.d"])
            );
            fixture.context = fixture
                .context
                .with_execution_mode(DependencyExecutionMode::Rlib);
            assert!(fixture.request().is_err());
        }
    }

    #[test]
    fn canonical_request_binds_its_context_without_translating_compiler_names() {
        let mut fixture = Fixture::canonical();
        let request = fixture.request().unwrap();
        assert_eq!(request["program"], "/__rabs/toolchain/bin/rustc");
        assert_eq!(request["args"], json!(fixture.argv[1..]));
        assert_eq!(
            request["dependency_context"]["version"],
            CANONICAL_DEPENDENCY_CONTEXT_VERSION
        );
        assert_eq!(request["dependency_context"]["execution_mode"], "metadata");
        assert_eq!(
            request["dependency_context"]["out_dir"],
            "/__rabs/out/cargo/debug/deps"
        );
        assert_eq!(
            request["dependency_context"]["env"],
            json!(fixture.plan.execution_env)
        );
        assert_eq!(
            request["artifacts"]["files"],
            json!(fixture.plan.output_names())
        );
        fixture.plan.canonical_cargo = false;
        assert!(
            fixture.request().is_err(),
            "canonical context authorized an ordinary plan"
        );
        let mut ordinary = Fixture::new(&[]);
        ordinary.plan.canonical_cargo = true;
        assert!(
            ordinary.request().is_err(),
            "ordinary context authorized a canonical plan"
        );
    }

    #[test]
    fn canonical_archive_request_requires_the_closed_archive_mode() {
        for emit in ["dep-info,link", "dep-info,metadata,link"] {
            let mut fixture = Fixture::canonical_with_outputs(emit);
            let request = fixture.request().unwrap();
            assert_eq!(
                request["dependency_context"]["version"],
                CANONICAL_DEPENDENCY_CONTEXT_VERSION
            );
            assert_eq!(request["dependency_context"]["execution_mode"], "rlib");
            assert_eq!(request["args"], json!(fixture.argv[1..]));
            assert_eq!(
                request["artifacts"]["files"],
                json!(fixture.plan.output_names())
            );
            assert!(
                fixture
                    .plan
                    .output_names()
                    .iter()
                    .any(|name| name.ends_with(".rlib"))
            );
            fixture.context = fixture
                .context
                .with_execution_mode(DependencyExecutionMode::Metadata);
            assert!(
                fixture.request().is_err(),
                "metadata namespace must not authorize archive codegen"
            );
        }
    }

    #[test]
    fn canonical_generated_request_retains_exact_input_binding_in_both_output_modes() {
        let root = "/__rabs/out/cargo/debug/build/parallel-123/out";
        for emit in ["dep-info,metadata", "dep-info,metadata,link"] {
            let mut fixture = Fixture::canonical_with_generated(emit, Some(root));
            fixture.context = fixture
                .context
                .with_generated_directories(vec!["empty".into(), "empty/child".into()])
                .unwrap();
            let request = fixture.request().unwrap();
            assert_eq!(request["dependency_context"]["generated_root"], root);
            assert_eq!(
                request["dependency_context"]["generated_directories"],
                json!(["empty", "empty/child"])
            );
            assert_eq!(
                request["dependency_context"]["version"],
                CANONICAL_DEPENDENCY_CONTEXT_VERSION
            );
            assert_eq!(request["args"], json!(fixture.argv[1..]));
            assert_eq!(
                request["dependency_context"]["env"],
                json!(fixture.plan.execution_env)
            );

            // Neither a context without a generated mount nor a context for
            // another completed Cargo run may execute this keyed invocation.
            fixture.context = Fixture::canonical_with_outputs(emit).context;
            assert!(fixture.request().is_err());
            fixture.context = Fixture::canonical_with_generated(
                emit,
                Some("/__rabs/out/cargo/debug/build/parallel-456/out"),
            )
            .context;
            assert!(fixture.request().is_err());
        }
    }

    #[test]
    fn canonical_runtime_io_uses_retained_roots_without_changing_the_wire_request() {
        use std::os::unix::fs::DirBuilderExt;
        let owner = Arc::new(crate::test_util::private_tempdir());
        let roots = [
            "/__rabs/workspace",
            "/__rabs/cargo-home",
            "/__rabs/toolchain",
            "/__rabs/out/cargo",
            "/__rabs/home",
        ];
        let mappings = roots
            .into_iter()
            .enumerate()
            .map(|(index, visible)| {
                let backing = owner.path().join(index.to_string());
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&backing)
                    .unwrap();
                (PathBuf::from(visible), backing)
            })
            .collect();
        let paths = CanonicalPaths::new(Arc::clone(&owner), mappings).unwrap();
        let fixture = Fixture::canonical();
        let before = fixture.request().unwrap();
        let observed = original_loader_search_paths(&fixture.plan, Some(&paths)).unwrap();
        assert_eq!(
            observed,
            [
                owner.path().join("3/debug/deps"),
                owner.path().join("3/debug"),
                owner.path().join("2/lib")
            ]
        );
        assert_eq!(fixture.request().unwrap(), before);
        assert!(
            !serde_json::to_string(&before)
                .unwrap()
                .contains(owner.path().to_str().unwrap())
        );
        assert!(physical_paths(&["/unowned/lib".into()], Some(&paths)).is_err());
        let mut empty_loader = fixture.plan.clone();
        empty_loader
            .execution_env
            .iter_mut()
            .find(|(name, _)| name == "LD_LIBRARY_PATH")
            .unwrap()
            .1
            .clear();
        assert!(
            original_loader_search_paths(&empty_loader, Some(&paths))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            empty_loader
                .execution_env
                .iter()
                .find(|(name, _)| name == "LD_LIBRARY_PATH")
                .unwrap()
                .1,
            ""
        );
        std::fs::rename(owner.path().join("3"), owner.path().join("retained-target")).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(owner.path().join("3"))
            .unwrap();
        assert!(original_loader_search_paths(&fixture.plan, Some(&paths)).is_err());
    }

    #[test]
    fn unthreaded_metadata_keeps_the_existing_single_slot_request() {
        let fixture = Fixture::new(&[]);
        let wire = fixture.request().unwrap();
        assert_eq!(wire["jobserver_grant"], 1);
        assert_eq!(wire["kind"], "canonical-exec");
        assert_eq!(wire["request_id"], 17);
        assert_eq!(wire["program"], "/toolchain/bin/rustc");
        assert_eq!(wire["args"], json!(fixture.argv[1..]));
        assert_eq!(
            wire["source_manifest"],
            json!({"fixture":"unexecuted-source-manifest"})
        );
        assert_eq!(wire["toolchain_transfer"], TOOLCHAIN_TRANSFER_VERSION);
        assert_eq!(
            wire["toolchain_identity"],
            toolchain_identity_value(&fixture.toolchain)
        );
        assert_eq!(wire["dependency_context"], context_value(&fixture.context));
        assert_eq!(
            wire["dependency_execution_host"],
            DependencyExecutionHost::LinuxX86_64.as_str(),
        );
        assert_eq!(wire["artifacts"]["unit"], "dependency-0000000000000011");
        assert_eq!(
            wire["artifacts"]["files"],
            json!(fixture.plan.output_names())
        );
        assert_eq!(wire.as_object().unwrap().len(), 11);
    }

    #[test]
    fn dependency_placement_and_dispatch_bind_compiler_host_instead_of_output_target() {
        let fixture = Fixture::new(&["--target=aarch64-unknown-linux-gnu"]);
        assert_eq!(fixture.plan.host_triple, "x86_64-unknown-linux-gnu");
        assert_eq!(fixture.plan.target_triple, "aarch64-unknown-linux-gnu");
        let requirements = dependency_execution_requirements(
            &fixture.plan,
            &fixture.argv,
            &fixture.context,
            &fixture.toolchain,
        )
        .unwrap();
        let wire = fixture.request().unwrap();
        for request in [&requirements, &wire] {
            assert_eq!(
                request["dependency_execution_host"],
                DependencyExecutionHost::LinuxX86_64.as_str(),
            );
            assert_eq!(request["args"], json!(fixture.argv[1..]));
        }
        assert!(requirements.get("request_id").is_none());
        assert!(requirements["artifacts"].get("unit").is_none());
    }

    #[test]
    fn unsupported_compiler_host_cannot_be_placed_using_a_supported_output_target() {
        let mut fixture = Fixture::new(&["--target=aarch64-unknown-linux-gnu"]);
        fixture.plan.host_triple = "x86_64-unknown-freebsd".into();
        let error = dependency_execution_requirements(
            &fixture.plan,
            &fixture.argv,
            &fixture.context,
            &fixture.toolchain,
        )
        .unwrap_err();
        assert!(error.contains("compiler host requires a supported native Linux ISA"));
        assert_eq!(fixture.request().unwrap_err(), error);
    }

    #[test]
    fn explicit_frontend_parallelism_reaches_the_real_request_without_rewriting_it() {
        for (flags, expected) in [
            (vec!["-Zthreads=1"], 1),
            (vec!["-Z", "threads=2"], 2),
            (vec!["-Zthreads=8"], 8),
            (vec!["-Z", "threads=0008"], 8),
            (vec!["-Zthreads=64"], 64),
        ] {
            let fixture = Fixture::new(&flags);
            let args_before = fixture.argv.clone();
            let invocation_before = fixture.plan.invocation.canonical_bytes();
            let environment_before = fixture.plan.execution_env.clone();
            let keyed_before = fixture.plan.keyed_env.clone();
            let wire = fixture.request().unwrap();
            assert_eq!(wire["jobserver_grant"], expected, "{flags:?}");
            assert_eq!(wire["args"], json!(args_before[1..]));
            assert_eq!(fixture.argv, args_before);
            assert_eq!(fixture.plan.invocation.canonical_bytes(), invocation_before);
            assert_eq!(fixture.plan.execution_env, environment_before);
            assert_eq!(fixture.plan.keyed_env, keyed_before);
            assert_eq!(
                wire["dependency_context"]["env"],
                json!(fixture.context.env())
            );
        }
    }

    #[test]
    fn repeated_thread_controls_preserve_the_last_explicit_compiler_setting() {
        for (flags, expected) in [
            (vec!["-Zthreads=8", "-Z", "threads=2"], 2),
            (vec!["-Z", "threads=2", "-Zthreads=8"], 8),
            (vec!["-Zthreads=8", "-Zembed-metadata=no", "-Zthreads=1"], 1),
        ] {
            let fixture = Fixture::new(&flags);
            let wire = fixture.request().unwrap();
            assert_eq!(wire["jobserver_grant"], expected, "{flags:?}");
            assert_eq!(wire["args"], json!(fixture.argv[1..]));
        }
    }

    #[test]
    fn metadata_grant_does_not_infer_jobs_from_environment_or_codegen_units() {
        for flags in [
            vec![],
            vec!["-Ccodegen-units=256"],
            vec!["-Zembed-metadata=no"],
        ] {
            let fixture = Fixture::new(&flags);
            assert_eq!(fixture.request().unwrap()["jobserver_grant"], 1);
            assert!(
                fixture
                    .context
                    .env()
                    .iter()
                    .any(|(name, value)| name == "NUM_JOBS" && value == "128")
            );
            assert!(
                fixture
                    .context
                    .env()
                    .iter()
                    .any(|(name, value)| name == "RUSTFLAGS" && value == "-Zthreads=64")
            );
        }
    }

    #[test]
    fn malformed_or_implicit_thread_counts_never_fall_back_to_one_slot() {
        for value in [
            "",
            "0",
            "-1",
            "+2",
            " 2",
            "2 ",
            "2.0",
            "0x8",
            "auto",
            "4294967296",
        ] {
            for overridden in [false, true] {
                let mut fixture = Fixture::new(&[]);
                fixture.argv.push(format!("-Zthreads={value}"));
                if overridden {
                    fixture.argv.push("-Zthreads=8".into());
                }
                // Deliberately bypass the planner here so this exercises the
                // last pre-dispatch guard, not only planner rejection.
                fixture.plan.invocation = rabs_key::invocation::parse(&fixture.argv, None).unwrap();
                assert!(
                    fixture.request().is_err(),
                    "{value:?}, overridden={overridden}"
                );
            }
        }
        let mut fixture = Fixture::new(&[]);
        fixture.argv.push("-Zthreads".into());
        fixture.plan.invocation = rabs_key::invocation::parse(&fixture.argv, None).unwrap();
        assert!(fixture.request().is_err());
    }

    #[test]
    fn execution_cannot_borrow_another_invocations_resource_or_action_identity() {
        let fixture = Fixture::new(&["-Zthreads=8"]);
        let mut changed = fixture.argv.clone();
        *changed.last_mut().unwrap() = "-Zthreads=2".into();
        let mut other_compiler = fixture.argv.clone();
        other_compiler[0] = "/other-toolchain/bin/rustc".into();
        let mut other_source = fixture.argv.clone();
        other_source[1] = format!("{PACKAGE}/src/other.rs");
        for argv in [Vec::new(), changed, other_compiler, other_source] {
            assert!(dependency_execution_grant(&fixture.plan, &argv).is_err());
        }
        assert_eq!(
            dependency_execution_grant(&fixture.plan, &fixture.argv).unwrap(),
            8
        );
    }

    #[test]
    fn resource_selection_never_substitutes_another_output_class_or_context() {
        for emit in [
            "dep-info,link",
            "dep-info,metadata,link",
            "dep-info",
            "metadata",
        ] {
            let mut fixture = Fixture::new(&["-Zthreads=8"]);
            *fixture
                .argv
                .iter_mut()
                .find(|arg| arg.starts_with("--emit="))
                .unwrap() = format!("--emit={emit}");
            fixture.plan.invocation = rabs_key::invocation::parse(&fixture.argv, None).unwrap();
            assert!(fixture.request().is_err(), "{emit}");
        }
    }

    #[test]
    fn archive_execution_requires_the_enforced_mode_and_preserves_all_outputs() {
        for emit in ["dep-info,link", "dep-info,metadata,link"] {
            let mut fixture = Fixture::with_outputs(&["-Zthreads=3"], emit);
            assert!(
                fixture.request().is_err(),
                "metadata context cannot execute archives"
            );
            fixture.context = fixture
                .context
                .with_execution_mode(DependencyExecutionMode::Rlib);
            let wire = fixture.request().unwrap();
            assert_eq!(wire["dependency_context"]["execution_mode"], "rlib");
            assert_eq!(
                wire["dependency_context"]["version"],
                DEPENDENCY_CONTEXT_VERSION
            );
            assert_eq!(wire["jobserver_grant"], 3);
            assert_eq!(wire["args"], json!(fixture.argv[1..]));
            assert!(
                fixture
                    .plan
                    .output_names()
                    .iter()
                    .any(|name| name.ends_with(".rlib"))
            );
            assert_eq!(
                wire["artifacts"]["files"],
                json!(fixture.plan.output_names())
            );
            assert!(
                rabs_key::live_dependency::check_dependency_cache_read_closure(
                    &fixture.plan.invocation
                )
                .is_err(),
                "remote resource admission must not relax unsandboxed caching"
            );
        }
        let mut metadata = Fixture::new(&[]);
        metadata.context = metadata
            .context
            .with_execution_mode(DependencyExecutionMode::Rlib);
        assert!(metadata.request().is_err());
    }

    #[test]
    fn remote_cache_policy_must_match_the_enforced_namespace_and_exact_descriptor() {
        use rabs_key::live_dependency::remote::RUNTIME_COHORT_DOMAIN;
        use rabs_protocol::input_evidence::{
            INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, PositiveInput,
        };
        use rabs_protocol::raw_bytes::RawBytes;
        use rabs_protocol::result_identity::ObjectId;

        let key_for = |fixture: &Fixture| {
            let plan = &fixture.plan;
            let toolchain = ToolchainFacts {
                compiler_binary_digest: rabs_key::typed_digest::compute("rabs.test.v1", b"rustc"),
                verbose_version: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu\nLLVM version: 21"
                    .into(),
                sysroot_root_digest: rabs_key::typed_digest::compute("rabs.test.v1", b"sysroot"),
                runtime_libraries: Vec::new(),
            };
            let directories = plan
                .dependency_dirs
                .iter()
                .map(|path| DependencyDirectoryFact {
                    path: path.clone(),
                    artifacts: Vec::new(),
                })
                .collect::<Vec<_>>();
            let inputs = ActionInputManifest {
                schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
                inputs: ["Cargo.toml", "src/lib.rs"]
                    .into_iter()
                    .map(|relative| PositiveInput {
                        virtual_path: RawBytes::new(plan.input_virtual_path(relative).into_bytes()),
                        object: ObjectId(rabs_key::typed_digest::compute(
                            "rabs.test.v1",
                            relative.as_bytes(),
                        )),
                        file_type: InputFileType::Regular,
                        executable: false,
                        symlink_resolution: Vec::new(),
                    })
                    .collect(),
                ..ActionInputManifest::default()
            };
            remote_dependency_key(
                plan,
                &toolchain,
                &directories,
                &inputs,
                None,
                "/toolchain",
                &[0x22; 32],
                &rabs_key::typed_digest::compute(RUNTIME_COHORT_DOMAIN, b"runtime"),
            )
            .unwrap()
        };
        let metadata = Fixture::new(&[]);
        let archive = Fixture::with_outputs(&[], "dep-info,metadata,link");
        let metadata_key = key_for(&metadata);
        let archive_key = key_for(&archive);
        assert!(
            verify_execution_policy(
                &metadata.plan,
                &metadata_key,
                DependencyExecutionMode::Metadata,
                None,
            )
            .is_ok()
        );
        assert!(
            verify_execution_policy(
                &archive.plan,
                &archive_key,
                DependencyExecutionMode::Rlib,
                None
            )
            .is_ok()
        );
        for (plan, key, mode) in [
            (
                &archive.plan,
                &archive_key,
                DependencyExecutionMode::Metadata,
            ),
            (&metadata.plan, &metadata_key, DependencyExecutionMode::Rlib),
            (&archive.plan, &metadata_key, DependencyExecutionMode::Rlib),
            (
                &metadata.plan,
                &archive_key,
                DependencyExecutionMode::Metadata,
            ),
        ] {
            assert!(verify_execution_policy(plan, key, mode, None).is_err());
        }
        let mut forged = archive_key.clone();
        forged.descriptor.sandbox_semantic_policy = metadata_key.descriptor.sandbox_semantic_policy;
        assert!(
            verify_execution_policy(&archive.plan, &forged, DependencyExecutionMode::Rlib, None)
                .is_err()
        );
        let mut forged = archive_key.clone();
        forged.action_key = metadata_key.action_key;
        assert!(
            verify_execution_policy(&archive.plan, &forged, DependencyExecutionMode::Rlib, None)
                .is_err()
        );
        let mut forged = archive_key;
        forged.descriptor_digest = metadata_key.descriptor_digest;
        assert!(
            verify_execution_policy(&archive.plan, &forged, DependencyExecutionMode::Rlib, None)
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn recovery_binds_the_selected_cpu_grant_without_reexecution_authority() {
        let fixture = Fixture::new(&["-Zthreads=8"]);
        let wire = fixture.request().unwrap();
        let parent = crate::test_util::private_tempdir();
        let mut directory = recovery::ResultDirectory::new(parent.path()).unwrap();
        directory
            .record_request(
                &wire,
                "fixture-action",
                &json!({"remote_protocol":1, "worker_id":"worker-a",
                    "worker_spki_sha256":"ab".repeat(32), "listen":"127.0.0.1:9123"}),
            )
            .unwrap();
        let path = directory.path().to_path_buf();
        drop(directory);
        let saved = std::fs::read(path.join("request.json")).unwrap();
        assert_eq!(saved, serde_json::to_vec(&wire).unwrap());
        let record: Value =
            serde_json::from_slice(&std::fs::read(path.join("recovery.json")).unwrap()).unwrap();
        assert_eq!(record["request_sha256"], hex(&Sha256::digest(&saved)));
        let mut changed = wire.clone();
        changed["jobserver_grant"] = json!(1);
        assert_ne!(
            record["request_sha256"],
            hex(&Sha256::digest(serde_json::to_vec(&changed).unwrap()))
        );
        assert_eq!(record["reexecute"], false);
        assert_eq!(record["publication_authorized"], false);
        assert_eq!(record["execution_state"], "unknown");
    }

    #[test]
    fn scheduler_placement_hard_exclusions_fail_closed_before_scoring() {
        let now = Instant::now();
        let idle = StandbyLoad::observe(&json!({"slots": 4}), &json!(50), now).unwrap();

        let stale = evaluate_worker_placement(
            "worker-stale",
            1,
            idle,
            0,
            false,
            2,
            false,
            AdminIntent::Active,
            10 << 30,
            None,
            None,
        );
        assert_eq!(
            stale.hard_exclusion,
            Err(HardExclusion::UntrustedHealthEvidence)
        );
        assert!(matches!(
            stale.candidate_receipt.decision,
            AdmissionDecision::Exclude {
                rule: "snapshot-freshness",
                ..
            }
        ));

        let draining = evaluate_worker_placement(
            "worker-draining",
            1,
            idle,
            0,
            false,
            2,
            true,
            AdminIntent::Draining,
            10 << 30,
            None,
            None,
        );
        assert_eq!(draining.hard_exclusion, Err(HardExclusion::AdminExcluded));
        assert!(matches!(
            draining.candidate_receipt.decision,
            AdmissionDecision::Exclude {
                rule: "admin-intent",
                ..
            }
        ));

        let full_disk = evaluate_worker_placement(
            "worker-low-disk",
            1,
            idle,
            0,
            false,
            2,
            true,
            AdminIntent::Active,
            1024,
            None,
            None,
        );
        assert_eq!(
            full_disk.hard_exclusion,
            Err(HardExclusion::InsufficientHeadroom)
        );
        assert!(matches!(
            full_disk.candidate_receipt.decision,
            AdmissionDecision::Exclude {
                rule: "disk-envelope",
                ..
            }
        ));
    }

    #[test]
    fn scheduler_placement_scores_health_break_even_and_critical_path_deterministically() {
        let now = Instant::now();
        let idle = StandbyLoad::observe(&json!({"slots": 4}), &json!(20), now).unwrap();
        let busy = StandbyLoad::observe(&json!({"slots": 4}), &json!(380), now).unwrap();

        let warm_idle = evaluate_worker_placement(
            "worker-warm",
            7,
            idle,
            16 << 20,
            true,
            8,
            true,
            AdminIntent::Active,
            10 << 30,
            None,
            None,
        );
        let cold_busy = evaluate_worker_placement(
            "worker-busy",
            7,
            busy,
            0,
            false,
            8,
            true,
            AdminIntent::Active,
            10 << 30,
            None,
            None,
        );
        let small_fanout = evaluate_worker_placement(
            "worker-warm",
            7,
            idle,
            16 << 20,
            true,
            1,
            true,
            AdminIntent::Active,
            10 << 30,
            None,
            None,
        );

        assert_eq!(warm_idle.hard_exclusion, Ok(()));
        assert_eq!(cold_busy.hard_exclusion, Ok(()));
        assert!(warm_idle.admission_score() > cold_busy.admission_score());
        assert!(
            warm_idle.break_even.remote_completion_ms < cold_busy.break_even.remote_completion_ms
        );
        assert!(warm_idle.remote_wins_break_even());
        assert!(warm_idle.critical_path_score > small_fanout.critical_path_score);
    }

    #[test]
    fn worker_standby_psi_drives_coord_speculation_pressure_brownout() {
        use crate::coord::live_dependency::remote::worker_pool_tests::{pool, scheduling_hello};
        use rabs_scheduler::speculation_brownout::PressureBand;

        let dir = crate::test_util::private_tempdir();
        let workers = pool(dir.path(), 2);
        let coord = Arc::new(crate::coord::live::CoordLive::new());
        coord.mark_up();

        // Unknown PSI never fabricates zero or mutates coordinator pressure.
        assert_eq!(workers.worst_fresh_stall_permille(Instant::now()), None);
        assert_eq!(coord.speculation_pressure().unwrap(), PressureBand::Normal);

        // Two standby workers advertise fresh PSI (200 and 700 permille) -> Soft brownout.
        let mut mild = scheduling_hello();
        mild["memory_psi_permille"] = json!(200);
        let mut soft_stalled = scheduling_hello();
        soft_stalled["io_psi_permille"] = json!(700);
        let _adv0 = workers.workers[0].advertise_for_test(&mild);
        let adv1 = workers.workers[1].advertise_for_test(&soft_stalled);
        let stall = workers.worst_fresh_stall_permille(Instant::now()).unwrap();
        assert_eq!(stall, 700);
        let applied = coord
            .apply_speculation_pressure_permille(
                stall,
                crate::coord::live::DEFAULT_SPECULATION_SOFT_PRESSURE_PERMILLE,
                crate::coord::live::DEFAULT_SPECULATION_HARD_PRESSURE_PERMILLE,
            )
            .unwrap();
        assert_eq!(applied, PressureBand::Soft);
        assert_eq!(coord.speculation_pressure().unwrap(), PressureBand::Soft);

        // Escalating worker PSI to 920 permille triggers Hard brownout.
        drop(adv1);
        let mut hard_stalled = scheduling_hello();
        hard_stalled["memory_psi_permille"] = json!(920);
        let _adv1_hard = workers.workers[1].advertise_for_test(&hard_stalled);
        let stall = workers.worst_fresh_stall_permille(Instant::now()).unwrap();
        assert_eq!(stall, 920);
        let applied = coord
            .apply_speculation_pressure_permille(
                stall,
                crate::coord::live::DEFAULT_SPECULATION_SOFT_PRESSURE_PERMILLE,
                crate::coord::live::DEFAULT_SPECULATION_HARD_PRESSURE_PERMILLE,
            )
            .unwrap();
        assert_eq!(applied, PressureBand::Hard);
        assert_eq!(coord.speculation_pressure().unwrap(), PressureBand::Hard);
    }
}
