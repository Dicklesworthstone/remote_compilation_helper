//! In-memory custody of already admitted operations across transport loss.
//!
//! A reservation can be activated only by its original input owner. Resume
//! can take an existing payload, but cannot construct one or run a build.
//! Entries remain bound to one TLS peer and one complete coordinator authority;
//! neither this registry nor its tokens promise recovery after process restart.

use rabs_protocol::authority::CoordinatorAuthority;
use rabs_protocol::durable_ids::BuildOperationId;
use rabs_protocol::reconnect::{ResumableToken, SubscriberId};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const REAP_POLL: Duration = Duration::from_millis(100);

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "remote operation is unavailable for this peer, token, or authority",
    )
}

// Destructors must still drain custody after a panic. No lock guards cross
// user code, filesystem work, thread joins, or an await point.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Entry<T> {
    peer: [u8; 32],
    token: ResumableToken,
    stopped: Arc<AtomicBool>,
    drained: Arc<AtomicBool>,
    state: Mutex<State<T>>,
}

/// Only the owner that has dropped the complete payload can satisfy this
/// receipt. A cancellation flag or retired token does not prove that Cargo
/// and its operation admission have drained.
pub(super) struct CancellationReceipt(Arc<AtomicBool>);

impl CancellationReceipt {
    pub(super) fn is_drained(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Input preparation owns files and an admission before activation creates
/// the final payload. Declare this guard BEFORE those resources so a failed
/// reservation is confirmed only after they drop. Successful activation
/// transfers confirmation to the payload's owner.
pub(super) struct InputDrainGuard<T> {
    registry: Arc<Registry<T>>,
    entry: Arc<Entry<T>>,
    armed: bool,
}

impl<T> InputDrainGuard<T> {
    pub(super) fn activated(mut self) {
        self.armed = false;
    }
}

impl<T> Drop for InputDrainGuard<T> {
    fn drop(&mut self) {
        if self.armed {
            self.registry.remove_retired(&self.entry);
            if !thread::panicking() {
                self.entry.drained.store(true, Ordering::Release);
            }
        }
    }
}

struct State<T> {
    receiving: bool,
    retired: bool,
    payload: Option<T>,
    attached: Option<Arc<AtomicBool>>,
    deadline: Instant,
    detached_until: Option<Instant>,
}

impl<T> State<T> {
    fn expired(&self, now: Instant) -> bool {
        now >= self.deadline || self.detached_until.is_some_and(|until| now >= until)
    }
}

pub(super) struct Registry<T> {
    authority: CoordinatorAuthority,
    maximum: usize,
    grace: Duration,
    stopped: AtomicBool,
    entries: Mutex<BTreeMap<u128, Arc<Entry<T>>>>,
    reaper_thread: Mutex<Option<thread::Thread>>,
}

/// Retain registry capacity while a payload destructor runs, then remove only
/// this exact entry even during unwind. This guard NEVER confirms completion:
/// only a normal return from the complete destructor can do that.
struct Retirement<'a, T> {
    registry: &'a Registry<T>,
    entry: &'a Arc<Entry<T>>,
}

impl<T> Drop for Retirement<'_, T> {
    fn drop(&mut self) {
        self.registry.remove_retired(self.entry);
    }
}

/// One service-owned thread drains retired and expired detached operations.
/// Payload drops can join Cargo and its descendants; they must not run on the
/// listener or a task handling cancellation/reconnect traffic. The registry
/// and the payload's admission permit keep ownership bounded during cleanup.
pub(super) struct Reaper<T> {
    registry: Arc<Registry<T>>,
    finish_requested: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl<T: Send + 'static> Reaper<T> {
    pub(super) fn start(registry: Arc<Registry<T>>) -> io::Result<Self> {
        let mut registered = lock(&registry.reaper_thread);
        if registered.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "remote operation registry already has a cleanup owner",
            ));
        }
        let finish_requested = Arc::new(AtomicBool::new(false));
        let finishing = Arc::clone(&finish_requested);
        let owner = Arc::clone(&registry);
        let thread = thread::Builder::new()
            .name("rabs-remote-operation-reaper".into())
            .spawn(move || {
                while !finishing.load(Ordering::Acquire) {
                    // Shutdown stops admissions/writers first. Sessions can
                    // still transfer retired payloads until finish() follows
                    // their joins, so keep this cleanup owner alive.
                    if owner.stopped.load(Ordering::Acquire) {
                        owner.shutdown();
                    } else {
                        owner.reap(Instant::now());
                    }
                    // Unpark keeps one coalesced permit, including a handoff
                    // between the scan and this park. There is no work queue.
                    thread::park_timeout(REAP_POLL);
                }
                owner.shutdown();
            })?;
        *registered = Some(thread.thread().clone());
        drop(registered);
        Ok(Self {
            registry,
            finish_requested,
            thread: Some(thread),
        })
    }
}

impl<T> Reaper<T> {
    pub(super) fn check(&self) -> io::Result<()> {
        if self.thread.as_ref().is_none_or(JoinHandle::is_finished) {
            return Err(io::Error::other(
                "remote operation cleanup thread stopped unexpectedly",
            ));
        }
        Ok(())
    }

    /// Signal every operation without joining it. The service calls this along
    /// with session cancellation before either owner can block in its Drop.
    pub(super) fn signal_shutdown(&self) {
        self.registry.signal_shutdown();
        self.registry.wake_reaper();
    }

    pub(super) fn finish(&mut self) -> io::Result<()> {
        self.signal_shutdown();
        self.finish_requested.store(true, Ordering::Release);
        // Sessions have joined before the service calls finish. Keep the
        // registration through the final drain so no second cleanup owner can
        // start while this one is joining a slow destructor.
        let owned_thread = self.thread.as_ref().map(|thread| thread.thread().clone());
        if let Some(thread) = &owned_thread {
            thread.unpark();
        }
        let result = self.thread.take().map_or(Ok(()), |thread| {
            thread
                .join()
                .map_err(|_| io::Error::other("remote operation cleanup thread panicked"))
        });
        // A panic may have left other detached owners in the registry. The
        // listener is already shutting down; retain their ordinary drain path.
        self.registry.shutdown();
        if let Some(thread) = owned_thread {
            let mut registered = lock(&self.registry.reaper_thread);
            if registered
                .as_ref()
                .is_some_and(|current| current.id() == thread.id())
            {
                registered.take();
            }
        }
        result
    }
}

impl<T> Drop for Reaper<T> {
    fn drop(&mut self) {
        if let Err(error) = self.finish() {
            crate::edge::server::report_log_line(&format!("remote canonical cleanup: {error}"));
        }
    }
}

pub(super) enum Claim<T> {
    Pending,
    Attached(Attachment<T>),
}

/// At most one complete Progress record can be unacknowledged. A reconnect
/// may report either whole record boundary, never a mixed or invented cursor.
#[derive(Default)]
pub(super) struct DiagnosticFrontier {
    acknowledged: (u64, u64),
    offered: (u64, u64),
}

impl DiagnosticFrontier {
    pub(super) fn reattach(&mut self, exposed: (u64, u64)) -> io::Result<()> {
        if exposed != self.acknowledged && exposed != self.offered {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "remote diagnostic resume cursor is not a complete offered record",
            ));
        }
        self.acknowledged = exposed;
        self.offered = exposed;
        Ok(())
    }

    pub(super) fn acknowledge_poll(&mut self) -> (u64, u64) {
        self.acknowledged = self.offered;
        self.offered
    }

    pub(super) fn offer(&mut self, stdout: u64, stderr: u64) -> io::Result<()> {
        if stdout < self.acknowledged.0 || stderr < self.acknowledged.1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "remote diagnostic output moved backwards",
            ));
        }
        self.offered = (stdout, stderr);
        Ok(())
    }
}

pub(super) struct Reservation<T> {
    registry: Arc<Registry<T>>,
    entry: Arc<Entry<T>>,
    live: bool,
    confirms_input_drain: bool,
}

pub(super) struct Attachment<T> {
    registry: Arc<Registry<T>>,
    entry: Arc<Entry<T>>,
    value: Option<T>,
    deadline: Instant,
    live: bool,
}

impl<T> Registry<T> {
    pub(super) fn new(
        authority: CoordinatorAuthority,
        maximum: usize,
        grace: Duration,
    ) -> io::Result<Arc<Self>> {
        if authority.incarnation_id.0 == 0
            || !(1..=32).contains(&maximum)
            || grace.is_zero()
            || grace > Duration::from_secs(300)
        {
            return Err(refused());
        }
        Ok(Arc::new(Self {
            authority,
            maximum,
            grace,
            stopped: AtomicBool::new(false),
            entries: Mutex::new(BTreeMap::new()),
            reaper_thread: Mutex::new(None),
        }))
    }

    pub(super) fn reserve(
        self: &Arc<Self>,
        peer: [u8; 32],
        connection_stop: Arc<AtomicBool>,
        deadline: Instant,
        now: Instant,
    ) -> io::Result<Reservation<T>> {
        if peer == [0; 32] || now >= deadline || connection_stop.load(Ordering::Acquire) {
            return Err(refused());
        }
        let mut entropy = File::open("/dev/urandom")?;
        for _ in 0..8 {
            let mut bytes = [0u8; 48];
            entropy.read_exact(&mut bytes)?;
            let request = u128::from_be_bytes(bytes[..16].try_into().expect("fixed ID length"));
            let secret: [u8; 32] = bytes[16..].try_into().expect("fixed secret length");
            if request == 0 || secret == [0; 32] {
                continue;
            }
            let entry = Arc::new(Entry {
                peer,
                token: ResumableToken {
                    request: BuildOperationId(request),
                    subscriber: SubscriberId(1),
                    issued_by_incarnation: self.authority.incarnation_id.0,
                    secret,
                },
                stopped: Arc::new(AtomicBool::new(false)),
                drained: Arc::new(AtomicBool::new(false)),
                state: Mutex::new(State {
                    receiving: true,
                    retired: false,
                    payload: None,
                    attached: Some(Arc::clone(&connection_stop)),
                    deadline,
                    detached_until: None,
                }),
            });
            let mut entries = lock(&self.entries);
            if self.stopped.load(Ordering::Acquire) || entries.len() >= self.maximum {
                return Err(refused());
            }
            if entries.contains_key(&request) {
                continue;
            }
            entries.insert(request, Arc::clone(&entry));
            return Ok(Reservation {
                registry: Arc::clone(self),
                entry,
                live: true,
                confirms_input_drain: true,
            });
        }
        Err(io::Error::other(
            "could not allocate a fresh remote operation token",
        ))
    }

    pub(super) fn claim(
        self: &Arc<Self>,
        authority: &CoordinatorAuthority,
        peer: [u8; 32],
        token: &ResumableToken,
        connection_stop: Arc<AtomicBool>,
        now: Instant,
    ) -> io::Result<Claim<T>> {
        if self.stopped.load(Ordering::Acquire)
            || authority != &self.authority
            || token.issued_by_incarnation != self.authority.incarnation_id.0
            || connection_stop.load(Ordering::Acquire)
        {
            return Err(refused());
        }
        let entry = lock(&self.entries)
            .get(&token.request.0)
            .cloned()
            .ok_or_else(refused)?;
        if entry.peer != peer || entry.token != *token {
            return Err(refused());
        }
        let mut state = lock(&entry.state);
        if state.retired || entry.stopped.load(Ordering::Acquire) {
            drop(state);
            Self::request_retirement(&entry, None);
            self.wake_reaper();
            return Err(refused());
        }
        if state.expired(now) {
            drop(state);
            Self::request_retirement(&entry, Some(now));
            self.wake_reaper();
            return Err(refused());
        }
        if state.receiving || state.attached.is_some() {
            return Ok(Claim::Pending);
        }
        let value = state.payload.take().ok_or_else(refused)?;
        state.attached = Some(connection_stop);
        state.detached_until = None;
        let deadline = state.deadline;
        drop(state);
        Ok(Claim::Attached(Attachment {
            registry: Arc::clone(self),
            entry,
            value: Some(value),
            deadline,
            live: true,
        }))
    }

    /// Signal the exact existing owner without joining it on the network
    /// reactor. The reaper drains detached payloads; attached payloads retain
    /// their original owner. Await the receipt before acknowledging completion.
    /// This route cannot admit input or start an execution.
    pub(super) fn cancel(
        &self,
        authority: &CoordinatorAuthority,
        peer: [u8; 32],
        token: &ResumableToken,
    ) -> io::Result<CancellationReceipt> {
        if authority != &self.authority
            || token.issued_by_incarnation != self.authority.incarnation_id.0
        {
            return Err(refused());
        }
        let entry = lock(&self.entries)
            .get(&token.request.0)
            .cloned()
            .ok_or_else(refused)?;
        if entry.peer != peer || entry.token != *token {
            return Err(refused());
        }
        Self::request_retirement(&entry, None);
        self.wake_reaper();
        Ok(CancellationReceipt(Arc::clone(&entry.drained)))
    }

    fn wake_reaper(&self) {
        let registered = lock(&self.reaper_thread).clone();
        if let Some(thread) = registered {
            thread.unpark();
        }
    }

    fn request_retirement(entry: &Arc<Entry<T>>, now: Option<Instant>) {
        let mut state = lock(&entry.state);
        if now.is_some_and(|now| !state.retired && !state.expired(now)) {
            return;
        }
        state.retired = true;
        entry.stopped.store(true, Ordering::Release);
        if let Some(connection) = &state.attached {
            connection.store(true, Ordering::Release);
        }
    }

    fn retire(&self, entry: &Arc<Entry<T>>) {
        self.retire_entry(entry, None, true);
    }

    fn retire_if_expired(&self, entry: &Arc<Entry<T>>, now: Option<Instant>) {
        self.retire_entry(entry, now, true);
    }

    fn retire_entry(
        &self,
        entry: &Arc<Entry<T>>,
        now: Option<Instant>,
        interrupt_connection: bool,
    ) {
        let payload = {
            let mut state = lock(&entry.state);
            // The deadline and detachment phase may have changed after a
            // reaper's snapshot. An explicitly retired entry must drain even
            // before its original grace or execution deadline.
            if now.is_some_and(|now| !state.retired && !state.expired(now)) {
                return;
            }
            state.retired = true;
            entry.stopped.store(true, Ordering::Release);
            // Ordinary owner failure keeps this connection usable for its
            // terminal response. Remove the attachment even when not signalling
            // it so a later reaper pass cannot interrupt that response.
            if let Some(connection) = state.attached.take()
                && interrupt_connection
            {
                connection.store(true, Ordering::Release);
            }
            state.payload.take()
        };
        // An attached or receiving owner still holds its payload outside this
        // registry. It keeps its entry/capacity and alone can confirm its drain.
        if let Some(payload) = payload {
            let retirement = Retirement {
                registry: self,
                entry,
            };
            drop(payload);
            drop(retirement);
            entry.drained.store(true, Ordering::Release);
        }
    }

    fn remove_retired(&self, entry: &Arc<Entry<T>>) {
        let mut entries = lock(&self.entries);
        if entries
            .get(&entry.token.request.0)
            .is_some_and(|current| Arc::ptr_eq(current, entry))
        {
            entries.remove(&entry.token.request.0);
        }
    }

    pub(super) fn reap(&self, now: Instant) {
        let entries = lock(&self.entries).values().cloned().collect::<Vec<_>>();
        // One payload can wait for a slow Cargo drain. Signal all other expired
        // writers first, rather than making their cancellation wait for it.
        for entry in &entries {
            Self::signal_entry(entry, Some(now));
        }
        for entry in entries {
            self.retire_if_expired(&entry, Some(now));
        }
    }

    /// Listener-side cancellation remains responsive even when the reaper is
    /// joining an earlier expired writer. This never drops a payload or joins.
    pub(super) fn signal_expired(&self, now: Instant) {
        let entries = lock(&self.entries).values().cloned().collect::<Vec<_>>();
        for entry in entries {
            Self::signal_entry(&entry, Some(now));
        }
    }

    fn signal_entry(entry: &Arc<Entry<T>>, now: Option<Instant>) {
        let state = lock(&entry.state);
        // A reconnect may have cleared a detached grace deadline since the
        // registry snapshot. Explicit retirement still requires cancellation.
        if now.is_some_and(|now| !state.retired && !state.expired(now)) {
            return;
        }
        entry.stopped.store(true, Ordering::Release);
        if let Some(connection) = &state.attached {
            connection.store(true, Ordering::Release);
        }
    }

    pub(super) fn signal_shutdown(&self) {
        self.stopped.store(true, Ordering::Release);
        let entries = lock(&self.entries).values().cloned().collect::<Vec<_>>();
        // Signal every writer before any detached owner's destructor joins.
        for entry in &entries {
            Self::signal_entry(entry, None);
        }
    }

    pub(super) fn shutdown(&self) {
        self.signal_shutdown();
        let entries = lock(&self.entries).values().cloned().collect::<Vec<_>>();
        for entry in entries {
            self.retire(&entry);
        }
    }
}

impl<T> Reservation<T> {
    pub(super) fn token(&self) -> &ResumableToken {
        &self.entry.token
    }

    pub(super) fn operation_stop(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.entry.stopped)
    }

    pub(super) fn input_drain_guard(&mut self) -> io::Result<InputDrainGuard<T>> {
        if !self.confirms_input_drain {
            return Err(io::Error::other(
                "input drain confirmation already transferred",
            ));
        }
        self.confirms_input_drain = false;
        Ok(InputDrainGuard {
            registry: Arc::clone(&self.registry),
            entry: Arc::clone(&self.entry),
            armed: true,
        })
    }

    pub(super) fn activate(
        mut self,
        value: T,
        deadline: Instant,
        now: Instant,
    ) -> io::Result<Attachment<T>> {
        let mut state = lock(&self.entry.state);
        if self.registry.stopped.load(Ordering::Acquire)
            || self.entry.stopped.load(Ordering::Acquire)
            || state.retired
            || !state.receiving
            || state.expired(now)
            || now >= deadline
            || state
                .attached
                .as_ref()
                .is_none_or(|connection| connection.load(Ordering::Acquire))
        {
            // Activation can lose a cancellation race after Cargo starts.
            // Its incoming owner must drain before this reservation confirms.
            drop(state);
            drop(value);
            return Err(refused());
        }
        state.receiving = false;
        // Only activation changes the input phase into an execution phase.
        // Every later transition can only shorten this fixed lifetime.
        state.deadline = deadline;
        drop(state);
        self.live = false;
        Ok(Attachment {
            registry: Arc::clone(&self.registry),
            entry: Arc::clone(&self.entry),
            value: Some(value),
            deadline,
            live: true,
        })
    }
}

impl<T> Drop for Reservation<T> {
    fn drop(&mut self) {
        if self.live {
            // This connection is already leaving its operation handler. Keep
            // its wire usable for the original terminal Failure response.
            self.registry.retire_entry(&self.entry, None, false);
            if self.confirms_input_drain {
                self.registry.remove_retired(&self.entry);
                if !thread::panicking() {
                    self.entry.drained.store(true, Ordering::Release);
                }
            }
        }
    }
}

impl<T> Attachment<T> {
    pub(super) fn operation_stop(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.entry.stopped)
    }

    pub(super) fn deadline(&self) -> Instant {
        self.deadline
    }

    pub(super) fn shorten_deadline(&mut self, deadline: Instant) {
        self.deadline = self.deadline.min(deadline);
        let mut state = lock(&self.entry.state);
        state.deadline = state.deadline.min(self.deadline);
    }

    /// Hand the complete terminal payload to the service-owned reaper without
    /// blocking the session executor. The token becomes permanently unavailable
    /// and registry/admission capacity stays owned until the receipt is drained.
    /// The service must join all sessions before finishing the reaper.
    pub(super) fn retire(mut self) -> CancellationReceipt {
        let value = self.value.take().expect("terminal attachment owns its payload");
        let mut state = lock(&self.entry.state);
        assert!(state.payload.is_none(), "attached custody is exclusive");
        state.retired = true;
        self.entry.stopped.store(true, Ordering::Release);
        // Preserve this session's wire for its terminal response after cleanup.
        state.attached = None;
        state.payload = Some(value);
        self.live = false;
        drop(state);
        self.registry.wake_reaper();
        CancellationReceipt(Arc::clone(&self.entry.drained))
    }

    /// A failed handoff leaves this attachment owned by the caller, which can
    /// retire it through the reaper when cancellation wins the detach race.
    pub(super) fn try_detach(&mut self, now: Instant) -> io::Result<()> {
        let mut state = lock(&self.entry.state);
        if self.registry.stopped.load(Ordering::Acquire)
            || self.entry.stopped.load(Ordering::Acquire)
            || state.retired
            || state.receiving
            || state.expired(now)
            || state.payload.is_some()
        {
            return Err(refused());
        }
        state.payload = self.value.take();
        state.attached = None;
        state.detached_until = Some((now + self.registry.grace).min(state.deadline));
        self.live = false;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn detach(mut self, now: Instant) -> io::Result<()> {
        self.try_detach(now)
    }
}

impl<T> Deref for Attachment<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value
            .as_ref()
            .expect("live attachment owns its payload")
    }
}

impl<T> DerefMut for Attachment<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value
            .as_mut()
            .expect("live attachment owns its payload")
    }
}

impl<T> Drop for Attachment<T> {
    fn drop(&mut self) {
        if self.live {
            self.registry.retire_entry(&self.entry, None, false);
        }
        // The writer joins before its input owner and admission permit drop.
        // A detached attachment has no value; only its reaper may confirm it.
        if let Some(value) = self.value.take() {
            let retirement = Retirement {
                registry: &self.registry,
                entry: &self.entry,
            };
            drop(value);
            drop(retirement);
            if !thread::panicking() {
                self.entry.drained.store(true, Ordering::Release);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::authority::{ClusterId, CoordinatorIncarnationId};
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::{self, Sender};

    fn authority() -> CoordinatorAuthority {
        CoordinatorAuthority {
            cluster_id: ClusterId("operation-registry-test".into()),
            credential_generation: 2,
            term: 7,
            incarnation_id: CoordinatorIncarnationId(19),
        }
    }

    fn connection() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    #[test]
    fn diagnostics_resume_only_at_a_complete_exposed_record_boundary() {
        let mut frontier = DiagnosticFrontier::default();
        frontier.reattach((0, 0)).unwrap();
        assert_eq!(frontier.acknowledge_poll(), (0, 0));
        frontier.offer(10, 20).unwrap();
        for invalid in [(1, 0), (10, 0), (0, 20), (11, 20), (10, 21)] {
            assert!(frontier.reattach(invalid).is_err());
        }
        // Lost before exposure: replay the complete record once.
        frontier.reattach((0, 0)).unwrap();
        frontier.offer(10, 20).unwrap();
        // Lost after exposure: continue after the existing record.
        frontier.reattach((10, 20)).unwrap();
        assert_eq!(frontier.acknowledge_poll(), (10, 20));
        frontier.offer(30, 25).unwrap();
        assert_eq!(frontier.acknowledge_poll(), (30, 25));
        assert!(frontier.reattach((10, 20)).is_err());
        assert!(frontier.offer(29, 25).is_err());
        frontier.reattach((30, 25)).unwrap();
    }

    struct Payload {
        value: usize,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for Payload {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn fixture() -> (Arc<Registry<Payload>>, Arc<AtomicUsize>, Instant) {
        (
            Registry::new(authority(), 1, Duration::from_secs(60)).unwrap(),
            Arc::new(AtomicUsize::new(0)),
            Instant::now(),
        )
    }

    fn activate(
        registry: &Arc<Registry<Payload>>,
        drops: &Arc<AtomicUsize>,
        now: Instant,
    ) -> (ResumableToken, Attachment<Payload>) {
        let reservation = registry
            .reserve([1; 32], connection(), now + Duration::from_secs(5), now)
            .unwrap();
        let token = reservation.token().clone();
        let attachment = reservation
            .activate(
                Payload {
                    value: 42,
                    drops: Arc::clone(drops),
                },
                now + Duration::from_secs(120),
                now,
            )
            .unwrap();
        (token, attachment)
    }

    #[test]
    fn pending_input_cannot_create_execution_and_failed_reservation_disappears() {
        let (registry, _, now) = fixture();
        let reservation = registry
            .reserve([1; 32], connection(), now + Duration::from_secs(5), now)
            .unwrap();
        let token = reservation.token().clone();
        assert!(matches!(
            registry
                .claim(&authority(), [1; 32], &token, connection(), now)
                .unwrap(),
            Claim::Pending
        ));
        drop(reservation);
        assert!(
            registry
                .claim(&authority(), [1; 32], &token, connection(), now)
                .is_err()
        );
    }

    #[test]
    fn ordinary_owner_failure_preserves_the_wire_for_a_terminal_refusal() {
        let (registry, drops, now) = fixture();
        let session = connection();
        let reservation = registry
            .reserve(
                [1; 32],
                Arc::clone(&session),
                now + Duration::from_secs(5),
                now,
            )
            .unwrap();
        let stopped = reservation.operation_stop();
        let attached = reservation
            .activate(
                Payload {
                    value: 1,
                    drops: Arc::clone(&drops),
                },
                now + Duration::from_secs(10),
                now,
            )
            .unwrap();
        drop(attached);
        assert!(stopped.load(Ordering::Acquire));
        assert!(!session.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn detach_and_claim_preserve_the_single_payload_and_exclude_second_attachment() {
        let (registry, drops, now) = fixture();
        let (token, mut attached) = activate(&registry, &drops, now);
        let operation_stop = attached.operation_stop();
        attached.deref_mut().value = 77;
        assert!(matches!(
            registry
                .claim(&authority(), [1; 32], &token, connection(), now)
                .unwrap(),
            Claim::Pending
        ));
        attached.detach(now).unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(!operation_stop.load(Ordering::Acquire));
        let Claim::Attached(attached) = registry
            .claim(&authority(), [1; 32], &token, connection(), now)
            .unwrap()
        else {
            panic!("detached operation must attach");
        };
        assert_eq!(attached.deref().value, 77);
        drop(attached);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(operation_stop.load(Ordering::Acquire));
    }

    #[test]
    fn peer_secret_subscriber_and_complete_authority_are_bound() {
        let (registry, drops, now) = fixture();
        let (token, attached) = activate(&registry, &drops, now);
        attached.detach(now).unwrap();
        assert!(
            registry
                .claim(&authority(), [2; 32], &token, connection(), now)
                .is_err()
        );
        let mut wrong = token.clone();
        wrong.secret[0] ^= 1;
        assert!(
            registry
                .claim(&authority(), [1; 32], &wrong, connection(), now)
                .is_err()
        );
        wrong = token.clone();
        wrong.subscriber = SubscriberId(2);
        assert!(
            registry
                .claim(&authority(), [1; 32], &wrong, connection(), now)
                .is_err()
        );
        for changed in [
            CoordinatorAuthority {
                term: 8,
                ..authority()
            },
            CoordinatorAuthority {
                credential_generation: 3,
                ..authority()
            },
            CoordinatorAuthority {
                incarnation_id: CoordinatorIncarnationId(20),
                ..authority()
            },
            CoordinatorAuthority {
                cluster_id: ClusterId("another".into()),
                ..authority()
            },
        ] {
            assert!(
                registry
                    .claim(&changed, [1; 32], &token, connection(), now)
                    .is_err()
            );
        }
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(matches!(
            registry
                .claim(&authority(), [1; 32], &token, connection(), now)
                .unwrap(),
            Claim::Attached(_)
        ));
    }

    #[test]
    fn detached_custody_holds_capacity_until_expiry_then_drains_once() {
        let (registry, drops, now) = fixture();
        let (token, attached) = activate(&registry, &drops, now);
        let stopped = attached.operation_stop();
        attached.detach(now).unwrap();
        assert!(
            registry
                .reserve([1; 32], connection(), now + Duration::from_secs(5), now)
                .is_err()
        );
        registry.reap(now + Duration::from_secs(59));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        registry.reap(now + Duration::from_secs(60));
        registry.reap(now + Duration::from_secs(61));
        assert!(stopped.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(
            registry
                .claim(&authority(), [1; 32], &token, connection(), now)
                .is_err()
        );
        assert!(
            registry
                .reserve([1; 32], connection(), now + Duration::from_secs(5), now)
                .is_ok()
        );
    }

    #[test]
    fn reconnect_cannot_extend_the_original_or_shortened_deadline() {
        let (registry, drops, now) = fixture();
        let (token, mut attached) = activate(&registry, &drops, now);
        attached.shorten_deadline(now + Duration::from_secs(20));
        attached.shorten_deadline(now + Duration::from_secs(200));
        assert_eq!(attached.deadline(), now + Duration::from_secs(20));
        attached.detach(now + Duration::from_secs(10)).unwrap();
        let Claim::Attached(attached) = registry
            .claim(
                &authority(),
                [1; 32],
                &token,
                connection(),
                now + Duration::from_secs(19),
            )
            .unwrap()
        else {
            panic!("unexpired operation must attach");
        };
        attached.detach(now + Duration::from_secs(19)).unwrap();
        registry.reap(now + Duration::from_secs(20));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn attached_expiry_signals_both_owners_before_payload_drop() {
        let (registry, drops, now) = fixture();
        let session = connection();
        let reservation = registry
            .reserve(
                [1; 32],
                Arc::clone(&session),
                now + Duration::from_secs(5),
                now,
            )
            .unwrap();
        let stopped = reservation.operation_stop();
        let attached = reservation
            .activate(
                Payload {
                    value: 1,
                    drops: Arc::clone(&drops),
                },
                now + Duration::from_secs(10),
                now,
            )
            .unwrap();
        registry.reap(now + Duration::from_secs(10));
        assert!(session.load(Ordering::Acquire));
        assert!(stopped.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(attached);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn shutdown_refuses_new_work_and_drains_retained_execution() {
        let (registry, drops, now) = fixture();
        let (token, attached) = activate(&registry, &drops, now);
        attached.detach(now).unwrap();
        registry.shutdown();
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(
            registry
                .claim(&authority(), [1; 32], &token, connection(), now)
                .is_err()
        );
        assert!(
            registry
                .reserve([1; 32], connection(), now + Duration::from_secs(5), now)
                .is_err()
        );
    }

    #[test]
    fn authenticated_cancellation_interrupts_attached_and_detached_owners() {
        for detached in [false, true] {
            let (registry, drops, now) = fixture();
            let (token, attached) = activate(&registry, &drops, now);
            let stopped = attached.operation_stop();
            let session = lock(&attached.entry.state).attached.clone().unwrap();
            let attached = if detached {
                attached.detach(now).unwrap();
                None
            } else {
                Some(attached)
            };
            assert!(registry.cancel(&authority(), [2; 32], &token).is_err());
            let mut wrong = token.clone();
            wrong.secret[0] ^= 1;
            assert!(registry.cancel(&authority(), [1; 32], &wrong).is_err());
            let changed = CoordinatorAuthority {
                term: 8,
                ..authority()
            };
            assert!(registry.cancel(&changed, [1; 32], &token).is_err());
            assert!(!stopped.load(Ordering::Acquire));
            let receipt = registry.cancel(&authority(), [1; 32], &token).unwrap();
            assert!(stopped.load(Ordering::Acquire));
            assert!(!receipt.is_drained());
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            if detached {
                // Explicit retirement drains before the original grace expires.
                registry.reap(now);
            } else {
                assert!(session.load(Ordering::Acquire));
            }
            drop(attached);
            assert!(receipt.is_drained());
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert!(
                registry
                    .claim(&authority(), [1; 32], &token, connection(), now)
                    .is_err()
            );
        }
    }

    #[test]
    fn payload_destructors_run_without_registry_locks() {
        struct Reenter {
            registry: std::sync::Weak<Registry<Reenter>>,
            dropped: Arc<AtomicBool>,
            drained: Arc<AtomicBool>,
        }
        impl Drop for Reenter {
            fn drop(&mut self) {
                if let Some(registry) = self.registry.upgrade() {
                    // These must be available even while expiry/shutdown is
                    // draining the detached payload, before any writer joins.
                    assert!(registry.entries.try_lock().is_ok());
                    assert_eq!(lock(&registry.entries).len(), 1);
                    assert!(!self.drained.load(Ordering::Acquire));
                    registry.reap(Instant::now());
                    // The outer cleanup still owns this payload. A nested
                    // reap sees no payload and cannot release or confirm it.
                    assert_eq!(lock(&registry.entries).len(), 1);
                    assert!(!self.drained.load(Ordering::Acquire));
                }
                self.dropped.store(true, Ordering::Release);
            }
        }
        let now = Instant::now();
        let registry = Registry::new(authority(), 1, Duration::from_secs(1)).unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let reservation = registry
            .reserve([1; 32], connection(), now + Duration::from_secs(5), now)
            .unwrap();
        let token = reservation.token().clone();
        let drained = Arc::clone(&reservation.entry.drained);
        reservation
            .activate(
                Reenter {
                    registry: Arc::downgrade(&registry),
                    dropped: Arc::clone(&dropped),
                    drained,
                },
                now + Duration::from_secs(5),
                now,
            )
            .unwrap()
            .detach(now)
            .unwrap();
        let receipt = registry.cancel(&authority(), [1; 32], &token).unwrap();
        assert!(!receipt.is_drained());
        registry.shutdown();
        assert!(dropped.load(Ordering::Acquire));
        assert!(receipt.is_drained());
        assert!(lock(&registry.entries).is_empty());
    }

    struct BlockingPayload {
        entered: Sender<thread::ThreadId>,
        release: mpsc::Receiver<()>,
        drops: Arc<AtomicUsize>,
        _admission: Option<crate::coord::canonical_local::service::AdmittedOperation>,
    }

    impl Drop for BlockingPayload {
        fn drop(&mut self) {
            self.entered.send(thread::current().id()).unwrap();
            self.release
                .recv_timeout(Duration::from_secs(10))
                .expect("test cleanup must be released");
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    // Release blocking destructors before the reaper owner joins, including if
    // an assertion unwinds. A failed test must not leave an unjoined helper.
    struct ReleaseDrops(Vec<Sender<()>>);

    impl Drop for ReleaseDrops {
        fn drop(&mut self) {
            for release in &self.0 {
                let _ = release.send(());
            }
        }
    }

    fn blocking_attachment(
        registry: &Arc<Registry<BlockingPayload>>,
        drops: &Arc<AtomicUsize>,
        entered: &Sender<thread::ThreadId>,
        now: Instant,
    ) -> (Arc<AtomicBool>, Sender<()>, Attachment<BlockingPayload>) {
        let reservation = registry
            .reserve([1; 32], connection(), now + Duration::from_secs(5), now)
            .unwrap();
        let stopped = reservation.operation_stop();
        let (release, receiver) = mpsc::channel();
        let attached = reservation
            .activate(
                BlockingPayload {
                    entered: entered.clone(),
                    release: receiver,
                    drops: Arc::clone(drops),
                    _admission: None,
                },
                now + Duration::from_secs(120),
                now,
            )
            .unwrap();
        (stopped, release, attached)
    }

    #[test]
    fn retirement_unparks_registered_cleanup_without_waiting_for_a_poll_tick() {
        let (registry, drops, now) = fixture();
        let (_, attached) = activate(&registry, &drops, now);
        let (registered, registration) = mpsc::channel();
        let (finished, completion) = mpsc::channel();

        thread::scope(|scope| {
            let owner = Arc::clone(&registry);
            let completed_drops = Arc::clone(&drops);
            let cleanup = scope.spawn(move || {
                *lock(&owner.reaper_thread) = Some(thread::current());
                registered.send(()).unwrap();
                // A handoff before a park retains its permit. Spurious wakeups
                // must not finish this owner before any payload was transferred.
                let deadline = Instant::now() + Duration::from_secs(5);
                while completed_drops.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                    thread::park_timeout(deadline.saturating_duration_since(Instant::now()));
                    owner.reap(Instant::now());
                }
                lock(&owner.reaper_thread).take();
                finished.send(()).unwrap();
            });
            registration.recv_timeout(Duration::from_secs(5)).unwrap();
            let receipt = attached.retire();
            completion.recv_timeout(Duration::from_secs(1)).unwrap();
            cleanup.join().unwrap();
            assert!(receipt.is_drained());
        });
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn retired_attachment_cleanup_remains_owned_after_shutdown_is_signalled() {
        let now = Instant::now();
        let registry = Registry::new(authority(), 1, Duration::from_secs(60)).unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (stopped, release, attached) =
            blocking_attachment(&registry, &drops, &entered, now);
        let token = attached.entry.token.clone();
        let mut reaper = Reaper::start(Arc::clone(&registry)).unwrap();
        let release = ReleaseDrops(vec![release]);

        reaper.signal_shutdown();
        // The old reaper exited at its next poll, before a session could
        // transfer its terminal payload. Shutdown signalling must not do that.
        thread::sleep(REAP_POLL * 2);
        reaper.check().unwrap();
        assert!(stopped.load(Ordering::Acquire));
        let receipt = attached.retire();
        let cleanup_thread = observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_ne!(cleanup_thread, thread::current().id());
        assert!(!receipt.is_drained());
        assert_eq!(lock(&registry.entries).len(), 1);
        assert!(
            registry
                .claim(&authority(), [1; 32], &token, connection(), now)
                .is_err()
        );
        drop(release);
        reaper.finish().unwrap();
        assert!(receipt.is_drained());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(lock(&registry.entries).is_empty());
    }

    #[test]
    fn cancellation_winning_detach_keeps_the_payload_for_reaper_retirement() {
        let now = Instant::now();
        let registry = Registry::new(authority(), 1, Duration::from_secs(60)).unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (_, release, mut attached) =
            blocking_attachment(&registry, &drops, &entered, now);
        let token = attached.entry.token.clone();
        let mut reaper = Reaper::start(Arc::clone(&registry)).unwrap();
        let release = ReleaseDrops(vec![release]);
        let cancelled = registry.cancel(&authority(), [1; 32], &token).unwrap();

        assert!(attached.try_detach(now).is_err());
        assert!(attached.value.is_some());
        assert!(!cancelled.is_drained());
        assert!(observed.try_recv().is_err());
        let retired = attached.retire();
        let cleanup_thread = observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_ne!(cleanup_thread, thread::current().id());
        assert!(!retired.is_drained());
        drop(release);
        reaper.finish().unwrap();
        assert!(cancelled.is_drained() && retired.is_drained());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn slow_owner_failure_preserves_its_wire_during_concurrent_reaping() {
        let now = Instant::now();
        let registry = Registry::new(authority(), 1, Duration::from_secs(60)).unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (stopped, release, attached) =
            blocking_attachment(&registry, &drops, &entered, now);
        let session = lock(&attached.entry.state).attached.clone().unwrap();

        thread::scope(|scope| {
            let handler = scope.spawn(move || drop(attached));
            let release = ReleaseDrops(vec![release]);
            observed.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(stopped.load(Ordering::Acquire));
            assert!(!session.load(Ordering::Acquire));
            // Retired owners remain visible until their actual cleanup finishes.
            // Neither listener signalling nor reaping may steal the old wire.
            registry.signal_expired(now);
            registry.reap(now);
            assert!(!session.load(Ordering::Acquire));
            assert_eq!(lock(&registry.entries).len(), 1);
            drop(release);
            handler.join().unwrap();
        });
        assert!(!session.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(lock(&registry.entries).is_empty());
    }

    #[test]
    fn detached_cancellation_and_resume_never_steal_the_reapers_blocking_drain() {
        use crate::coord::canonical_local::service::OperationAdmissions;

        let now = Instant::now();
        let registry = Registry::new(authority(), 2, Duration::from_secs(60)).unwrap();
        let admissions = OperationAdmissions::new(2, 1);
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (first_stop, first_release, mut first) =
            blocking_attachment(&registry, &drops, &entered, now);
        let (second_stop, second_release, mut second) =
            blocking_attachment(&registry, &drops, &entered, now);
        first._admission = admissions.enqueue().unwrap().try_start().unwrap();
        second._admission = admissions.enqueue().unwrap().try_start().unwrap();
        assert!(first._admission.is_some() && second._admission.is_some());
        let first_token = first.entry.token.clone();
        let second_token = second.entry.token.clone();
        first.detach(now).unwrap();
        second.detach(now).unwrap();
        let mut waiting = admissions.enqueue().unwrap();
        assert!(waiting.try_start().unwrap().is_none());

        let mut reaper = Reaper::start(Arc::clone(&registry)).unwrap();
        let release = ReleaseDrops(vec![first_release, second_release]);
        let first_receipt = registry
            .cancel(&authority(), [1; 32], &first_token)
            .unwrap();
        let cleanup_thread = observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_ne!(cleanup_thread, thread::current().id());
        assert!(first_stop.load(Ordering::Acquire));
        assert!(!first_receipt.is_drained());

        // The cleanup thread is still blocked. A second authenticated control
        // request must return and signal its owner without inheriting that join.
        let second_receipt = registry
            .cancel(&authority(), [1; 32], &second_token)
            .unwrap();
        assert!(second_stop.load(Ordering::Acquire));
        assert!(!second_receipt.is_drained());
        assert!(
            registry
                .claim(&authority(), [1; 32], &second_token, connection(), now)
                .is_err()
        );
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(waiting.try_start().unwrap().is_none());
        assert!(
            registry
                .reserve([1; 32], connection(), now + Duration::from_secs(30), now)
                .is_err(),
            "retiring payloads retain registry capacity"
        );
        reaper.check().unwrap();

        drop(release);
        reaper.finish().unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert!(first_receipt.is_drained() && second_receipt.is_drained());
        assert!(waiting.try_start().unwrap().is_some());
        assert!(lock(&registry.entries).is_empty());
    }

    #[test]
    fn expired_resume_defers_payload_cleanup_to_the_owned_reaper() {
        let now = Instant::now();
        let expired = now - Duration::from_secs(2);
        let registry = Registry::new(authority(), 1, Duration::from_secs(1)).unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (stopped, release, attached) =
            blocking_attachment(&registry, &drops, &entered, expired);
        let token = attached.entry.token.clone();
        attached.detach(expired).unwrap();
        let release = ReleaseDrops(vec![release]);
        assert!(
            registry
                .claim(&authority(), [1; 32], &token, connection(), now)
                .is_err()
        );
        assert!(stopped.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(observed.try_recv().is_err());

        let mut reaper = Reaper::start(Arc::clone(&registry)).unwrap();
        // Keep release ahead of the reaper join during assertion unwind too.
        let release_before_join = release;
        let cleanup_thread = observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_ne!(cleanup_thread, thread::current().id());
        drop(release_before_join);
        reaper.finish().unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn input_cancellation_confirms_only_after_cleanup_and_admission_release() {
        use crate::coord::canonical_local::service::OperationAdmissions;

        let now = Instant::now();
        let registry = Registry::<Payload>::new(authority(), 1, Duration::from_secs(60)).unwrap();
        let admissions = OperationAdmissions::new(1, 1);
        let admission = admissions.enqueue().unwrap().try_start().unwrap().unwrap();
        let mut waiting = admissions.enqueue().unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let (issued, tokens) = mpsc::channel();
        let (finish, finished) = mpsc::channel();
        thread::scope(|scope| {
            let registry_ref = &registry;
            let drops = Arc::clone(&drops);
            let handler = scope.spawn(move || {
                // Match the production declaration order: cleanup and the
                // admission must finish before the transferred guard drops.
                let input_drain;
                let _input = BlockingPayload {
                    entered,
                    release: released,
                    drops,
                    _admission: Some(admission),
                };
                let mut reservation = registry_ref
                    .reserve(
                        [1; 32],
                        connection(),
                        now + Duration::from_secs(30),
                        now,
                    )
                    .unwrap();
                input_drain = reservation.input_drain_guard().unwrap();
                assert!(reservation.input_drain_guard().is_err());
                issued.send(reservation.token().clone()).unwrap();
                finished.recv_timeout(Duration::from_secs(5)).unwrap();
                drop(reservation);
                // The guard stays in this lexical scope; its drop follows input.
                let _ = &input_drain;
            });
            let release = ReleaseDrops(vec![release]);
            let token = tokens.recv_timeout(Duration::from_secs(5)).unwrap();
            let receipt = registry.cancel(&authority(), [1; 32], &token).unwrap();
            assert!(!receipt.is_drained());
            finish.send(()).unwrap();
            observed.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(!receipt.is_drained());
            assert!(waiting.try_start().unwrap().is_none());
            assert!(
                registry
                    .reserve([1; 32], connection(), now + Duration::from_secs(30), now)
                    .is_err(),
                "input cleanup retains registry capacity"
            );
            drop(release);
            handler.join().unwrap();
            assert!(receipt.is_drained());
        });
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(waiting.try_start().unwrap().is_some());
    }

    #[test]
    fn cancelled_activation_drains_the_incoming_payload_before_confirming() {
        let now = Instant::now();
        let registry = Registry::new(authority(), 1, Duration::from_secs(60)).unwrap();
        let reservation = registry
            .reserve([1; 32], connection(), now + Duration::from_secs(30), now)
            .unwrap();
        let receipt = registry
            .cancel(&authority(), [1; 32], reservation.token())
            .unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (release, released) = mpsc::channel();

        thread::scope(|scope| {
            let drops = Arc::clone(&drops);
            let handler = scope.spawn(move || {
                let result = reservation.activate(
                    BlockingPayload {
                        entered,
                        release: released,
                        drops,
                        _admission: None,
                    },
                    now + Duration::from_secs(30),
                    now,
                );
                assert!(result.is_err());
            });
            let release = ReleaseDrops(vec![release]);
            observed.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(!receipt.is_drained());
            assert!(
                registry
                    .reserve([1; 32], connection(), now + Duration::from_secs(30), now)
                    .is_err()
            );
            drop(release);
            handler.join().unwrap();
        });
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(receipt.is_drained());
        assert!(lock(&registry.entries).is_empty());
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn a_panicking_payload_never_confirms_cancellation() {
        struct Panics;
        impl Drop for Panics {
            fn drop(&mut self) {
                panic!("injected payload drain failure");
            }
        }

        let now = Instant::now();
        let registry = Registry::new(authority(), 1, Duration::from_secs(60)).unwrap();
        let reservation = registry
            .reserve([1; 32], connection(), now + Duration::from_secs(30), now)
            .unwrap();
        let token = reservation.token().clone();
        reservation
            .activate(Panics, now + Duration::from_secs(60), now)
            .unwrap()
            .detach(now)
            .unwrap();
        let receipt = registry.cancel(&authority(), [1; 32], &token).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            registry.reap(now);
        }));
        assert!(result.is_err());
        assert!(!receipt.is_drained());
        assert!(lock(&registry.entries).is_empty());
    }

    #[test]
    fn blocked_reaper_keeps_listener_expiry_signals_responsive() {
        let now = Instant::now();
        let expired = now - Duration::from_secs(2);
        let registry = Registry::new(authority(), 2, Duration::from_secs(1)).unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (first_stop, first_release, first) =
            blocking_attachment(&registry, &drops, &entered, expired);
        first.detach(expired).unwrap();
        let (second_stop, second_release, second) =
            blocking_attachment(&registry, &drops, &entered, now);
        let second_connection = lock(&second.entry.state).attached.clone().unwrap();

        let mut reaper = Reaper::start(Arc::clone(&registry)).unwrap();
        let release = ReleaseDrops(vec![first_release, second_release]);
        let cleanup_thread = observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_ne!(cleanup_thread, thread::current().id());
        assert!(first_stop.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(!second_stop.load(Ordering::Acquire));
        assert!(!second_connection.load(Ordering::Acquire));

        // This is the listener's production pass, while another real thread is
        // blocked inside a payload destructor. It must not try to join it.
        registry.signal_expired(now + Duration::from_secs(120));
        assert!(second_stop.load(Ordering::Acquire));
        assert!(second_connection.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        reaper.check().unwrap();

        drop(release);
        drop(second);
        reaper.finish().unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn reaper_signals_every_expired_owner_before_first_blocking_drop() {
        let expired = Instant::now() - Duration::from_secs(2);
        let registry = Registry::new(authority(), 2, Duration::from_secs(1)).unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (first_stop, first_release, first) =
            blocking_attachment(&registry, &drops, &entered, expired);
        let (second_stop, second_release, second) =
            blocking_attachment(&registry, &drops, &entered, expired);
        first.detach(expired).unwrap();
        second.detach(expired).unwrap();
        let mut reaper = Reaper::start(Arc::clone(&registry)).unwrap();
        let release = ReleaseDrops(vec![first_release, second_release]);

        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        // BTree token order is intentionally arbitrary. Whichever payload
        // starts draining first, both other writers must already be cancelled.
        assert!(first_stop.load(Ordering::Acquire));
        assert!(second_stop.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(release);
        reaper.finish().unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn reaper_drop_joins_owned_cleanup_during_unwind() {
        let now = Instant::now();
        let registry = Registry::new(authority(), 1, Duration::from_secs(60)).unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let (entered, observed) = mpsc::channel();
        let (stopped, release, attached) = blocking_attachment(&registry, &drops, &entered, now);
        attached.detach(now).unwrap();
        let releaser = thread::spawn(move || {
            observed.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(stopped.load(Ordering::Acquire));
            release.send(()).unwrap();
        });
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _reaper = Reaper::start(Arc::clone(&registry)).unwrap();
            panic!("injected listener unwind");
        }));
        releaser.join().unwrap();
        assert!(outcome.is_err());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(lock(&registry.entries).is_empty());
    }

    #[test]
    fn reaper_failure_is_reported_and_remaining_custody_is_drained() {
        struct MayPanic {
            panic: bool,
            drops: Arc<AtomicUsize>,
        }
        impl Drop for MayPanic {
            fn drop(&mut self) {
                self.drops.fetch_add(1, Ordering::SeqCst);
                assert!(!self.panic, "injected operation cleanup failure");
            }
        }

        let now = Instant::now();
        let expired = now - Duration::from_secs(2);
        let registry = Registry::new(authority(), 2, Duration::from_secs(1)).unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        for (at, panic) in [(expired, true), (now, false)] {
            let reservation = registry
                .reserve([1; 32], connection(), at + Duration::from_secs(5), at)
                .unwrap();
            reservation
                .activate(
                    MayPanic {
                        panic,
                        drops: Arc::clone(&drops),
                    },
                    at + Duration::from_secs(120),
                    at,
                )
                .unwrap()
                .detach(at)
                .unwrap();
        }
        let mut reaper = Reaper::start(Arc::clone(&registry)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while reaper.check().is_ok() && Instant::now() < deadline {
            thread::yield_now();
        }
        assert!(reaper.check().is_err());
        assert!(reaper.finish().is_err());
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert!(lock(&registry.entries).is_empty());
        assert!(registry.stopped.load(Ordering::Acquire));
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn stalled_reaper_failure_notice_releases_remaining_custody_and_admission() {
        crate::controlled_output::with_stalled_stderr(
            concat!(
                module_path!(),
                "::stalled_reaper_failure_notice_releases_remaining_custody_and_admission"
            ),
            || {
                use crate::coord::canonical_local::service::{
                    AdmittedOperation, OperationAdmissions,
                };

                struct MayPanic {
                    panic: bool,
                    drops: Arc<AtomicUsize>,
                    _admission: AdmittedOperation,
                }
                impl Drop for MayPanic {
                    fn drop(&mut self) {
                        self.drops.fetch_add(1, Ordering::SeqCst);
                        if self.panic {
                            // The production reaper must handle a failed
                            // payload destructor. Avoid a separate panic-hook
                            // write to the deliberately blocked test sink.
                            std::panic::resume_unwind(Box::new("injected cleanup failure"));
                        }
                    }
                }

                let now = Instant::now();
                let expired = now - Duration::from_secs(61);
                let registry = Registry::new(authority(), 2, Duration::from_secs(60)).unwrap();
                let admissions = OperationAdmissions::new(2, 1);
                let drops = Arc::new(AtomicUsize::new(0));
                let mut owners = Vec::new();
                for (at, panic) in [(expired, true), (now, false)] {
                    let reservation = registry
                        .reserve([1; 32], connection(), at + Duration::from_secs(5), at)
                        .unwrap();
                    owners.push(reservation.operation_stop());
                    reservation
                        .activate(
                            MayPanic {
                                panic,
                                drops: Arc::clone(&drops),
                                _admission: admissions
                                    .enqueue()
                                    .unwrap()
                                    .try_start()
                                    .unwrap()
                                    .unwrap(),
                            },
                            at + Duration::from_secs(120),
                            at,
                        )
                        .unwrap()
                        .detach(at)
                        .unwrap();
                }
                let mut next = admissions.enqueue().unwrap();
                assert!(next.try_start().unwrap().is_none());
                let reaper = Reaper::start(Arc::clone(&registry)).unwrap();
                let deadline = Instant::now() + Duration::from_secs(3);
                while reaper.check().is_ok() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(1));
                }
                assert!(reaper.check().is_err());
                assert_eq!(drops.load(Ordering::SeqCst), 1);
                // Drop joins the failed reaper, drains its surviving payload,
                // then reports the error. Logging cannot retain this owner.
                drop(reaper);
                assert_eq!(drops.load(Ordering::SeqCst), 2);
                assert!(owners.iter().all(|owner| owner.load(Ordering::Acquire)));
                assert!(lock(&registry.entries).is_empty());
                assert!(registry.stopped.load(Ordering::Acquire));
                drop(
                    next.try_start()
                        .unwrap()
                        .expect("drained admissions released"),
                );
                assert!(admissions.enqueue().unwrap().try_start().unwrap().is_some());
            },
        );
    }
}
