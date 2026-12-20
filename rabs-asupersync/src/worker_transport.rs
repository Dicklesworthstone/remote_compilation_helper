//! Authenticated S5 worker transport on native Asupersync TLS and ATP frames.
//!
//! The execution driver continues to consume bounded JSON records. On the
//! network, control records use ATP Control frames and bulk chunk records use
//! bounded binary ATP ObjectData frames inside a mutually authenticated TLS
//! connection. The JSON newline is an in-process adapter boundary only, and
//! decoding a bulk frame restores the exact original record bytes.
//! This adapter deliberately does not grant execution or publication authority.
//! Its peer identity is derived from the public key TLS actually authenticated,
//! never from the worker label or a self-asserted hello field.
//!
//! Edges use a separate canonical-operation ALPN and explicit Edge/Coordinator
//! key enrollment. Both planes share bounded ATP records and TLS machinery;
//! worker-session admission never grants access to the edge/coordinator plane.
//!
//! Partial read/write state AND deadlines belong to the connection, not a
//! disposable future. Trickled progress cannot renew an incomplete record's
//! budget. Cancellation and timeout return errors through the session driver's
//! ordinary process-drain/journal path; they never retransmit execution.

use asupersync::bytes::BytesMut;
use asupersync::codec::{Decoder, Encoder};
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::net::TcpStream;
use asupersync::net::atp::protocol::codec::AtpFrameCodec;
use asupersync::net::atp::protocol::frames::{Frame, FrameType, ProtocolVersion};
use asupersync::tls::{
    Certificate, CertificateChain, CertificatePin, PrivateKey, RootCertStore, TlsAcceptor,
    TlsConnector, TlsConnectorBuilder, TlsStream,
};
use rabs_protocol::control_reserve::ReservedPeerQueue;
use rabs_protocol::identity_store::{IdentityStore, TransportIdentity, TrustScope, VerifyVerdict};
use rabs_protocol::peer_queues::{Lane, PeerQueueLimits, RefusalReceipt};
use rabs_protocol::zero_rtt_policy::{MessageClass, ZeroRttDecision, admit_zero_rtt};
use std::fmt;
use std::future::{Future, poll_fn};
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

mod bulk;
pub mod object_mux;
pub use object_mux::{
    AtpControlMessage, AtpMuxEvent, AtpMuxFrame, AtpMuxStats, AtpObjectChunk, AtpObjectMux,
    AuthenticatedObjectMux, MAX_CONTROL_PAYLOAD_BYTES, MAX_OBJECT_CHUNK_BYTES, OBJECT_MUX_ALPN,
    accept_object_mux, connect_object_mux,
};

/// Injectable runtime clock for transport deadlines (bead J011).
///
/// By default, [`runtime_transport_now`] queries the active Asupersync task
/// context (`Cx::current().map(|cx| cx.now())`), which automatically uses the
/// virtualized clock inside `LabRuntime`, and falls back to the runtime clock
/// only when polled outside a task context.
pub type TransportClock = fn() -> asupersync::types::Time;

/// Monotonic transport timestamp in nanoseconds on the active [`TransportClock`] (bead J011).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransportInstant(pub u64);

impl TransportInstant {
    /// Nanoseconds since the transport clock epoch.
    #[must_use]
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// Saturating duration elapsed since `earlier`.
    #[must_use]
    pub const fn duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
}

/// Read the current Asupersync runtime time from the active [`Cx`](asupersync::cx::Cx)
/// when inside a task/lab context (bead J011).
#[must_use]
pub fn runtime_transport_now() -> asupersync::types::Time {
    asupersync::cx::Cx::current().map_or_else(asupersync::time::wall_now, |cx| cx.now())
}

/// Actual ATP wire version carried in frame headers and authenticated version
/// negotiation. This is independent of RABS application version 1 and the
/// record-encoding generation selected by the ALPN below.
pub const ATP_WIRE_VERSION: u32 = ProtocolVersion::CURRENT.0;

/// Both endpoints must negotiate this exact transport generation. Generation 2
/// adds binary bulk records; a control-only generation-1 peer must fail the
/// handshake before either endpoint submits work. There is no downgrade.
pub const WORKER_ALPN: &[u8] = b"rabs-worker-atp/2";
/// Canonical operations submitted by explicitly enrolled edges. Worker control
/// messages cannot negotiate this protocol, or vice versa.
pub const EDGE_COORDINATOR_ALPN: &[u8] = b"rabs-edge-coordinator-atp/2";

#[derive(Clone, Copy, PartialEq, Eq)]
enum PeerProtocol {
    Worker,
    EdgeCoordinator,
    ObjectTransfer,
}

impl PeerProtocol {
    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Worker => WORKER_ALPN,
            Self::EdgeCoordinator => EDGE_COORDINATOR_ALPN,
            Self::ObjectTransfer => OBJECT_MUX_ALPN,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Worker => "worker",
            Self::EdgeCoordinator => "edge/coordinator",
            Self::ObjectTransfer => "object-transfer",
        }
    }
}

/// Includes ATP header bytes, not just the control or binary bulk payload.
pub const MAX_WIRE_FRAME: usize = 1024 * 1024;
/// Reserve more than the extension-free ATP header's maximum encoded length.
pub const MAX_JSON_RECORD: usize = MAX_WIRE_FRAME - 64;
/// Default total outbound priority-queue capacity per authenticated peer.
pub const DEFAULT_OUTBOUND_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Default maximum queued outbound frames per authenticated peer.
pub const DEFAULT_OUTBOUND_MAX_MESSAGES: usize = 256;
/// Untouchable outbound reserve dedicated exclusively to control frames
/// (cancellation, lease renewal, heartbeat, authority, reconciliation).
pub const DEFAULT_CONTROL_RESERVE_BYTES: u64 = 512 * 1024;
const TLS_FILE_LIMIT: u64 = 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Typed error returned when enqueueing an outbound ATP record fails validation
/// or hits bounded per-peer backpressure.
#[derive(Debug)]
pub enum OutboundEnqueueError {
    /// Record exceeded wire bounds, contained an illegal newline, or targeted a
    /// poisoned connection.
    Invalid(io::Error),
    /// Per-peer priority queue refused the frame without unbounded buffering.
    Backpressure(RefusalReceipt),
}

impl fmt::Display for OutboundEnqueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => write!(f, "outbound ATP record invalid: {error}"),
            Self::Backpressure(receipt) => write!(
                f,
                "outbound ATP queue refused ({}, requested {} bytes, in use {} bytes)",
                receipt.limit, receipt.requested_bytes, receipt.in_use_bytes
            ),
        }
    }
}

impl std::error::Error for OutboundEnqueueError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::Backpressure(_) => None,
        }
    }
}

/// Typed refusal emitted when an operation requires a completed 1-RTT
/// authenticated session rather than replayable 0-RTT early data (bead J022).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZeroRttRefusal {
    /// Message class that was refused.
    pub class: MessageClass,
    /// Named operation that attempted early-data admission.
    pub operation: String,
}

impl fmt::Display for ZeroRttRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "0-RTT refused for {:?} operation {:?}: full 1-RTT authenticated session required",
            self.class, self.operation
        )
    }
}

impl std::error::Error for ZeroRttRefusal {}

/// Enforce J022 0-RTT replay-safety policy on a transport session.
///
/// State-changing classes (`ActionSubmission`, `LeaseChange`, `Cancellation`,
/// `Publication`) and unreviewed queries are unconditionally refused until the
/// 1-RTT authenticated handshake has completed.
///
/// # Errors
/// Returns [`ZeroRttRefusal`] if `handshake_complete` is `false` and the
/// operation is not on the reviewed read-only 0-RTT allowlist.
pub fn enforce_zero_rtt_policy(
    handshake_complete: bool,
    class: MessageClass,
    operation: &str,
) -> Result<(), ZeroRttRefusal> {
    if handshake_complete || admit_zero_rtt(class, operation) == ZeroRttDecision::Admit {
        Ok(())
    } else {
        Err(ZeroRttRefusal {
            class,
            operation: operation.to_owned(),
        })
    }
}

/// Map a live worker/coordinator ATP record `kind` to its J022 [`MessageClass`]
/// and reviewed J006 operation name for [`enforce_zero_rtt_policy`].
/// Unknown kinds fail closed (`ReadOnlyQuery` with a non-allowlisted name),
/// requiring a completed 1-RTT session.
#[must_use]
pub fn classify_worker_record_for_zero_rtt(kind: &str) -> (MessageClass, &'static str) {
    match kind {
        "ping" | "pong" | "worker-hello" | "worker-standby-heartbeat" => {
            (MessageClass::ReadOnlyQuery, "rabs.worker.probe.v1")
        }
        "request-status" => (MessageClass::ReadOnlyQuery, "rabs.worker.query_attempt.v1"),
        "canonical-exec"
        | "source-begin"
        | "source-chunk"
        | "source-seal"
        | "toolchain-begin"
        | "toolchain-file-manifest"
        | "toolchain-file-manifest-seal"
        | "toolchain-entry"
        | "toolchain-chunk"
        | "toolchain-seal"
        | "result-resume"
        | "output-read"
        | "artifact-read" => (
            MessageClass::ActionSubmission,
            "rabs.worker.execute_action.v1",
        ),
        "session-challenge" | "worker-auth" | "session-ok" | "execution-lease-renew" => {
            (MessageClass::LeaseChange, "rabs.worker.lease.v1")
        }
        "cancel" => (MessageClass::Cancellation, "rabs.worker.cancel.v1"),
        "output-ack" | "artifact-ack" => (MessageClass::Publication, "rabs.worker.publication.v1"),
        _ => (MessageClass::ReadOnlyQuery, "rabs.worker.unclassified.v1"),
    }
}

fn default_outbound_queue() -> ReservedPeerQueue {
    ReservedPeerQueue::new(
        PeerQueueLimits {
            max_bytes: DEFAULT_OUTBOUND_MAX_BYTES,
            max_messages: DEFAULT_OUTBOUND_MAX_MESSAGES,
        },
        DEFAULT_CONTROL_RESERVE_BYTES,
    )
}

fn encode_atp_frame(kind: FrameType, payload: Vec<u8>) -> io::Result<Vec<u8>> {
    let frame = Frame::new(ProtocolVersion::CURRENT, kind, payload)
        .map_err(|error| invalid(error.to_string()))?;
    let mut encoded = BytesMut::new();
    AtpFrameCodec::with_max_frame_size(MAX_WIRE_FRAME as u64)
        .encode(frame, &mut encoded)
        .map_err(|error| invalid(error.to_string()))?;
    Ok(encoded.to_vec())
}

fn encode_control_wire_record(record: &[u8]) -> io::Result<Vec<u8>> {
    if record.len() > MAX_JSON_RECORD || record.contains(&b'\n') {
        return Err(invalid("worker JSON record too large or contains newline"));
    }
    encode_atp_frame(FrameType::Control, record.to_vec())
}

fn encode_wire_record(record: &[u8]) -> io::Result<(Lane, Vec<u8>)> {
    if record.len() > MAX_JSON_RECORD || record.contains(&b'\n') {
        return Err(invalid("worker JSON record too large or contains newline"));
    }
    let (lane, kind, payload) = match bulk::encode_record(record)? {
        Some(payload) => (Lane::Bulk, FrameType::ObjectData, payload),
        None => (Lane::Control, FrameType::Control, record.to_vec()),
    };
    let encoded = encode_atp_frame(kind, payload)?;
    Ok((lane, encoded))
}
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_IO_TIMEOUT: Duration = Duration::from_secs(10);
// A quiet compiler is not a partial protocol frame. Allow the worker's maximum
// 30-minute execution plus transfer grace before recycling an idle connection.
// This does not renew an execution lease or replace the executor's own budget.
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(35 * 60);

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn check_task_cancellation() -> io::Result<()> {
    if asupersync::cx::Cx::current().is_some_and(|cx| cx.is_cancel_requested()) {
        // Interrupted can be retried by write_all. Cancellation is terminal for
        // this session and must instead unwind into its explicit cleanup path.
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "worker session cancelled",
        ))
    } else {
        Ok(())
    }
}

/// A native timer supplies wakeups; the monotonic runtime timestamp also rejects a late
/// poll even when bytes are immediately available. Construct the timeout NOW,
/// not inside the boxed async body, so its first poll cannot restart the clock (bead J011).
struct FrameDeadline {
    until: TransportInstant,
    wake: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl FrameDeadline {
    fn wake_after(budget: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let timer = asupersync::time::timeout(
            runtime_transport_now(),
            budget,
            std::future::pending::<()>(),
        );
        Box::pin(async move {
            let _ = timer.await;
        })
    }

    fn new_with_clock(budget: Duration, clock: TransportClock) -> Self {
        let now = clock();
        let budget_nanos = u64::try_from(budget.as_nanos()).unwrap_or(u64::MAX);
        let until = TransportInstant(now.as_nanos().saturating_add(budget_nanos));
        Self {
            until,
            wake: Some(Self::wake_after(budget)),
        }
    }

    fn expired(&mut self, cx: &mut Context<'_>, clock: TransportClock) -> bool {
        let now = TransportInstant(clock().as_nanos());
        if now >= self.until {
            return true;
        }
        // The runtime timer wakes this task; only the selected clock can
        // establish expiry. An injected clock may have a different epoch or
        // advance more slowly. Re-arm its remaining budget, never its deadline.
        if self
            .wake
            .as_mut()
            .is_none_or(|wake| wake.as_mut().poll(cx).is_ready())
        {
            // A completed async timer must never be polled a second time,
            // including another check_live call in this same stream poll.
            self.wake = None;
            let now = TransportInstant(clock().as_nanos());
            if now >= self.until {
                return true;
            }
            let mut wake = Self::wake_after(self.until.duration_since(now));
            if wake.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            } else {
                self.wake = Some(wake);
            }
        }
        false
    }
}

/// Translate the existing record-oriented driver to the native ATP codec.
///
/// `new` does not authenticate its input. Production callers use `accept_peer`
/// or `connect_worker`, which complete TLS before constructing this adapter.
/// Outbound frames flow through a bounded per-peer priority queue with an
/// untouchable control reserve so bulk transfers cannot starve cancellation or
/// lease renewals. Reads drive pending output to avoid request/reply deadlock,
/// while remaining available when the peer stops receiving so inbound control
/// traffic can still be admitted.
pub struct JsonAtpStream<S> {
    io: S,
    decoder: AtpFrameCodec,
    input: BytesMut,
    boundary_bytes: usize,
    ready: Vec<u8>,
    ready_offset: usize,
    line: Vec<u8>,
    output: Vec<u8>,
    output_offset: usize,
    outbound: ReservedPeerQueue,
    in_flight_bulk_bytes: Option<u64>,
    handshake_complete: bool,
    failed: bool,
    clock: TransportClock,
    read_deadline: Option<FrameDeadline>,
    idle_deadline: Option<FrameDeadline>,
    write_deadline: Option<FrameDeadline>,
}

impl<S> JsonAtpStream<S> {
    /// Wrap a stream using [`runtime_transport_now`]. Authentication is the enclosing transport's responsibility.
    pub fn new(io: S) -> Self {
        Self::with_clock(io, runtime_transport_now)
    }

    /// Wrap a stream representing an early-data (0-RTT) flight whose 1-RTT
    /// handshake has not yet completed. State-changing operations are refused
    /// by [`Self::check_operation_admission`] until [`Self::mark_handshake_complete`].
    pub fn new_early_data(io: S) -> Self {
        let mut stream = Self::with_clock(io, runtime_transport_now);
        stream.handshake_complete = false;
        stream
    }

    /// Wrap a stream with an explicitly injected [`TransportClock`] (bead J011).
    pub fn with_clock(io: S, clock: TransportClock) -> Self {
        Self {
            io,
            decoder: AtpFrameCodec::with_max_frame_size(MAX_WIRE_FRAME as u64),
            input: BytesMut::new(),
            boundary_bytes: 0,
            ready: Vec::new(),
            ready_offset: 0,
            line: Vec::new(),
            output: Vec::new(),
            output_offset: 0,
            outbound: default_outbound_queue(),
            in_flight_bulk_bytes: None,
            handshake_complete: true,
            failed: false,
            clock,
            read_deadline: None,
            idle_deadline: None,
            write_deadline: None,
        }
    }

    /// Configure explicit outbound priority-queue bounds and control reserve.
    #[must_use]
    pub fn with_queue_limits(
        mut self,
        limits: PeerQueueLimits,
        control_reserve_bytes: u64,
    ) -> Self {
        self.outbound = ReservedPeerQueue::new(limits, control_reserve_bytes);
        self
    }

    /// Record completion of the 1-RTT authenticated handshake.
    pub fn mark_handshake_complete(&mut self) {
        self.handshake_complete = true;
    }

    /// Whether the 1-RTT authenticated handshake has completed on this stream.
    #[must_use]
    pub const fn is_handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    /// Enforce J022 0-RTT policy for an operation on this stream.
    ///
    /// # Errors
    /// Returns [`ZeroRttRefusal`] if this stream is still in early-data mode
    /// and the operation is not allowlisted read-only.
    pub fn check_operation_admission(
        &self,
        class: MessageClass,
        operation: &str,
    ) -> Result<(), ZeroRttRefusal> {
        enforce_zero_rtt_policy(self.handshake_complete, class, operation)
    }

    /// Enforce J022 0-RTT policy for a worker JSON record `kind` on this stream.
    ///
    /// # Errors
    /// Returns [`ZeroRttRefusal`] when `handshake_complete` is `false` and the
    /// record kind is not an allowlisted read-only probe/query.
    pub fn check_record_zero_rtt_admission(&self, kind: &str) -> Result<(), ZeroRttRefusal> {
        let (class, operation) = classify_worker_record_for_zero_rtt(kind);
        self.check_operation_admission(class, operation)
    }

    /// Number of queued plus currently transmitting outbound ATP frames.
    #[must_use]
    pub fn pending_outbound_frames(&self) -> usize {
        self.outbound.len() + usize::from(self.output_offset < self.output.len())
    }

    /// Outbound bulk bytes currently reserved, queued, or in flight on this stream.
    #[must_use]
    pub const fn outbound_bulk_in_use(&self) -> u64 {
        self.outbound.bulk_in_use()
    }

    /// Enqueue a high-priority control record (cancel, lease renewal, heartbeat,
    /// authority, reconciliation) into the untouchable control reserve so it
    /// preempts all queued bulk `ObjectData` frames. Control records are always
    /// framed as `FrameType::Control`.
    ///
    /// # Errors
    /// Returns [`OutboundEnqueueError::Invalid`] if the connection is poisoned
    /// or the record is malformed, or [`OutboundEnqueueError::Backpressure`]
    /// if the entire peer queue (including control reserve) is exhausted.
    pub fn enqueue_control_record(&mut self, record: &[u8]) -> Result<(), OutboundEnqueueError> {
        if self.failed {
            return Err(OutboundEnqueueError::Invalid(invalid(
                "worker ATP connection is unusable",
            )));
        }
        let wire = encode_control_wire_record(record).map_err(OutboundEnqueueError::Invalid)?;
        let reservation = self
            .outbound
            .reserve_control(wire.len() as u64)
            .map_err(OutboundEnqueueError::Backpressure)?;
        self.outbound.commit(reservation, wire);
        Ok(())
    }

    /// Enqueue a bulk record (encoded as binary ATP `FrameType::ObjectData`
    /// when recognized) strictly within the non-control bulk budget.
    ///
    /// # Errors
    /// Returns [`OutboundEnqueueError::Invalid`] if the connection is poisoned
    /// or the record is malformed, or [`OutboundEnqueueError::Backpressure`]
    /// when bulk byte or message budgets saturate (leaving the control reserve
    /// untouched).
    pub fn enqueue_bulk_record(&mut self, record: &[u8]) -> Result<(), OutboundEnqueueError> {
        if self.failed {
            return Err(OutboundEnqueueError::Invalid(invalid(
                "worker ATP connection is unusable",
            )));
        }
        let (_, wire) = encode_wire_record(record).map_err(OutboundEnqueueError::Invalid)?;
        let reservation = self
            .outbound
            .reserve_bulk(wire.len() as u64)
            .map_err(OutboundEnqueueError::Backpressure)?;
        self.outbound.commit(reservation, wire);
        Ok(())
    }

    /// Auto-classify a record (`ObjectData` bulk chunks -> `Lane::Bulk`,
    /// everything else -> `Lane::Control`) and enqueue it into the priority queue.
    ///
    /// # Errors
    /// Returns [`OutboundEnqueueError`] on invalid records or backpressure.
    pub fn enqueue_record(&mut self, record: &[u8]) -> Result<Lane, OutboundEnqueueError> {
        if self.failed {
            return Err(OutboundEnqueueError::Invalid(invalid(
                "worker ATP connection is unusable",
            )));
        }
        let (lane, wire) = encode_wire_record(record).map_err(OutboundEnqueueError::Invalid)?;
        let reservation = match lane {
            Lane::Bulk => self
                .outbound
                .reserve_bulk(wire.len() as u64)
                .map_err(OutboundEnqueueError::Backpressure)?,
            Lane::Control | Lane::Interactive => self
                .outbound
                .reserve_control(wire.len() as u64)
                .map_err(OutboundEnqueueError::Backpressure)?,
        };
        self.outbound.commit(reservation, wire);
        Ok(lane)
    }

    fn poison(&mut self, error: io::Error) -> io::Error {
        self.failed = true;
        self.in_flight_bulk_bytes = None;
        self.read_deadline = None;
        self.idle_deadline = None;
        self.write_deadline = None;
        error
    }

    fn check_live(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.failed {
            return Err(invalid("worker ATP connection is unusable"));
        }
        if let Err(error) = check_task_cancellation() {
            return Err(self.poison(error));
        }
        let clock = self.clock;
        let expired = if self
            .read_deadline
            .as_mut()
            .is_some_and(|timer| timer.expired(cx, clock))
        {
            Some("worker ATP partial-frame deadline exceeded")
        } else if self
            .write_deadline
            .as_mut()
            .is_some_and(|timer| timer.expired(cx, clock))
        {
            Some("worker ATP write/flush deadline exceeded")
        } else if self
            .idle_deadline
            .as_mut()
            .is_some_and(|timer| timer.expired(cx, clock))
        {
            Some("worker ATP idle-read deadline exceeded")
        } else {
            None
        };
        match expired {
            Some(message) => Err(self.poison(io::Error::new(io::ErrorKind::TimedOut, message))),
            None => Ok(()),
        }
    }

    fn begin_write(&mut self) {
        let clock = self.clock;
        self.write_deadline
            .get_or_insert_with(|| FrameDeadline::new_with_clock(FRAME_IO_TIMEOUT, clock));
    }
}

impl<S: AsyncWrite + Unpin> JsonAtpStream<S> {
    /// Poll-drain every prioritized outbound frame (Control strictly ahead of
    /// queued Bulk frames) and flush the underlying transport.
    pub fn poll_flush_prioritized(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_output(cx)
    }

    /// Asynchronously flush every prioritized outbound frame (`Control` ahead of
    /// queued `Bulk` frames) and flush the underlying transport.
    pub async fn flush_prioritized(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_flush_prioritized(cx)).await
    }

    fn finish_current_output(&mut self) {
        self.output.clear();
        self.output_offset = 0;
        if let Some(bulk_bytes) = self.in_flight_bulk_bytes.take() {
            self.outbound.bulk_drained(bulk_bytes);
        }
    }

    fn load_next_outbound_frame(&mut self) -> bool {
        if let Some((lane, next_frame)) = self.outbound.dequeue_with_lane() {
            if lane == Lane::Bulk {
                self.in_flight_bulk_bytes = Some(next_frame.len() as u64);
            }
            self.output = next_frame;
            self.begin_write();
            true
        } else {
            false
        }
    }

    fn drain_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Even an always-ready writer yields so shutdown/control can be polled.
        for _ in 0..32 {
            self.check_live(cx)?;
            if self.output_offset == self.output.len() {
                self.finish_current_output();
                if !self.load_next_outbound_frame() {
                    return Poll::Ready(Ok(()));
                }
            }
            let n = match ready!(
                Pin::new(&mut self.io).poll_write(cx, &self.output[self.output_offset..],)
            ) {
                Ok(0) => {
                    return Poll::Ready(Err(self.poison(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "worker ATP frame write made no progress",
                    ))));
                }
                Ok(n) => n,
                Err(error) => return Poll::Ready(Err(self.poison(error))),
            };
            self.output_offset += n;
            if self.output_offset == self.output.len() {
                self.finish_current_output();
                if self.outbound.is_empty() {
                    return Poll::Ready(Ok(()));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn flush_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_live(cx)?;
        ready!(self.drain_output(cx))?;
        match Pin::new(&mut self.io).poll_flush(cx) {
            Poll::Pending => {
                // The driver requests one decoded byte at a time. An empty,
                // ready flush must not allocate a fresh timer for EVERY byte.
                // Actual writes already own a deadline; an idle flush starts
                // one only when it would otherwise wait indefinitely.
                self.begin_write();
                self.check_live(cx)?;
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                // Flushing an unfinished JSON prefix is not completion of its
                // record and must not grant that prefix a fresh write budget.
                if self.line.is_empty() && self.output.is_empty() && self.outbound.is_empty() {
                    self.write_deadline = None;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.poison(error))),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for JsonAtpStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        destination: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_live(cx)?;
        if destination.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Make request/reply progress without coupling inbound control to the
        // peer's ability to receive our current outbound record. A pending
        // flush keeps its original offset, deadline and registered waker.
        if let Poll::Ready(Err(error)) = this.flush_output(cx) {
            return Poll::Ready(Err(error));
        }
        for _ in 0..32 {
            this.check_live(cx)?;
            if this.ready_offset < this.ready.len() {
                let count = destination
                    .remaining()
                    .min(this.ready.len() - this.ready_offset);
                destination.put_slice(&this.ready[this.ready_offset..this.ready_offset + count]);
                this.ready_offset += count;
                if this.ready_offset == this.ready.len() {
                    this.ready.clear();
                    this.ready_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match this.decoder.decode(&mut this.input) {
                Ok(Some(frame)) => {
                    if frame.version() != ProtocolVersion::CURRENT
                        || !frame.header.extensions.is_empty()
                    {
                        return Poll::Ready(Err(
                            this.poison(invalid("unsupported worker ATP record"))
                        ));
                    }
                    let record = match frame.frame_type() {
                        FrameType::Control => frame.payload,
                        FrameType::ObjectData => match bulk::decode_record(&frame.payload) {
                            Ok(record) => record,
                            Err(error) => return Poll::Ready(Err(this.poison(error))),
                        },
                        _ => {
                            return Poll::Ready(Err(
                                this.poison(invalid("unsupported worker ATP record"))
                            ));
                        }
                    };
                    if record.len() > MAX_JSON_RECORD || record.contains(&b'\n') {
                        return Poll::Ready(Err(
                            this.poison(invalid("unsupported worker ATP record"))
                        ));
                    }
                    this.boundary_bytes = this.input.len();
                    this.read_deadline = None;
                    this.idle_deadline = None;
                    this.ready = record;
                    this.ready.push(b'\n');
                    continue;
                }
                Ok(None) => {}
                Err(error) => {
                    return Poll::Ready(Err(
                        this.poison(invalid(format!("worker ATP decode: {error}",)))
                    ));
                }
            }
            let clock = this.clock;
            this.idle_deadline
                .get_or_insert_with(|| FrameDeadline::new_with_clock(IDLE_READ_TIMEOUT, clock));
            if this.boundary_bytes != 0 {
                this.read_deadline
                    .get_or_insert_with(|| FrameDeadline::new_with_clock(FRAME_IO_TIMEOUT, clock));
            }
            this.check_live(cx)?;
            // The codec may consume a header while waiting for its payload.
            // boundary_bytes, unlike input.is_empty(), still records that an
            // EOF here would truncate a frame.
            if this.boundary_bytes >= MAX_WIRE_FRAME {
                return Poll::Ready(Err(this.poison(invalid("worker ATP frame too large"))));
            }
            let mut bytes = [0u8; 16384];
            let capacity = bytes.len().min(MAX_WIRE_FRAME - this.boundary_bytes);
            let mut read = ReadBuf::new(&mut bytes[..capacity]);
            match ready!(Pin::new(&mut this.io).poll_read(cx, &mut read)) {
                Ok(()) if read.filled().is_empty() => {
                    if this.boundary_bytes != 0 {
                        return Poll::Ready(Err(this.poison(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated worker ATP frame",
                        ))));
                    }
                    this.idle_deadline = None;
                    return Poll::Ready(Ok(()));
                }
                Ok(()) => {
                    this.boundary_bytes += read.filled().len();
                    this.input.extend_from_slice(read.filled());
                    let clock = this.clock;
                    this.read_deadline.get_or_insert_with(|| {
                        FrameDeadline::new_with_clock(FRAME_IO_TIMEOUT, clock)
                    });
                }
                Err(error) => return Poll::Ready(Err(this.poison(error))),
            }
        }
        // Large, immediately-ready streams must yield to cancellation/control.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for JsonAtpStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_live(cx)?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.begin_write();
        ready!(this.drain_output(cx))?;
        let newline = bytes.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(bytes.len(), |index| index + 1);
        let payload_count = count - usize::from(newline.is_some());
        if payload_count > MAX_JSON_RECORD.saturating_sub(this.line.len()) {
            return Poll::Ready(Err(this.poison(invalid("worker JSON record too large"))));
        }
        this.line.extend_from_slice(&bytes[..payload_count]);
        if newline.is_some() {
            let record = std::mem::take(&mut this.line);
            let (_, encoded) = match encode_wire_record(&record) {
                Ok(result) => result,
                Err(error) => return Poll::Ready(Err(this.poison(error))),
            };
            this.output = encoded;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_live(cx)?;
        this.flush_output(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_live(cx)?;
        if !this.line.is_empty() {
            return Poll::Ready(Err(this.poison(invalid("unfinished worker ATP record"))));
        }
        this.begin_write();
        ready!(this.drain_output(cx))?;
        match ready!(Pin::new(&mut this.io).poll_shutdown(cx)) {
            Ok(()) => {
                this.write_deadline = None;
                Poll::Ready(Ok(()))
            }
            Err(error) => Poll::Ready(Err(this.poison(error))),
        }
    }
}

/// Explicit TLS material; ambient system roots are never loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    pub ca: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
}

fn read_pem(path: &Path) -> Result<Vec<u8>, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("TLS file {}: {e}", path.display()))?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("TLS material must be a regular file".to_owned());
    }
    let mut bytes = Vec::new();
    file.take(TLS_FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > TLS_FILE_LIMIT {
        return Err("TLS material exceeds the file-size limit".to_owned());
    }
    Ok(bytes)
}

/// Public-key identity, including after a certificate renewal with the same key.
/// The caller supplies the certificate returned by a successful TLS handshake.
pub fn certificate_identity(certificate: &Certificate) -> Result<TransportIdentity, String> {
    let pin = CertificatePin::compute_spki_sha256(certificate).map_err(|e| e.to_string())?;
    let fingerprint: [u8; 32] = pin
        .hash_bytes()
        .try_into()
        .map_err(|_| "TLS public-key fingerprint has the wrong length".to_owned())?;
    Ok(TransportIdentity {
        peer_id: fingerprint,
        fingerprint,
    })
}

/// Cryptographically verify a signed S011 CI canonical writer claim using the
/// pinned `*ring*` provider (`CiSignatureAlgorithm::Ed25519V1` expects a raw
/// 32-byte Ed25519 public key; `CiSignatureAlgorithm::EcdsaP256Sha256V1`
/// expects an uncompressed 65-byte SEC1 P-256 public key and ASN.1 DER
/// signature).
#[must_use]
pub fn verify_ci_signature(
    algorithm: rabs_protocol::serving::CiSignatureAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    use rabs_protocol::serving::CiSignatureAlgorithm;
    let (scheme, expected_key_alg) = match algorithm {
        CiSignatureAlgorithm::Ed25519V1 => (
            rustls::SignatureScheme::ED25519,
            rustls::pki_types::alg_id::ED25519,
        ),
        CiSignatureAlgorithm::EcdsaP256Sha256V1 => (
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::pki_types::alg_id::ECDSA_P256,
        ),
    };
    let provider = rustls::crypto::ring::default_provider();
    let Some((_, verifiers)) = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(mapped, _)| *mapped == scheme)
    else {
        return false;
    };
    let Some(verifier) = verifiers
        .iter()
        .find(|verifier| verifier.public_key_alg_id() == expected_key_alg)
    else {
        return false;
    };
    verifier
        .verify_signature(public_key, message, signature)
        .is_ok()
}

/// Sign an S011 CI canonical writer claim using a PKCS#8 private key DER blob,
/// returning `(raw_public_key_bytes, signature_bytes)` compatible with
/// [`verify_ci_signature`].
///
/// # Errors
/// Returns an error if the PKCS#8 key cannot be loaded, does not match
/// `algorithm`, or fails to produce a signature.
pub fn sign_ci_claim(
    pkcs8_der: &[u8],
    algorithm: rabs_protocol::serving::CiSignatureAlgorithm,
    message: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    use rabs_protocol::serving::CiSignatureAlgorithm;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    const ED25519_SPKI_PREFIX: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    const ECDSA_P256_SPKI_PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];

    let key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()),
    ))
    .map_err(|error| format!("unsupported CI signing PKCS#8 key: {error}"))?;
    let (scheme, expected_prefix, expected_key_len) = match algorithm {
        CiSignatureAlgorithm::Ed25519V1 => (
            rustls::SignatureScheme::ED25519,
            ED25519_SPKI_PREFIX,
            32_usize,
        ),
        CiSignatureAlgorithm::EcdsaP256Sha256V1 => (
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            ECDSA_P256_SPKI_PREFIX,
            65_usize,
        ),
    };
    let signer = key
        .choose_scheme(&[scheme])
        .ok_or_else(|| format!("signing key does not support {algorithm:?}"))?;
    let spki = key
        .public_key()
        .ok_or_else(|| "signing key did not expose SubjectPublicKeyInfo".to_owned())?;
    let raw_key = spki
        .as_ref()
        .strip_prefix(expected_prefix)
        .filter(|bytes| bytes.len() == expected_key_len)
        .ok_or_else(|| format!("unexpected public-key SPKI encoding for {algorithm:?}"))?
        .to_vec();
    let signature = signer
        .sign(message)
        .map_err(|error| format!("CI claim signing failed: {error}"))?;
    Ok((raw_key, signature))
}

impl TlsFiles {
    pub fn local_identity(&self) -> Result<TransportIdentity, String> {
        let certificates =
            Certificate::from_pem(&read_pem(&self.certificate)?).map_err(|e| e.to_string())?;
        certificate_identity(
            certificates
                .first()
                .ok_or("TLS certificate chain is empty")?,
        )
    }

    pub fn connector(&self) -> Result<TlsConnector, String> {
        self.connector_for(PeerProtocol::Worker)
    }

    fn connector_for(&self, protocol: PeerProtocol) -> Result<TlsConnector, String> {
        let roots = Certificate::from_pem(&read_pem(&self.ca)?).map_err(|e| e.to_string())?;
        let chain =
            CertificateChain::from_pem(&read_pem(&self.certificate)?).map_err(|e| e.to_string())?;
        let key = PrivateKey::from_pem(&read_pem(&self.private_key)?).map_err(|e| e.to_string())?;
        TlsConnectorBuilder::new()
            .with_strict_ca_validation()
            .add_root_certificates(roots)
            .identity(chain, key)
            .alpn_protocols_required(vec![protocol.alpn().to_vec()])
            .handshake_timeout(HANDSHAKE_TIMEOUT)
            .build()
            .map_err(|e| format!("{} TLS client configuration: {e}", protocol.name()))
    }

    pub fn acceptor(&self) -> Result<TlsAcceptor, String> {
        self.acceptor_for(PeerProtocol::Worker)
    }

    /// Require mutual TLS and the dedicated canonical-operation protocol.
    /// The listener must still call [`accept_edge_peer`] to apply its explicit
    /// edge enrollment before exposing an application stream.
    pub fn edge_coordinator_acceptor(&self) -> Result<TlsAcceptor, String> {
        self.acceptor_for(PeerProtocol::EdgeCoordinator)
    }

    /// Require mutual TLS and the dedicated binary object-transfer ALPN
    /// (`rabs-object-atp/1`). Callers must still pass accepted sockets through
    /// [`accept_object_mux`] to verify explicit SPKI enrollment.
    pub fn object_transfer_acceptor(&self) -> Result<TlsAcceptor, String> {
        self.acceptor_for(PeerProtocol::ObjectTransfer)
    }

    fn acceptor_for(&self, protocol: PeerProtocol) -> Result<TlsAcceptor, String> {
        let mut roots = RootCertStore::empty();
        for cert in Certificate::from_pem(&read_pem(&self.ca)?).map_err(|e| e.to_string())? {
            roots
                .add(&cert)
                .map_err(|e| format!("{} CA: {e}", protocol.name()))?;
        }
        let chain =
            CertificateChain::from_pem(&read_pem(&self.certificate)?).map_err(|e| e.to_string())?;
        let key = PrivateKey::from_pem(&read_pem(&self.private_key)?).map_err(|e| e.to_string())?;
        // The pinned acceptor selects ring for ServerConfig, but its required
        // WebPkiClientVerifier still uses the process default. Combined RCH/RABS
        // builds also enable AWS-LC via reqwest, so inference would panic.
        // Preserve an application-selected provider. A concurrent installer may
        // win the OnceLock; that is the only install_default error and is safe.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            rustls::crypto::ring::default_provider()
                .install_default()
                .unwrap_or(());
        }
        TlsAcceptor::builder(chain, key)
            .require_client_auth(roots)
            .alpn_protocols_required(vec![protocol.alpn().to_vec()])
            .handshake_timeout(HANDSHAKE_TIMEOUT)
            .build()
            .map_err(|e| format!("{} TLS server configuration: {e}", protocol.name()))
    }
}

pub type SecureWorkerStream = JsonAtpStream<TlsStream<TcpStream>>;

/// A successful mutual-TLS connection and the key it actually authenticated.
/// This identity is evidence, not an execution/publication grant.
pub struct AuthenticatedPeer {
    pub stream: SecureWorkerStream,
    pub identity: TransportIdentity,
}

fn established_raw(
    stream: TlsStream<TcpStream>,
    protocol: PeerProtocol,
) -> Result<(TlsStream<TcpStream>, TransportIdentity), String> {
    if stream.alpn_protocol() != Some(protocol.alpn()) {
        return Err(format!("{} ALPN was not negotiated", protocol.name()));
    }
    let certificate = stream
        .peer_leaf_certificate_der()
        .ok_or_else(|| format!("{} TLS peer did not provide a certificate", protocol.name()))?;
    let identity = certificate_identity(&Certificate::from_der(certificate))?;
    Ok((stream, identity))
}

/// Authenticate an accepted socket before reading a single application record.
pub async fn accept_peer(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
) -> Result<AuthenticatedPeer, String> {
    accept_peer_for(acceptor, stream, PeerProtocol::Worker).await
}

async fn accept_peer_raw(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    protocol: PeerProtocol,
) -> Result<(TlsStream<TcpStream>, TransportIdentity), String> {
    // ATP exchanges bounded control records and per-chunk acknowledgments.
    // Do not hold those records behind Nagle while the peer waits for credit.
    stream
        .set_nodelay(true)
        .map_err(|e| format!("{} TCP no-delay configuration: {e}", protocol.name()))?;
    established_raw(
        acceptor
            .accept(stream)
            .await
            .map_err(|e| format!("{} TLS accept: {e}", protocol.name()))?,
        protocol,
    )
}

async fn accept_peer_for(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    protocol: PeerProtocol,
) -> Result<AuthenticatedPeer, String> {
    let (stream, identity) = accept_peer_raw(acceptor, stream, protocol).await?;
    Ok(AuthenticatedPeer {
        stream: JsonAtpStream::new(stream),
        identity,
    })
}

/// Client connection with no plaintext fallback, even on a TLS configuration error.
pub async fn connect_peer(
    address: &str,
    server_name: &str,
    files: &TlsFiles,
) -> Result<AuthenticatedPeer, String> {
    connect_peer_for(address, server_name, files, PeerProtocol::Worker).await
}

async fn connect_peer_raw(
    address: &str,
    server_name: &str,
    files: &TlsFiles,
    protocol: PeerProtocol,
) -> Result<(TlsStream<TcpStream>, TransportIdentity), String> {
    let connector = files.connector_for(protocol)?;
    let connect = async {
        let stream = TcpStream::connect(address.to_owned())
            .await
            .map_err(|e| format!("{} connect: {e}", protocol.name()))?;
        stream
            .set_nodelay(true)
            .map_err(|e| format!("{} TCP no-delay configuration: {e}", protocol.name()))?;
        established_raw(
            connector
                .connect(server_name, stream)
                .await
                .map_err(|e| format!("coordinator TLS handshake: {e}"))?,
            protocol,
        )
    };
    asupersync::time::timeout(runtime_transport_now(), CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| format!("{} connection deadline exceeded", protocol.name()))?
}

async fn connect_peer_for(
    address: &str,
    server_name: &str,
    files: &TlsFiles,
    protocol: PeerProtocol,
) -> Result<AuthenticatedPeer, String> {
    let (stream, identity) = connect_peer_raw(address, server_name, files, protocol).await?;
    Ok(AuthenticatedPeer {
        stream: JsonAtpStream::new(stream),
        identity,
    })
}

fn validate_enrollment(pins: &[[u8; 32]], role: TrustScope) -> Result<(), String> {
    if pins.is_empty() || pins.contains(&[0; 32]) {
        return Err(format!("{role:?} enrollment requires nonzero SPKI pins"));
    }
    Ok(())
}

fn admit_enrolled_peer(
    peer: AuthenticatedPeer,
    pins: &[[u8; 32]],
    role: TrustScope,
) -> Result<AuthenticatedPeer, String> {
    let pin = pins
        .iter()
        .find(|pin| **pin == peer.identity.peer_id)
        .ok_or_else(|| format!("authenticated peer is not enrolled for {role:?} role"))?;
    // The listener/client configuration grants this role, never a peer's hello
    // or the mere presence of a CA-valid certificate. This immutable pin
    // enrollment is not a credential-rotation or execution-session grant.
    let mut identities = IdentityStore::default();
    identities
        .create(*pin, *pin, role, 1)
        .map_err(|error| format!("{role:?} identity enrollment: {error:?}"))?;
    match identities.verify(&peer.identity.peer_id, &peer.identity.fingerprint) {
        VerifyVerdict::Valid { scope, .. } if scope == role => Ok(peer),
        _ => Err(format!(
            "authenticated peer does not prove its {role:?} enrollment"
        )),
    }
}

/// Authenticate one explicitly enrolled edge on the canonical-operation plane.
/// The allowlist grants only the Edge role; worker enrollment and self-claimed
/// roles never satisfy it. No application record is read before this returns.
pub async fn accept_edge_peer(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    allowed_edge_pins: &[[u8; 32]],
) -> Result<AuthenticatedPeer, String> {
    validate_enrollment(allowed_edge_pins, TrustScope::Edge)?;
    let peer = accept_peer_for(acceptor, stream, PeerProtocol::EdgeCoordinator).await?;
    admit_enrolled_peer(peer, allowed_edge_pins, TrustScope::Edge)
}

/// Connect an edge to its explicitly pinned coordinator, with mutual TLS and
/// the dedicated ALPN. CA validation, server-name validation and the configured
/// coordinator key must all agree; there is no worker or plaintext fallback.
pub async fn connect_coordinator_peer(
    address: &str,
    server_name: &str,
    files: &TlsFiles,
    coordinator_pin: [u8; 32],
) -> Result<AuthenticatedPeer, String> {
    validate_enrollment(&[coordinator_pin], TrustScope::Coordinator)?;
    let peer = connect_peer_for(address, server_name, files, PeerProtocol::EdgeCoordinator).await?;
    admit_enrolled_peer(peer, &[coordinator_pin], TrustScope::Coordinator)
}

/// The historical plaintext fixture transport is restricted to literal loopback.
/// It cannot accidentally become a fleet transport through DNS or host aliases.
pub fn is_loopback_fixture(address: &str) -> bool {
    address
        .parse::<SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback())
}

/// The worker's actual transport, with its authenticated mode visible to hello.
pub enum WorkerConnection {
    Authenticated {
        peer: Box<AuthenticatedPeer>,
        local: TransportIdentity,
    },
    LoopbackFixture(TcpStream),
}

impl WorkerConnection {
    pub fn local_identity(&self) -> Option<TransportIdentity> {
        match self {
            Self::Authenticated { local, .. } => Some(*local),
            Self::LoopbackFixture(_) => None,
        }
    }

    /// Whether the underlying transport has completed its 1-RTT authenticated
    /// handshake (always `true` for loopback fixtures).
    #[must_use]
    pub fn is_handshake_complete(&self) -> bool {
        match self {
            Self::Authenticated { peer, .. } => peer.stream.is_handshake_complete(),
            Self::LoopbackFixture(_) => true,
        }
    }

    /// Enforce J022 0-RTT policy for an authenticated worker record kind.
    ///
    /// # Errors
    /// Returns [`ZeroRttRefusal`] if the underlying authenticated stream has
    /// not yet completed its 1-RTT handshake and the record kind is not an
    /// allowlisted read-only operation.
    pub fn check_record_zero_rtt_admission(&self, kind: &str) -> Result<(), ZeroRttRefusal> {
        match self {
            Self::Authenticated { peer, .. } => peer.stream.check_record_zero_rtt_admission(kind),
            Self::LoopbackFixture(_) => Ok(()),
        }
    }
}

impl AsyncRead for WorkerConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        check_task_cancellation()?;
        match self.get_mut() {
            Self::Authenticated { peer, .. } => Pin::new(&mut peer.stream).poll_read(cx, buf),
            Self::LoopbackFixture(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WorkerConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        check_task_cancellation()?;
        match self.get_mut() {
            Self::Authenticated { peer, .. } => Pin::new(&mut peer.stream).poll_write(cx, bytes),
            Self::LoopbackFixture(stream) => Pin::new(stream).poll_write(cx, bytes),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        check_task_cancellation()?;
        match self.get_mut() {
            Self::Authenticated { peer, .. } => Pin::new(&mut peer.stream).poll_flush(cx),
            Self::LoopbackFixture(stream) => Pin::new(stream).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        check_task_cancellation()?;
        match self.get_mut() {
            Self::Authenticated { peer, .. } => Pin::new(&mut peer.stream).poll_shutdown(cx),
            Self::LoopbackFixture(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Load only explicit worker TLS settings. Partial configuration fails closed.
/// A supervisor cancelling the owning Cx can interrupt connection establishment
/// before execution is admitted, as well as reads/writes on an established peer.
pub async fn connect_worker(address: &str) -> Result<WorkerConnection, String> {
    let mut connection = pin!(connect_worker_inner(address));
    poll_fn(|cx| {
        if let Err(error) = check_task_cancellation() {
            return Poll::Ready(Err(error.to_string()));
        }
        connection.as_mut().poll(cx)
    })
    .await
}

async fn connect_worker_inner(address: &str) -> Result<WorkerConnection, String> {
    let ca = std::env::var_os("RABS_WORKER_TLS_CA");
    let certificate = std::env::var_os("RABS_WORKER_TLS_CERT");
    let private_key = std::env::var_os("RABS_WORKER_TLS_KEY");
    let server_name = std::env::var_os("RABS_WORKER_TLS_SERVER_NAME");
    if ca.is_none() && certificate.is_none() && private_key.is_none() && server_name.is_none() {
        if !is_loopback_fixture(address) {
            return Err(
                "fleet connections require RABS_WORKER_TLS_CA/CERT/KEY/SERVER_NAME".to_owned(),
            );
        }
        let stream = asupersync::time::timeout(
            runtime_transport_now(),
            CONNECT_TIMEOUT,
            TcpStream::connect(address.to_owned()),
        )
        .await
        .map_err(|_| "loopback fixture connection timed out".to_owned())?
        .map_err(|e| format!("loopback fixture connection: {e}"))?;
        return Ok(WorkerConnection::LoopbackFixture(stream));
    }
    let files = TlsFiles {
        ca: PathBuf::from(ca.ok_or("missing RABS_WORKER_TLS_CA")?),
        certificate: PathBuf::from(certificate.ok_or("missing RABS_WORKER_TLS_CERT")?),
        private_key: PathBuf::from(private_key.ok_or("missing RABS_WORKER_TLS_KEY")?),
    };
    let server_name = server_name
        .ok_or("missing RABS_WORKER_TLS_SERVER_NAME")?
        .into_string()
        .map_err(|_| "TLS server name must be UTF-8".to_owned())?;
    if server_name.is_empty() {
        return Err("TLS server name must not be empty".to_owned());
    }
    let local = files.local_identity()?;
    let peer = connect_peer(address, &server_name, &files).await?;
    Ok(WorkerConnection::Authenticated {
        peer: Box::new(peer),
        local,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::Waker;

    #[cfg(unix)]
    fn openssl(root: &Path, args: &[&str]) {
        let output = std::process::Command::new("openssl")
            .current_dir(root)
            .args(args)
            .output()
            .expect("OpenSSL is required for the native TLS regressions");
        assert!(
            output.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    fn test_ca(root: &Path, name: &str) {
        openssl(
            root,
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-sha256",
                "-days",
                "1",
                "-subj",
                "/CN=RABS transport test CA",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.pem"),
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
    }

    #[cfg(unix)]
    fn test_identity(root: &Path, ca: &str, name: &str, usage: &str, serial: &str) -> TlsFiles {
        openssl(
            root,
            &[
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-sha256",
                "-subj",
                "/CN=localhost",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.csr"),
            ],
        );
        std::fs::write(
            root.join(format!("{name}.ext")),
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName=DNS:localhost\n"
            ),
        )
        .unwrap();
        openssl(
            root,
            &[
                "x509",
                "-req",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                &format!("{ca}.pem"),
                "-CAkey",
                &format!("{ca}.key"),
                "-set_serial",
                serial,
                "-days",
                "1",
                "-sha256",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.pem"),
            ],
        );
        TlsFiles {
            ca: root.join(format!("{ca}.pem")),
            certificate: root.join(format!("{name}.pem")),
            private_key: root.join(format!("{name}.key")),
        }
    }

    #[cfg(unix)]
    #[test]
    fn mutual_tls_factories_handle_both_crypto_backends_in_fresh_processes() {
        const CASE: &str = "worker_transport::tests::mutual_tls_factories_handle_both_crypto_backends_in_fresh_processes";
        const CHILD: &str = "RABS_TLS_PROVIDER_REGRESSION_CHILD";
        let Some(mode) = std::env::var_os(CHILD) else {
            for mode in ["unset", "aws"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", CASE, "--nocapture", "--test-threads=1"])
                    .env(CHILD, mode)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{mode}: stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&output.stdout)
                        .contains("1 passed; 0 failed; 0 ignored;"),
                    "fresh provider probe must execute its exact case"
                );
            }
            return;
        };
        // Both symbols must compile: a ring-only test build cannot certify the
        // real RCH/reqwest + RABS feature-unification regression.
        let ring = rustls::crypto::ring::default_provider();
        let aws = rustls::crypto::aws_lc_rs::default_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_none());
        if mode == "aws" {
            aws.install_default().unwrap();
        } else {
            assert_eq!(mode, "unset");
        }
        drop(ring);
        let previous = rustls::crypto::CryptoProvider::get_default().cloned();
        let root = tempfile::tempdir().unwrap();
        test_ca(root.path(), "ca");
        let files = test_identity(root.path(), "ca", "peer", "serverAuth,clientAuth", "2");
        for _ in 0..2 {
            for protocol in [
                PeerProtocol::Worker,
                PeerProtocol::EdgeCoordinator,
                PeerProtocol::ObjectTransfer,
            ] {
                let (acceptor, connector) = match protocol {
                    PeerProtocol::Worker => (files.acceptor().unwrap(), files.connector().unwrap()),
                    PeerProtocol::EdgeCoordinator => (
                        files.edge_coordinator_acceptor().unwrap(),
                        files.connector_for(protocol).unwrap(),
                    ),
                    PeerProtocol::ObjectTransfer => (
                        files.object_transfer_acceptor().unwrap(),
                        files.connector_for(protocol).unwrap(),
                    ),
                };
                assert_eq!(acceptor.handshake_timeout(), Some(HANDSHAKE_TIMEOUT));
                assert_eq!(connector.handshake_timeout(), Some(HANDSHAKE_TIMEOUT));
                assert_eq!(
                    acceptor.config().alpn_protocols,
                    vec![protocol.alpn().to_vec()]
                );
                assert_eq!(
                    connector.config().alpn_protocols,
                    vec![protocol.alpn().to_vec()]
                );
            }
        }
        let selected = rustls::crypto::CryptoProvider::get_default().unwrap();
        if let Some(previous) = previous {
            assert!(std::sync::Arc::ptr_eq(&previous, selected));
        }
    }

    #[cfg(unix)]
    fn tls_exchange(
        server: &TlsFiles,
        client: &TlsFiles,
        allowed_edges: &[[u8; 32]],
        coordinator_pin: [u8; 32],
        server_protocol: PeerProtocol,
        client_protocol: PeerProtocol,
    ) -> (
        Result<TransportIdentity, String>,
        Result<TransportIdentity, String>,
    ) {
        use asupersync::io::{AsyncReadExt, AsyncWriteExt};
        use asupersync::runtime::RuntimeBuilder;
        use rabs_protocol::sequence_domains::SequenceDomain;
        const REQUEST: &[u8] = b"{\"kind\":\"canonical-transport-test\"}\n";
        const RESPONSE: &[u8] = b"{\"kind\":\"canonical-transport-received\"}\n";
        // For mismatches, surface any successful handshake immediately.
        // A later framing error is not proof of protocol separation.
        let handshake_only = server_protocol != client_protocol;
        let object = || AtpObjectChunk {
            transfer_id: 17,
            chunk_index: 2,
            offset: 1024,
            chunk_digest: [0x5a; 32],
            data: vec![0, 0xff, b'\n', 0x80, 0],
        };
        let run = |future| {
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            crate::daemon_runtime::block_on_top_level(&runtime, async {
                asupersync::time::timeout(runtime_transport_now(), Duration::from_secs(15), future)
                    .await
                    .expect("native transport exchange exceeded its deadline")
            })
        };
        std::thread::scope(|scope| {
            let (address_sender, address_receiver) = std::sync::mpsc::sync_channel(1);
            let accepted = scope.spawn(move || {
                let runtime = RuntimeBuilder::current_thread().build().unwrap();
                crate::daemon_runtime::block_on_top_level(&runtime, async {
                    asupersync::time::timeout(
                        runtime_transport_now(),
                        Duration::from_secs(15),
                        async {
                            let acceptor = match server_protocol {
                                PeerProtocol::Worker => server.acceptor()?,
                                PeerProtocol::EdgeCoordinator => {
                                    server.edge_coordinator_acceptor()?
                                }
                                PeerProtocol::ObjectTransfer => {
                                    server.object_transfer_acceptor()?
                                }
                            };
                            let listener = asupersync::net::TcpListener::bind("127.0.0.1:0")
                                .await
                                .map_err(|error| error.to_string())?;
                            address_sender
                                .send(listener.local_addr().unwrap().to_string())
                                .unwrap();
                            let (stream, _) =
                                listener.accept().await.map_err(|error| error.to_string())?;
                            let mut peer = match server_protocol {
                                PeerProtocol::Worker => accept_peer(&acceptor, stream).await?,
                                PeerProtocol::EdgeCoordinator => {
                                    accept_edge_peer(&acceptor, stream, allowed_edges).await?
                                }
                                PeerProtocol::ObjectTransfer => {
                                    let mut peer = accept_object_mux(
                                        &acceptor,
                                        stream,
                                        allowed_edges,
                                        TrustScope::Edge,
                                    )
                                    .await?;
                                    if !handshake_only {
                                        let frame = peer
                                            .mux
                                            .recv_frame()
                                            .await
                                            .map_err(|e| e.to_string())?;
                                        if frame != Some(AtpMuxFrame::ObjectChunk(object())) {
                                            return Err(
                                                "object chunk changed in transit".to_owned()
                                            );
                                        }
                                        peer.mux
                                            .enqueue_control_next(
                                                SequenceDomain::ObjectTransfer,
                                                RESPONSE,
                                            )
                                            .map_err(|e| e.to_string())?;
                                        peer.mux.flush_all().await.map_err(|e| e.to_string())?;
                                    }
                                    return Ok(peer.identity);
                                }
                            };
                            if handshake_only {
                                return Ok(peer.identity);
                            }
                            let mut bytes = [0; REQUEST.len()];
                            peer.stream
                                .read_exact(&mut bytes)
                                .await
                                .map_err(|error| error.to_string())?;
                            if bytes.as_slice() != REQUEST {
                                return Err("server received changed application bytes".to_owned());
                            }
                            peer.stream
                                .write_all(RESPONSE)
                                .await
                                .map_err(|error| error.to_string())?;
                            peer.stream
                                .flush()
                                .await
                                .map_err(|error| error.to_string())?;
                            Ok(peer.identity)
                        },
                    )
                    .await
                    .expect("native TLS server exceeded its deadline")
                })
            });
            let address = address_receiver
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            let connected = run(async move {
                let mut peer = match client_protocol {
                    PeerProtocol::Worker => connect_peer(&address, "localhost", client).await?,
                    PeerProtocol::EdgeCoordinator => {
                        connect_coordinator_peer(&address, "localhost", client, coordinator_pin)
                            .await?
                    }
                    PeerProtocol::ObjectTransfer => {
                        let mut peer = connect_object_mux(
                            &address,
                            "localhost",
                            client,
                            coordinator_pin,
                            TrustScope::Coordinator,
                        )
                        .await?;
                        if !handshake_only {
                            peer.mux
                                .enqueue_object_chunk(&object())
                                .map_err(|e| e.to_string())?;
                            peer.mux.flush_all().await.map_err(|e| e.to_string())?;
                            let reply = peer.mux.recv_frame().await.map_err(|e| e.to_string())?;
                            if !matches!(
                                reply,
                                Some(AtpMuxFrame::Control(AtpControlMessage {
                                    domain: SequenceDomain::ObjectTransfer,
                                    seq: 1,
                                    payload,
                                    ..
                                })) if payload == RESPONSE
                            ) {
                                return Err("unexpected object transfer reply".to_owned());
                            }
                        }
                        return Ok(peer.identity);
                    }
                };
                if handshake_only {
                    return Ok(peer.identity);
                }
                peer.stream
                    .write_all(REQUEST)
                    .await
                    .map_err(|error| error.to_string())?;
                peer.stream
                    .flush()
                    .await
                    .map_err(|error| error.to_string())?;
                let mut bytes = [0; RESPONSE.len()];
                peer.stream
                    .read_exact(&mut bytes)
                    .await
                    .map_err(|error| error.to_string())?;
                if bytes.as_slice() != RESPONSE {
                    return Err("client received changed application bytes".to_owned());
                }
                Ok(peer.identity)
            });
            (accepted.join().unwrap(), connected)
        })
    }

    #[cfg(unix)]
    #[test]
    fn edge_coordinator_mutual_tls_requires_both_enrolled_role_pins() {
        let root = tempfile::tempdir().unwrap();
        test_ca(root.path(), "ca");
        let coordinator = test_identity(root.path(), "ca", "coordinator", "serverAuth", "2");
        let edge = test_identity(root.path(), "ca", "edge", "clientAuth", "3");
        let other = test_identity(root.path(), "ca", "other", "serverAuth,clientAuth", "4");
        let coordinator_id = coordinator.local_identity().unwrap();
        let edge_id = edge.local_identity().unwrap();
        let other_id = other.local_identity().unwrap();
        let (accepted, connected) = tls_exchange(
            &coordinator,
            &edge,
            &[other_id.fingerprint, edge_id.fingerprint],
            coordinator_id.fingerprint,
            PeerProtocol::EdgeCoordinator,
            PeerProtocol::EdgeCoordinator,
        );
        assert_eq!(accepted.unwrap(), edge_id);
        assert_eq!(connected.unwrap(), coordinator_id);

        // A CA-valid certificate is not permission to assume the Edge role.
        let (accepted, connected) = tls_exchange(
            &coordinator,
            &other,
            &[edge_id.fingerprint],
            coordinator_id.fingerprint,
            PeerProtocol::EdgeCoordinator,
            PeerProtocol::EdgeCoordinator,
        );
        assert!(accepted.unwrap_err().contains("not enrolled for Edge role"));
        assert!(
            connected.is_err(),
            "unlisted edge exchanged application bytes"
        );

        // The configured coordinator pin is required in addition to CA and
        // server-name validation. This other server has a fully valid chain.
        let (accepted, connected) = tls_exchange(
            &other,
            &edge,
            &[edge_id.fingerprint],
            coordinator_id.fingerprint,
            PeerProtocol::EdgeCoordinator,
            PeerProtocol::EdgeCoordinator,
        );
        assert!(
            connected
                .unwrap_err()
                .contains("not enrolled for Coordinator role")
        );
        assert!(
            accepted.is_err(),
            "wrong coordinator received application bytes"
        );
    }

    #[cfg(unix)]
    #[test]
    fn edge_coordinator_mutual_tls_rejects_worker_alpn_in_both_directions() {
        let root = tempfile::tempdir().unwrap();
        test_ca(root.path(), "ca");
        let coordinator = test_identity(root.path(), "ca", "coordinator", "serverAuth", "2");
        let edge = test_identity(root.path(), "ca", "edge", "clientAuth", "3");
        let coordinator_id = coordinator.local_identity().unwrap();
        let edge_id = edge.local_identity().unwrap();
        // The old worker API still negotiates and exchanges the original ATP
        // records; adding another plane must not change its default protocol.
        let (accepted, connected) = tls_exchange(
            &coordinator,
            &edge,
            &[edge_id.fingerprint],
            coordinator_id.fingerprint,
            PeerProtocol::Worker,
            PeerProtocol::Worker,
        );
        assert_eq!(accepted.unwrap(), edge_id);
        assert_eq!(connected.unwrap(), coordinator_id);
        let (accepted, connected) = tls_exchange(
            &coordinator,
            &edge,
            &[edge_id.fingerprint],
            coordinator_id.fingerprint,
            PeerProtocol::ObjectTransfer,
            PeerProtocol::ObjectTransfer,
        );
        assert_eq!(accepted.unwrap(), edge_id);
        assert_eq!(connected.unwrap(), coordinator_id);
        for (server, client) in [
            (PeerProtocol::EdgeCoordinator, PeerProtocol::Worker),
            (PeerProtocol::Worker, PeerProtocol::EdgeCoordinator),
            (PeerProtocol::ObjectTransfer, PeerProtocol::Worker),
            (PeerProtocol::Worker, PeerProtocol::ObjectTransfer),
            (PeerProtocol::ObjectTransfer, PeerProtocol::EdgeCoordinator),
            (PeerProtocol::EdgeCoordinator, PeerProtocol::ObjectTransfer),
        ] {
            let (accepted, connected) = tls_exchange(
                &coordinator,
                &edge,
                &[edge_id.fingerprint],
                coordinator_id.fingerprint,
                server,
                client,
            );
            assert!(
                accepted.is_err(),
                "server accepted {} client on {}",
                client.name(),
                server.name()
            );
            assert!(
                connected.is_err(),
                "client accepted {} server on {}",
                server.name(),
                client.name()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn edge_coordinator_mutual_tls_rejects_an_enrolled_but_untrusted_certificate() {
        let root = tempfile::tempdir().unwrap();
        test_ca(root.path(), "ca");
        test_ca(root.path(), "untrusted-ca");
        let coordinator = test_identity(root.path(), "ca", "coordinator", "serverAuth", "2");
        let mut edge = test_identity(root.path(), "untrusted-ca", "edge", "clientAuth", "3");
        // The client trusts the server correctly, but its own presented
        // certificate was issued by a CA the server has never configured.
        edge.ca = coordinator.ca.clone();
        let (accepted, connected) = tls_exchange(
            &coordinator,
            &edge,
            &[edge.local_identity().unwrap().fingerprint],
            coordinator.local_identity().unwrap().fingerprint,
            PeerProtocol::EdgeCoordinator,
            PeerProtocol::EdgeCoordinator,
        );
        assert!(
            accepted.is_err(),
            "pin enrollment bypassed certificate validation"
        );
        assert!(
            connected.is_err(),
            "untrusted certificate exchanged application bytes"
        );
    }

    #[test]
    fn edge_coordinator_empty_or_zero_enrollment_never_connects() {
        assert!(validate_enrollment(&[], TrustScope::Edge).is_err());
        assert!(validate_enrollment(&[[1; 32], [0; 32]], TrustScope::Edge).is_err());
        let files = TlsFiles {
            ca: PathBuf::from("/nonexistent-rabs-ca"),
            certificate: PathBuf::from("/nonexistent-rabs-certificate"),
            private_key: PathBuf::from("/nonexistent-rabs-key"),
        };
        let mut connect = pin!(connect_coordinator_peer(
            "invalid-address",
            "",
            &files,
            [0; 32]
        ));
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(
            connect.as_mut().poll(&mut context),
            Poll::Ready(Err(error)) if error.contains("Coordinator enrollment requires nonzero SPKI pins")
        ));
    }

    static VIRTUAL_CLOCK_NANOS: AtomicU64 = AtomicU64::new(1_000_000_000);

    fn virtual_clock_now() -> asupersync::types::Time {
        asupersync::types::Time::from_nanos(VIRTUAL_CLOCK_NANOS.load(Ordering::SeqCst))
    }

    struct Wire {
        input: VecDeque<u8>,
        output: Vec<u8>,
        eof: bool,
        blocked: bool,
        quantum: usize,
    }

    impl Default for Wire {
        fn default() -> Self {
            Self {
                input: VecDeque::new(),
                output: Vec::new(),
                eof: false,
                blocked: false,
                quantum: 3,
            }
        }
    }

    impl AsyncRead for Wire {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.input.is_empty() {
                return if this.eof {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                };
            }
            for _ in 0..this.quantum.min(buf.remaining()).min(this.input.len()) {
                buf.put_slice(&[this.input.pop_front().unwrap()]);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Wire {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.blocked {
                return Poll::Pending;
            }
            let count = this.quantum.min(bytes.len());
            this.output.extend_from_slice(&bytes[..count]);
            Poll::Ready(Ok(count))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.blocked {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    fn encoded(payload: &[u8], kind: FrameType) -> Vec<u8> {
        let mut bytes = BytesMut::new();
        AtpFrameCodec::new()
            .encode(
                Frame::new(ProtocolVersion::CURRENT, kind, payload.to_vec()).unwrap(),
                &mut bytes,
            )
            .unwrap();
        bytes.to_vec()
    }

    fn read_once(stream: &mut JsonAtpStream<Wire>) -> Poll<io::Result<Vec<u8>>> {
        let mut bytes = [0u8; 128];
        let mut destination = ReadBuf::new(&mut bytes);
        let mut cx = Context::from_waker(Waker::noop());
        Pin::new(stream)
            .poll_read(&mut cx, &mut destination)
            .map(|result| result.map(|()| destination.filled().to_vec()))
    }

    #[test]
    fn fragmented_native_frames_return_exact_driver_records() {
        let mut stream = JsonAtpStream::new(Wire::default());
        stream
            .io
            .input
            .extend(encoded(br#"{"kind":"ping"}"#, FrameType::Control));
        stream.io.input.extend(encoded(
            br#"{"kind":"cancel","request_id":7}"#,
            FrameType::Control,
        ));
        assert!(
            matches!(read_once(&mut stream), Poll::Ready(Ok(bytes)) if bytes == b"{\"kind\":\"ping\"}\n")
        );
        assert!(
            matches!(read_once(&mut stream), Poll::Ready(Ok(bytes)) if bytes == b"{\"kind\":\"cancel\",\"request_id\":7}\n")
        );
        stream.io.eof = true;
        assert!(matches!(read_once(&mut stream), Poll::Ready(Ok(bytes)) if bytes.is_empty()));
    }

    #[test]
    fn cancelled_partial_read_resumes_the_same_atp_frame() {
        let wire = encoded(br#"{"kind":"ping"}"#, FrameType::Control);
        let mut stream = JsonAtpStream::new(Wire::default());
        stream.io.input.extend(&wire[..6]);
        assert!(read_once(&mut stream).is_pending());
        // Simulates the read future losing a race to execution completion.
        // Its next poll is a different call; the connection owns the prefix.
        stream.io.input.extend(&wire[6..]);
        assert!(
            matches!(read_once(&mut stream), Poll::Ready(Ok(bytes)) if bytes == b"{\"kind\":\"ping\"}\n")
        );
    }

    #[test]
    fn truncated_header_and_payload_fail_instead_of_clean_eof() {
        let wire = encoded(br#"{"kind":"ping"}"#, FrameType::Control);
        for length in 1..wire.len() {
            let mut stream = JsonAtpStream::new(Wire::default());
            stream.io.input.extend(&wire[..length]);
            stream.io.eof = true;
            assert!(
                matches!(read_once(&mut stream), Poll::Ready(Err(_))),
                "prefix {length}"
            );
            assert!(
                matches!(read_once(&mut stream), Poll::Ready(Err(_))),
                "poison {length}"
            );
        }
    }

    #[test]
    fn unsupported_or_record_injection_frames_poison_the_connection() {
        for (payload, kind) in [
            (&b"{}"[..], FrameType::Capabilities),
            (&b"{}\n{}"[..], FrameType::Control),
            (&b"{}"[..], FrameType::ObjectData),
            (&b"RABSBIN\x01"[..], FrameType::ObjectData),
        ] {
            let mut stream = JsonAtpStream::new(Wire::default());
            stream.io.input.extend(encoded(payload, kind));
            assert!(matches!(read_once(&mut stream), Poll::Ready(Err(_))));
            // No later valid control record may revive a malformed session.
            stream
                .io
                .input
                .extend(encoded(br#"{"kind":"ping"}"#, FrameType::Control));
            assert!(matches!(read_once(&mut stream), Poll::Ready(Err(_))));
        }
    }

    #[test]
    fn partial_write_is_sent_once_and_flushed_before_waiting_for_reply() {
        let mut stream = JsonAtpStream::new(Wire::default());
        let mut cx = Context::from_waker(Waker::noop());
        let first = b"{\"kind\":";
        assert!(
            matches!(Pin::new(&mut stream).poll_write(&mut cx, first), Poll::Ready(Ok(n)) if n == first.len())
        );
        assert!(stream.io.output.is_empty());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"\"ping\"}\n"),
            Poll::Ready(Ok(8))
        ));
        stream.io.blocked = true;
        assert!(read_once(&mut stream).is_pending());
        assert!(stream.io.output.is_empty());
        stream.io.blocked = false;
        assert!(read_once(&mut stream).is_pending());
        let mut wire = BytesMut::new();
        wire.extend_from_slice(&stream.io.output);
        let frame = AtpFrameCodec::new().decode(&mut wire).unwrap().unwrap();
        assert_eq!(frame.frame_type(), FrameType::Control);
        assert_eq!(frame.payload, br#"{"kind":"ping"}"#);
        assert!(wire.is_empty());
        let sent = stream.io.output.len();
        assert!(read_once(&mut stream).is_pending());
        assert_eq!(stream.io.output.len(), sent);
    }

    #[test]
    fn incoming_control_is_read_while_bulk_write_or_flush_is_blocked() {
        let record = format!(
            "{{\"kind\":\"artifact-chunk\",\"data_hex\":\"{}\"}}",
            "ab".repeat(64 * 1024)
        );
        let line = format!("{record}\n");
        for partially_sent in [true, false] {
            let mut stream = JsonAtpStream::new(Wire::default());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                Pin::new(&mut stream).poll_write(&mut cx, line.as_bytes()),
                Poll::Ready(Ok(count)) if count == line.len()
            ));
            let until = stream.write_deadline.as_ref().unwrap().until;
            if partially_sent {
                assert!(stream.drain_output(&mut cx).is_pending());
                assert!(stream.output_offset > 0);
                assert!(stream.output_offset < stream.output.len());
            } else {
                while stream.drain_output(&mut cx).is_pending() {}
                assert!(stream.output.is_empty());
            }
            let sent_prefix = stream.io.output.clone();
            stream.io.blocked = true;
            stream.io.input.extend(encoded(
                br#"{"kind":"cancel","request_id":7}"#,
                FrameType::Control,
            ));
            assert!(matches!(
                read_once(&mut stream),
                Poll::Ready(Ok(bytes)) if bytes.as_slice() == b"{\"kind\":\"cancel\",\"request_id\":7}\n"
            ));
            assert_eq!(stream.io.output, sent_prefix);
            assert_eq!(stream.write_deadline.as_ref().unwrap().until, until);

            stream.io.blocked = false;
            for _ in 0..2048 {
                match Pin::new(&mut stream).poll_flush(&mut cx) {
                    Poll::Ready(result) => {
                        result.unwrap();
                        break;
                    }
                    Poll::Pending => {}
                }
            }
            assert!(stream.output.is_empty());
            assert!(stream.write_deadline.is_none());
            let mut wire = BytesMut::new();
            wire.extend_from_slice(&stream.io.output);
            let frame = AtpFrameCodec::new().decode(&mut wire).unwrap().unwrap();
            assert_eq!(frame.frame_type(), FrameType::ObjectData);
            assert_eq!(
                bulk::decode_record(&frame.payload).unwrap(),
                record.as_bytes()
            );
            assert!(wire.is_empty(), "a partial frame must never be replayed");
            let sent = stream.io.output.len();
            assert!(matches!(
                Pin::new(&mut stream).poll_flush(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(stream.io.output.len(), sent);
        }
    }

    #[test]
    fn incoming_controls_cannot_renew_a_blocked_write_deadline() {
        let mut stream = JsonAtpStream::new(Wire::default());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"{}\n"),
            Poll::Ready(Ok(3))
        ));
        let until = stream.write_deadline.as_ref().unwrap().until;
        stream.io.blocked = true;
        for _ in 0..3 {
            stream
                .io
                .input
                .extend(encoded(br#"{"kind":"ping"}"#, FrameType::Control));
            assert!(matches!(read_once(&mut stream), Poll::Ready(Ok(_))));
            assert_eq!(stream.write_deadline.as_ref().unwrap().until, until);
        }
        stream.write_deadline.as_mut().unwrap().until =
            TransportInstant(runtime_transport_now().as_nanos());
        stream
            .io
            .input
            .extend(encoded(br#"{"kind":"cancel"}"#, FrameType::Control));
        assert!(matches!(read_once(&mut stream), Poll::Ready(Err(error))
            if error.kind() == io::ErrorKind::TimedOut));
        assert!(stream.failed);
        assert!(stream.io.output.is_empty());
    }

    #[test]
    fn oversize_outgoing_record_and_partial_shutdown_refuse() {
        let mut stream = JsonAtpStream::new(Wire::default());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &vec![b'a'; MAX_JSON_RECORD + 1]),
            Poll::Ready(Err(_))
        ));
        let mut stream = JsonAtpStream::new(Wire::default());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"{"),
            Poll::Ready(Ok(1))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
    }

    #[test]
    fn plaintext_fixture_cannot_be_selected_by_hostname_or_remote_address() {
        assert!(is_loopback_fixture("127.0.0.1:1234"));
        assert!(is_loopback_fixture("[::1]:1234"));
        for address in [
            "localhost:1234",
            "worker:1234",
            "10.0.0.2:1234",
            "0.0.0.0:1234",
            "[::]:1234",
        ] {
            assert!(!is_loopback_fixture(address), "{address}");
        }
    }

    #[test]
    fn trickled_frame_and_replaced_read_future_cannot_renew_deadline() {
        let bytes = encoded(br#"{"kind":"ping"}"#, FrameType::Control);
        let mut stream = JsonAtpStream::new(Wire::default());
        stream.io.input.extend(&bytes[..1]);
        assert!(read_once(&mut stream).is_pending());
        let until = stream.read_deadline.as_ref().unwrap().until;
        for byte in &bytes[1..6] {
            stream.io.input.push_back(*byte);
            assert!(read_once(&mut stream).is_pending());
            assert_eq!(stream.read_deadline.as_ref().unwrap().until, until);
        }
        stream.read_deadline.as_mut().unwrap().until =
            TransportInstant(runtime_transport_now().as_nanos());
        stream.io.input.extend(&bytes[6..]);
        assert!(matches!(read_once(&mut stream), Poll::Ready(Err(error))
            if error.kind() == io::ErrorKind::TimedOut));
        assert!(stream.failed);
        assert!(matches!(read_once(&mut stream), Poll::Ready(Err(_))));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"{}\n"),
            Poll::Ready(Err(_))
        ));
        assert!(stream.io.output.is_empty());
    }

    #[test]
    fn write_prefix_and_stalled_flush_share_one_terminal_deadline() {
        let mut stream = JsonAtpStream::new(Wire::default());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"{"),
            Poll::Ready(Ok(1))
        ));
        let until = stream.write_deadline.as_ref().unwrap().until;
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.write_deadline.as_ref().unwrap().until, until);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"}\n"),
            Poll::Ready(Ok(2))
        ));
        assert_eq!(stream.write_deadline.as_ref().unwrap().until, until);
        stream.io.blocked = true;
        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        stream.write_deadline.as_mut().unwrap().until =
            TransportInstant(runtime_transport_now().as_nanos());
        stream.io.blocked = false;
        assert!(
            matches!(Pin::new(&mut stream).poll_flush(&mut cx), Poll::Ready(Err(error))
            if error.kind() == io::ErrorKind::TimedOut)
        );
        assert!(
            stream.io.output.is_empty(),
            "late flush must not write expired bytes"
        );
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
    }

    #[test]
    fn healthy_idle_and_partial_record_budgets_are_distinct() {
        let mut stream = JsonAtpStream::new(Wire::default());
        assert!(read_once(&mut stream).is_pending());
        assert!(stream.read_deadline.is_none());
        let idle = stream.idle_deadline.as_ref().unwrap().until;
        let now_instant = TransportInstant(runtime_transport_now().as_nanos());
        assert!(idle.duration_since(now_instant) > Duration::from_secs(30 * 60));
        let bytes = encoded(br#"{"kind":"ping"}"#, FrameType::Control);
        stream.io.input.extend(&bytes[..6]);
        assert!(read_once(&mut stream).is_pending());
        assert!(stream.read_deadline.as_ref().unwrap().until < idle);
        stream.io.input.extend(&bytes[6..]);
        assert!(matches!(read_once(&mut stream), Poll::Ready(Ok(_))));
        assert!(stream.read_deadline.is_none());
        assert!(stream.idle_deadline.is_none());
        assert!(read_once(&mut stream).is_pending());
        stream.idle_deadline.as_mut().unwrap().until =
            TransportInstant(runtime_transport_now().as_nanos());
        assert!(matches!(read_once(&mut stream), Poll::Ready(Err(error))
            if error.kind() == io::ErrorKind::TimedOut));
    }

    #[test]
    fn native_deadlines_wake_stalled_io_without_another_peer_event() {
        use asupersync::io::{AsyncReadExt, AsyncWriteExt};
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let handle = runtime.handle();
        crate::daemon_runtime::block_on_top_level(&runtime, async move {
            handle
                .spawn(async move {
                    for writing in [false, true] {
                        let mut stream = JsonAtpStream::new(Wire::default());
                        if writing {
                            let mut cx = Context::from_waker(Waker::noop());
                            assert!(matches!(
                                Pin::new(&mut stream).poll_write(&mut cx, b"{}\n"),
                                Poll::Ready(Ok(3))
                            ));
                            stream.io.blocked = true;
                            stream.write_deadline = Some(FrameDeadline::new_with_clock(
                                Duration::from_millis(30),
                                runtime_transport_now,
                            ));
                        } else {
                            let bytes = encoded(br#"{"kind":"ping"}"#, FrameType::Control);
                            stream.io.input.push_back(bytes[0]);
                            assert!(read_once(&mut stream).is_pending());
                            stream.read_deadline = Some(FrameDeadline::new_with_clock(
                                Duration::from_millis(30),
                                runtime_transport_now,
                            ));
                        }
                        // This wire sends no more bytes and supplies no wakeups.
                        // The adapter's native timer must wake its own blocked IO;
                        // a separately expiring watchdog is a FAILURE, not a pass.
                        let operation = async {
                            if writing {
                                stream.flush().await
                            } else {
                                let mut byte = [0];
                                stream.read(&mut byte).await.map(|_| ())
                            }
                        };
                        let error = asupersync::time::timeout(
                            runtime_transport_now(),
                            Duration::from_secs(1),
                            operation,
                        )
                        .await
                        .expect("connection timer did not wake stalled IO")
                        .unwrap_err();
                        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                        assert!(stream.failed);
                    }
                })
                .await
        });
    }

    #[test]
    fn j011_lab_virtualizes_transport_time_and_no_direct_clock_reads_in_core_paths() {
        // 1. Virtualized clock test: without sleeping a single wall-clock millisecond,
        //    advancing the injected virtual clock expires partial-frame and idle deadlines
        //    at the exact nanosecond boundary.
        VIRTUAL_CLOCK_NANOS.store(1_000_000_000, Ordering::SeqCst);
        let mut stream = JsonAtpStream::with_clock(Wire::default(), virtual_clock_now);
        let bytes = encoded(br#"{"kind":"ping"}"#, FrameType::Control);
        stream.io.input.extend(&bytes[..4]);
        assert!(read_once(&mut stream).is_pending());

        // A native wake is not authority to expire an injected clock. Keep
        // the original absolute boundary even when its wake has already fired.
        stream.read_deadline.as_mut().unwrap().wake = Some(Box::pin(std::future::ready(())));

        // Advance virtual time to 1ns before FRAME_IO_TIMEOUT (10s): still live!
        VIRTUAL_CLOCK_NANOS.store(
            1_000_000_000 + u64::try_from(FRAME_IO_TIMEOUT.as_nanos()).unwrap() - 1,
            Ordering::SeqCst,
        );
        assert!(read_once(&mut stream).is_pending());
        assert!(!stream.failed);
        assert!(read_once(&mut stream).is_pending());

        // Advance virtual time by 1ns to cross FRAME_IO_TIMEOUT: expires deterministically!
        VIRTUAL_CLOCK_NANOS.fetch_add(1, Ordering::SeqCst);
        assert!(
            matches!(read_once(&mut stream), Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::TimedOut)
        );
        assert!(stream.failed);

        // A clock crossing the boundary while its wake is polled must refuse
        // in this same IO poll, before any further stream work can proceed.
        VIRTUAL_CLOCK_NANOS.store(1_000_000_000, Ordering::SeqCst);
        let mut raced = JsonAtpStream::with_clock(Wire::default(), virtual_clock_now);
        raced.io.input.extend(&bytes[..4]);
        assert!(read_once(&mut raced).is_pending());
        let until = raced.read_deadline.as_ref().unwrap().until.as_nanos();
        raced.read_deadline.as_mut().unwrap().wake = Some(Box::pin(poll_fn(move |_| {
            VIRTUAL_CLOCK_NANOS.store(until, Ordering::SeqCst);
            Poll::Ready(())
        })));
        assert!(
            matches!(read_once(&mut raced), Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::TimedOut)
        );
        assert!(raced.failed);

        // 2. Lint gate (J011 acceptance): verify no direct `Instant::now(` or `SystemTime::now(`
        //    clock reads appear in the production (non-`#[cfg(test)]`) code of transport modules.
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        for rel_path in [
            "rabs-asupersync/src/worker_transport.rs",
            "rabs-protocol/src/object_transfer.rs",
            "rabs-protocol/src/wire_time.rs",
            "rabs-protocol/src/reconnect.rs",
        ] {
            let source =
                std::fs::read_to_string(workspace.join(rel_path)).expect("read transport source");
            let prod_source = source.split("#[cfg(test)]").next().unwrap_or(&source);
            for forbidden in ["Instant::now(", "SystemTime::now("] {
                assert!(
                    !prod_source.contains(forbidden),
                    "J011 lint failure: direct clock read `{forbidden}` found in production path of {rel_path}"
                );
            }
        }
    }

    fn bulk_chunk_record(seq: u64, payload_bytes: usize) -> Vec<u8> {
        let mut hex = String::with_capacity(payload_bytes * 2);
        let fill = format!("{:02x}", (seq & 0xff) as u8);
        for _ in 0..payload_bytes {
            hex.push_str(&fill);
        }
        format!(r#"{{"kind":"source-chunk","data_hex":"{hex}","request_id":7,"offset":{seq}}}"#)
            .into_bytes()
    }

    #[test]
    fn prioritized_control_frame_preempts_saturated_bulk_object_data_over_wire() {
        let sample = bulk_chunk_record(0, 512);
        let (sample_lane, sample_wire) = encode_wire_record(&sample).unwrap();
        assert_eq!(sample_lane, Lane::Bulk);
        let frame_bytes = sample_wire.len() as u64;
        // Budget admits exactly 4 bulk frames while reserving room for control.
        let control_reserve = 512_u64;
        let max_bytes = frame_bytes * 4 + control_reserve;
        let mut stream = JsonAtpStream::new(Wire {
            quantum: 16,
            ..Wire::default()
        })
        .with_queue_limits(
            PeerQueueLimits {
                max_bytes,
                max_messages: 32,
            },
            control_reserve,
        );

        for seq in 0..4_u64 {
            assert_eq!(
                stream.enqueue_record(&bulk_chunk_record(seq, 512)).unwrap(),
                Lane::Bulk
            );
        }
        // Fifth bulk chunk must fail closed without touching the control reserve.
        match stream.enqueue_record(&bulk_chunk_record(4, 512)) {
            Err(OutboundEnqueueError::Backpressure(receipt)) => {
                assert_eq!(receipt.limit, "bulk_budget_excludes_control_reserve");
            }
            other => panic!("expected bulk backpressure refusal, got {other:?}"),
        }

        // Start transmitting chunk 0 partially (16-byte quantum, then blocked).
        let mut cx = Context::from_waker(Waker::noop());
        stream.io.blocked = false;
        assert!(stream.poll_flush_prioritized(&mut cx).is_pending());
        stream.io.blocked = true;
        assert!(stream.output_offset > 0 && stream.output_offset < stream.output.len());

        // Control frames still admit into the untouchable reserve during full bulk saturation.
        let cancel = br#"{"kind":"cancel","request_id":7}"#;
        let renew = br#"{"kind":"lease-renew","request_id":7}"#;
        assert_eq!(stream.enqueue_record(cancel).unwrap(), Lane::Control);
        stream.enqueue_control_record(renew).unwrap();

        // Unblock and drain everything to the wire.
        stream.io.blocked = false;
        stream.io.quantum = 65_536;
        for _ in 0..16 {
            if matches!(stream.poll_flush_prioritized(&mut cx), Poll::Ready(Ok(()))) {
                break;
            }
        }
        assert_eq!(stream.pending_outbound_frames(), 0);
        assert_eq!(stream.outbound_bulk_in_use(), 0);

        // Decode raw ATP wire frames and verify bounded 1-frame head-of-line hop:
        // only the already-started chunk 0 precedes cancel + lease-renew!
        let mut codec = AtpFrameCodec::with_max_frame_size(MAX_WIRE_FRAME as u64);
        let mut wire_bytes = BytesMut::from(stream.io.output.as_slice());
        let mut decoded = Vec::new();
        while let Some(frame) = codec.decode(&mut wire_bytes).unwrap() {
            let kind = frame.frame_type();
            let record = match kind {
                FrameType::Control => frame.payload,
                FrameType::ObjectData => bulk::decode_record(&frame.payload).unwrap(),
                other => panic!("unexpected frame type {other:?}"),
            };
            decoded.push((kind, record));
        }
        assert!(wire_bytes.is_empty());
        assert_eq!(decoded.len(), 6);
        assert_eq!(
            decoded[0],
            (FrameType::ObjectData, bulk_chunk_record(0, 512))
        );
        assert_eq!(decoded[1], (FrameType::Control, cancel.to_vec()));
        assert_eq!(decoded[2], (FrameType::Control, renew.to_vec()));
        assert_eq!(
            decoded[3],
            (FrameType::ObjectData, bulk_chunk_record(1, 512))
        );
        assert_eq!(
            decoded[4],
            (FrameType::ObjectData, bulk_chunk_record(2, 512))
        );
        assert_eq!(
            decoded[5],
            (FrameType::ObjectData, bulk_chunk_record(3, 512))
        );

        // Drained bulk budget admits new bulk frames cleanly.
        assert_eq!(
            stream.enqueue_record(&bulk_chunk_record(9, 512)).unwrap(),
            Lane::Bulk
        );
    }

    #[test]
    fn tiny_bulk_flood_never_starves_control_on_atp_stream() {
        let mut stream = JsonAtpStream::new(Wire::default()).with_queue_limits(
            PeerQueueLimits {
                max_bytes: 1024 * 1024,
                max_messages: 8,
            },
            64 * 1024,
        );
        // 8 messages with 25% (2) reserved for control => at most 6 bulk frames.
        for seq in 0..6_u64 {
            stream
                .enqueue_bulk_record(&bulk_chunk_record(seq, 64))
                .expect("within bulk message budget");
        }
        match stream.enqueue_bulk_record(&bulk_chunk_record(6, 64)) {
            Err(OutboundEnqueueError::Backpressure(receipt)) => {
                assert_eq!(receipt.limit, "bulk_messages_exclude_control_reserve");
            }
            other => panic!("expected bulk message-reserve refusal, got {other:?}"),
        }
        // Control still admits and preempts every queued bulk frame.
        stream
            .enqueue_control_record(br#"{"kind":"cancel","request_id":9}"#)
            .expect("control message slot must stay available");
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..16 {
            if matches!(stream.poll_flush_prioritized(&mut cx), Poll::Ready(Ok(()))) {
                break;
            }
        }
        let mut codec = AtpFrameCodec::with_max_frame_size(MAX_WIRE_FRAME as u64);
        let mut wire_bytes = BytesMut::from(stream.io.output.as_slice());
        let first = codec.decode(&mut wire_bytes).unwrap().unwrap();
        assert_eq!(first.frame_type(), FrameType::Control);
        assert_eq!(first.payload, br#"{"kind":"cancel","request_id":9}"#);
    }

    #[test]
    fn enqueue_control_record_always_emits_control_frame_and_drain_releases_on_32nd_iteration() {
        let mut stream = JsonAtpStream::new(Wire {
            quantum: usize::MAX,
            ..Wire::default()
        });
        let bulk_shaped = bulk_chunk_record(7, 32);
        stream
            .enqueue_control_record(&bulk_shaped)
            .expect("explicit control enqueue succeeds");
        assert_eq!(stream.outbound_bulk_in_use(), 0);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            stream.poll_flush_prioritized(&mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut codec = AtpFrameCodec::with_max_frame_size(MAX_WIRE_FRAME as u64);
        let mut wire_bytes = BytesMut::from(stream.io.output.as_slice());
        let frame = codec.decode(&mut wire_bytes).unwrap().unwrap();
        assert_eq!(
            frame.frame_type(),
            FrameType::Control,
            "enqueue_control_record must never downgrade to ObjectData"
        );
        assert_eq!(frame.payload, bulk_shaped);

        // Exactly 32 bulk frames written in one 32-iteration poll_flush_prioritized:
        // bulk_in_use must drop to 0 immediately on that exact poll.
        let mut batch = JsonAtpStream::new(Wire {
            quantum: usize::MAX,
            ..Wire::default()
        });
        for seq in 0..32_u64 {
            batch
                .enqueue_bulk_record(&bulk_chunk_record(seq, 32))
                .expect("bulk frame admitted");
        }
        assert!(batch.outbound_bulk_in_use() > 0);
        assert!(matches!(
            batch.poll_flush_prioritized(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(batch.pending_outbound_frames(), 0);
        assert_eq!(
            batch.outbound_bulk_in_use(),
            0,
            "32nd-iteration completion must immediately release in-flight bulk accounting"
        );
    }

    #[test]
    fn zero_rtt_policy_blocks_state_changing_operations_before_full_handshake() {
        let mut early = JsonAtpStream::new_early_data(Wire::default());
        assert!(!early.is_handshake_complete());
        for (class, op) in [
            (
                MessageClass::ActionSubmission,
                "rabs.worker.execute_action.v1",
            ),
            (MessageClass::LeaseChange, "rabs.worker.renew_lease.v1"),
            (MessageClass::Cancellation, "rabs.worker.cancel_attempt.v1"),
            (MessageClass::Publication, "rabs.coord.publish_result.v1"),
            (MessageClass::ReadOnlyQuery, "rabs.worker.unreviewed.v1"),
        ] {
            let err = early
                .check_operation_admission(class, op)
                .expect_err("early data must refuse state-changing or unreviewed operation");
            assert_eq!(err.class, class);
            assert_eq!(err.operation, op);
        }
        // Only reviewed read-only allowlist operations pass before 1-RTT completion.
        early
            .check_operation_admission(MessageClass::ReadOnlyQuery, "rabs.worker.probe.v1")
            .unwrap();
        early
            .check_operation_admission(MessageClass::ReadOnlyQuery, "rabs.worker.query_attempt.v1")
            .unwrap();

        // After 1-RTT completion, every authenticated operation is admitted.
        early.mark_handshake_complete();
        assert!(early.is_handshake_complete());
        early
            .check_operation_admission(
                MessageClass::ActionSubmission,
                "rabs.worker.execute_action.v1",
            )
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn live_mtls_loopback_control_preempts_bulk_saturation() {
        use asupersync::io::{AsyncReadExt, AsyncWriteExt};
        use asupersync::runtime::RuntimeBuilder;

        let root = tempfile::tempdir().unwrap();
        test_ca(root.path(), "ca");
        let server_files =
            test_identity(root.path(), "ca", "server", "serverAuth,clientAuth", "10");
        let client_files =
            test_identity(root.path(), "ca", "client", "serverAuth,clientAuth", "11");
        let bulk_count = 16_u64;
        let chunk_bytes = 16 * 1024;
        let cancel = br#"{"kind":"cancel","request_id":42}"#.to_vec();
        let renew = br#"{"kind":"lease-renew","request_id":42}"#.to_vec();

        std::thread::scope(|scope| {
            let (addr_tx, addr_rx) = std::sync::mpsc::sync_channel(1);
            let server_cancel = cancel.clone();
            let server_renew = renew.clone();
            let server_handle = scope.spawn(move || {
                let runtime = RuntimeBuilder::current_thread().build().unwrap();
                crate::daemon_runtime::block_on_top_level(&runtime, async {
                    asupersync::time::timeout(
                        runtime_transport_now(),
                        Duration::from_secs(15),
                        async {
                            let acceptor = server_files.acceptor().unwrap();
                            let listener = asupersync::net::TcpListener::bind("127.0.0.1:0")
                                .await
                                .unwrap();
                            addr_tx
                                .send(listener.local_addr().unwrap().to_string())
                                .unwrap();
                            let (socket, _) = listener.accept().await.unwrap();
                            let mut peer = accept_peer(&acceptor, socket).await.unwrap();
                            assert!(peer.stream.is_handshake_complete());

                            let mut received = Vec::new();
                            let mut buf = Vec::new();
                            let mut scratch = [0_u8; 4096];
                            while received.len() < (bulk_count as usize) + 2 {
                                let n = peer.stream.read(&mut scratch).await.unwrap();
                                assert!(n > 0, "unexpected EOF after {} records", received.len());
                                buf.extend_from_slice(&scratch[..n]);
                                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                                    let line: Vec<u8> = buf.drain(..=pos).collect();
                                    received.push(line[..line.len() - 1].to_vec());
                                }
                            }
                            // Both control frames MUST arrive FIRST, ahead of all 16 bulk chunks!
                            assert_eq!(received[0], server_cancel);
                            assert_eq!(received[1], server_renew);
                            for seq in 0..bulk_count {
                                assert_eq!(
                                    received[(seq as usize) + 2],
                                    bulk_chunk_record(seq, chunk_bytes)
                                );
                            }
                            // Send an explicit ack so the client keeps the TLS
                            // socket open until every frame has been read.
                            peer.stream
                                .write_all(b"{\"kind\":\"ack\"}\n")
                                .await
                                .unwrap();
                            peer.stream.flush().await.unwrap();
                        },
                    )
                    .await
                    .expect("mTLS saturation server exceeded deadline");
                });
            });

            let address = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            crate::daemon_runtime::block_on_top_level(&runtime, async {
                asupersync::time::timeout(
                    runtime_transport_now(),
                    Duration::from_secs(15),
                    async {
                        let mut peer = connect_peer(&address, "localhost", &client_files)
                            .await
                            .unwrap();
                        assert!(peer.stream.is_handshake_complete());
                        peer.stream
                            .check_operation_admission(
                                MessageClass::ActionSubmission,
                                "rabs.worker.execute_action.v1",
                            )
                            .unwrap();
                        for seq in 0..bulk_count {
                            assert_eq!(
                                peer.stream
                                    .enqueue_record(&bulk_chunk_record(seq, chunk_bytes))
                                    .unwrap(),
                                Lane::Bulk
                            );
                        }
                        assert_eq!(peer.stream.enqueue_record(&cancel).unwrap(), Lane::Control);
                        assert_eq!(peer.stream.enqueue_record(&renew).unwrap(), Lane::Control);
                        peer.stream.flush().await.unwrap();
                        assert_eq!(peer.stream.pending_outbound_frames(), 0);
                        assert_eq!(peer.stream.outbound_bulk_in_use(), 0);
                        let mut ack = [0_u8; 15];
                        peer.stream.read_exact(&mut ack).await.unwrap();
                        assert_eq!(&ack, b"{\"kind\":\"ack\"}\n");
                    },
                )
                .await
                .expect("mTLS saturation client exceeded deadline");
            });
            server_handle.join().unwrap();
        });
    }

    #[test]
    fn ci_signature_sign_and_verify_enforces_exact_key_algorithm_and_payload() {
        use rabs_protocol::serving::CiSignatureAlgorithm;

        // RFC 8032 §7.1 Test Vector 1 (Ed25519 seed = 0x9d61b19d..., PKCS#8 v1 wrapped).
        let ed25519_pkcs8: [u8; 48] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20, 0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4,
            0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b,
            0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
        ];
        let payload = b"rabs.ci-canonical-claim.v1:commit-abc";
        let (public_key, signature) =
            sign_ci_claim(&ed25519_pkcs8, CiSignatureAlgorithm::Ed25519V1, payload)
                .expect("Ed25519 signing succeeds");
        assert_eq!(public_key.len(), 32);
        assert_eq!(signature.len(), 64);
        assert!(verify_ci_signature(
            CiSignatureAlgorithm::Ed25519V1,
            &public_key,
            payload,
            &signature,
        ));
        // Tampered payload, wrong algorithm, and wrong key must fail closed.
        assert!(!verify_ci_signature(
            CiSignatureAlgorithm::Ed25519V1,
            &public_key,
            b"tampered",
            &signature,
        ));
        assert!(!verify_ci_signature(
            CiSignatureAlgorithm::EcdsaP256Sha256V1,
            &public_key,
            payload,
            &signature,
        ));
        let mut wrong_key = public_key;
        wrong_key[0] ^= 0xFF;
        assert!(!verify_ci_signature(
            CiSignatureAlgorithm::Ed25519V1,
            &wrong_key,
            payload,
            &signature,
        ));
    }

    #[test]
    fn object_mux_control_preempts_saturated_bulk_and_classifies_zero_rtt_records() {
        use rabs_protocol::sequence_domains::SequenceDomain;

        // 1. Verify worker record kind classification against J022 0-RTT policy.
        let early = JsonAtpStream::new_early_data(Wire::default());
        assert!(early.check_record_zero_rtt_admission("ping").is_ok());
        assert!(
            early
                .check_record_zero_rtt_admission("request-status")
                .is_ok()
        );
        for state_changing in [
            "canonical-exec",
            "source-begin",
            "cancel",
            "execution-lease-renew",
            "output-ack",
            "artifact-ack",
            "unknown-op",
        ] {
            assert!(
                early
                    .check_record_zero_rtt_admission(state_changing)
                    .is_err(),
                "{state_changing} must be refused in 0-RTT"
            );
        }

        // 2. Verify AtpObjectMux control reserve admits and preempts saturated bulk.
        let limits = PeerQueueLimits {
            max_bytes: 2 * 1024,
            max_messages: 16,
        };
        let mut sender = AtpObjectMux::new(Wire::default()).with_queue_limits(limits, 512);
        let chunk = AtpObjectChunk {
            transfer_id: 7,
            chunk_index: 1,
            offset: 0,
            chunk_digest: [0xAB; 32],
            data: vec![0x55; 400],
        };
        let mut bulk_enqueued = 0;
        loop {
            match sender.enqueue_object_chunk(&chunk) {
                Ok(()) => bulk_enqueued += 1,
                Err(OutboundEnqueueError::Backpressure(_)) => break,
                Err(OutboundEnqueueError::Invalid(e)) => panic!("unexpected invalid: {e}"),
            }
        }
        assert!(
            bulk_enqueued >= 2,
            "bulk lane should accept multiple chunks"
        );
        // Control MUST still admit into the untouchable 512-byte reserve!
        sender
            .enqueue_control(
                SequenceDomain::AuthorityControl,
                1,
                b"{\"kind\":\"cancel\"}",
            )
            .expect("control must enter untouchable reserve under bulk saturation");

        // Drain all frames and verify Control was emitted FIRST on the wire!
        let mut drained = Vec::new();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
            match sender.poll_drain_outbound(&mut cx, usize::MAX) {
                Poll::Ready(Ok(_)) if sender.pending_outbound_frames() == 0 => break,
                Poll::Ready(Ok(_)) | Poll::Pending => {}
                Poll::Ready(Err(e)) => panic!("drain failed: {e}"),
            }
        }
        drained.extend_from_slice(&sender.inner().output);
        assert!(sender.stats().control_preempted_bulk >= 1);

        // Decode frames from wire bytes and assert frame #0 is Control!
        let mut codec = AtpFrameCodec::with_max_frame_size(MAX_WIRE_FRAME as u64);
        let mut buf = BytesMut::from(drained.as_slice());
        let first = codec.decode(&mut buf).unwrap().expect("first wire frame");
        assert_eq!(first.frame_type(), FrameType::Control);
        let second = codec.decode(&mut buf).unwrap().expect("second wire frame");
        assert_eq!(second.frame_type(), FrameType::ObjectData);
    }

    #[test]
    fn object_mux_holds_out_of_order_controls_for_strict_causal_delivery_and_deduplicates_buffered()
    {
        use rabs_protocol::sequence_domains::{ReceiveOutcome, SequenceDomain};

        let mut sender = AtpObjectMux::new(Wire::default());
        // Enqueue out-of-order: seq=3, duplicate seq=3, seq=2, then gap-closing seq=1.
        sender
            .enqueue_control(SequenceDomain::AuthorityControl, 3, b"third")
            .unwrap();
        sender
            .enqueue_control(SequenceDomain::AuthorityControl, 3, b"third-dup")
            .unwrap();
        sender
            .enqueue_control(SequenceDomain::AuthorityControl, 2, b"second")
            .unwrap();
        sender
            .enqueue_control(SequenceDomain::AuthorityControl, 1, b"first")
            .unwrap();
        // Also enqueue a buffered-ahead frame (seq=5) with gap at seq=4 for resume_domain check.
        sender
            .enqueue_control(SequenceDomain::AuthorityControl, 5, b"fifth-gapped")
            .unwrap();

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
            match sender.poll_drain_outbound(&mut cx, usize::MAX) {
                Poll::Ready(Ok(_)) if sender.pending_outbound_frames() == 0 => break,
                Poll::Ready(Ok(_)) | Poll::Pending => {}
                Poll::Ready(Err(e)) => panic!("drain failed: {e}"),
            }
        }

        let mut receiver = AtpObjectMux::new(Wire {
            input: VecDeque::from(sender.inner().output.clone()),
            eof: true,
            quantum: 4096,
            ..Wire::default()
        });
        let mut delivered = Vec::new();
        loop {
            match receiver.poll_pump_once(&mut cx, 0) {
                Poll::Ready(Ok(AtpMuxEvent::Inbound(AtpMuxFrame::Control(msg)))) => {
                    assert_eq!(msg.receive_outcome, ReceiveOutcome::Deliver);
                    delivered.push((msg.seq, msg.payload));
                }
                Poll::Ready(Ok(AtpMuxEvent::Eof)) => break,
                Poll::Ready(Ok(other)) => panic!("unexpected event: {other:?}"),
                Poll::Ready(Err(e)) => panic!("recv failed: {e}"),
                Poll::Pending => panic!("in-memory wire should not pend"),
            }
        }
        assert_eq!(
            delivered,
            vec![
                (1, b"first".to_vec()),
                (2, b"second".to_vec()),
                (3, b"third".to_vec()),
            ],
            "out-of-order controls must be released strictly in causal sequence order"
        );
        assert_eq!(receiver.stats().duplicate_control_ignored, 1);
        assert_eq!(receiver.stats().control_frames_received, 3);
        assert_eq!(
            receiver.domain_high_water(SequenceDomain::AuthorityControl),
            3
        );
        // resume_domain discards buffered seq=5 and returns exact acked high-water 3.
        assert_eq!(receiver.resume_domain(SequenceDomain::AuthorityControl), 3);
    }
}
