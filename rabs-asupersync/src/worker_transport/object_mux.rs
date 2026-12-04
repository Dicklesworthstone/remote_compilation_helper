//! Multiplexed native ATP control-vs-bulk binary framing over mutual TLS
//! (bead 9.1 / M7 + M8: J013 + J022 + J023 + control-plane reserve).
//!
//! Unlike the JSON-record compatibility adapter (`JsonAtpStream`), this
//! transport carries bulk CAS object chunks as raw binary `FrameType::ObjectData`
//! frames (68-byte binary header + raw payload bytes — zero hex-in-JSON expansion)
//! alongside `FrameType::Control` frames guarded by:
//! - [`ReservedPeerQueue`] (`rabs_protocol::control_reserve`): untouchable
//!   control-plane byte and message reserve so cancellation, lease renewal, and
//!   heartbeats preempt saturated 100 MiB+ bulk transfers;
//! - [`DomainSet`] (`rabs_protocol::sequence_domains`): independent per-domain
//!   causal sequence windows with idempotent duplicate suppression;
//! - [`enforce_zero_rtt_policy`] (`rabs_protocol::zero_rtt_policy`): fail-closed
//!   1-RTT requirement for all state-changing operations.

use super::{
    DEFAULT_CONTROL_RESERVE_BYTES, DEFAULT_OUTBOUND_MAX_BYTES, DEFAULT_OUTBOUND_MAX_MESSAGES,
    FRAME_IO_TIMEOUT, FrameDeadline, IDLE_READ_TIMEOUT, MAX_WIRE_FRAME, OutboundEnqueueError,
    PeerProtocol, TlsFiles, TransportClock, ZeroRttRefusal, accept_peer_raw,
    check_task_cancellation, connect_peer_raw, encode_atp_frame, enforce_zero_rtt_policy, invalid,
    runtime_transport_now, validate_enrollment,
};
use asupersync::bytes::BytesMut;
use asupersync::codec::Decoder;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::net::TcpStream;
use asupersync::net::atp::protocol::codec::AtpFrameCodec;
use asupersync::net::atp::protocol::frames::{FrameType, ProtocolVersion};
use asupersync::tls::{TlsAcceptor, TlsStream};
use rabs_protocol::control_reserve::ReservedPeerQueue;
use rabs_protocol::identity_store::{IdentityStore, TransportIdentity, TrustScope, VerifyVerdict};
use rabs_protocol::peer_queues::{Lane, PeerQueueLimits};
use rabs_protocol::sequence_domains::{DomainSet, ReceiveOutcome, SequenceDomain};
use rabs_protocol::zero_rtt_policy::MessageClass;
use std::collections::{BTreeMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

/// Dedicated ALPN for multiplexed native binary ATP object + control sessions.
pub const OBJECT_MUX_ALPN: &[u8] = b"rabs-object-atp/1";

/// Fixed binary magic identifying an `AtpObjectMux` `FrameType::Control` payload.
const MAGIC_CONTROL: &[u8; 8] = b"RABSCTL\x01";
/// Fixed binary magic identifying an `AtpObjectMux` `FrameType::ObjectData` payload.
const MAGIC_OBJECT: &[u8; 8] = b"RABSOBJ\x01";

/// Encoded header length for [`AtpControlMessage`] (`8 + 1 + 8 + 4 = 21` bytes).
pub const CONTROL_HEADER_LEN: usize = 21;
/// Encoded header length for [`AtpObjectChunk`] (`8 + 8 + 8 + 8 + 4 + 32 = 68` bytes).
pub const OBJECT_CHUNK_HEADER_LEN: usize = 68;
/// Maximum control payload carried in one multiplexed ATP control frame.
pub const MAX_CONTROL_PAYLOAD_BYTES: usize = 256 * 1024;
/// Maximum raw binary chunk payload carried in one `FrameType::ObjectData` frame.
pub const MAX_OBJECT_CHUNK_BYTES: usize = 512 * 1024;
/// Default bounded per-domain out-of-order receive window.
pub const DEFAULT_DOMAIN_WINDOW: usize = 64;

/// A sequenced control message carried over `FrameType::Control`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtpControlMessage {
    /// Independent sequence domain (I52 / J023).
    pub domain: SequenceDomain,
    /// Monotonic per-domain sequence number (`0` for unsequenced probes, `>= 1`
    /// for replay-protected sequenced messages).
    pub seq: u64,
    /// Raw control payload bytes (typically compact JSON control envelope).
    pub payload: Vec<u8>,
    /// Receive window verdict (`Deliver` for in-order or unsequenced frames;
    /// `Buffered` for in-window out-of-order frames).
    pub receive_outcome: ReceiveOutcome,
}

/// A raw binary bulk object chunk carried over `FrameType::ObjectData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtpObjectChunk {
    /// Transfer correlation identifier scoped to the session.
    pub transfer_id: u64,
    /// 1-based chunk index (matching `rabs_protocol::object_transfer::TransferAckState`).
    pub chunk_index: u64,
    /// Byte offset inside the logical object.
    pub offset: u64,
    /// Sender-declared 32-byte chunk digest (verified by the receiver before staging).
    pub chunk_digest: [u8; 32],
    /// Raw binary chunk payload (zero hex / JSON expansion).
    pub data: Vec<u8>,
}

/// Decoded inbound frame from [`AtpObjectMux`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtpMuxFrame {
    /// High-priority control frame (`FrameType::Control`).
    Control(AtpControlMessage),
    /// Binary bulk object chunk (`FrameType::ObjectData`).
    ObjectChunk(AtpObjectChunk),
}

/// Outcome of one bidirectional [`AtpObjectMux::pump_once`] step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtpMuxEvent {
    /// An inbound frame was decoded (Control or ObjectChunk).
    Inbound(AtpMuxFrame),
    /// At least one outbound frame finished writing to the underlying stream.
    OutboundProgressed(usize),
    /// Clean peer EOF on a frame boundary.
    Eof,
}

/// Exact transport counters for control-under-bulk isolation and wire efficiency.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AtpMuxStats {
    pub control_frames_sent: u64,
    pub control_frames_received: u64,
    pub bulk_frames_sent: u64,
    pub bulk_frames_received: u64,
    pub control_wire_bytes_sent: u64,
    pub bulk_wire_bytes_sent: u64,
    pub bulk_wire_bytes_received: u64,
    pub bulk_payload_bytes_sent: u64,
    pub bulk_payload_bytes_received: u64,
    /// Number of times a queued `Control` frame was selected for transmission
    /// strictly ahead of queued `Bulk` frames.
    pub control_preempted_bulk: u64,
    /// Number of replayed/duplicate sequenced control frames silently suppressed
    /// by `DomainSet` (J023 defense in depth).
    pub duplicate_control_ignored: u64,
}

/// Authenticated mutual-TLS [`AtpObjectMux`] session with verified SPKI identity.
pub struct AuthenticatedObjectMux {
    pub mux: AtpObjectMux<TlsStream<TcpStream>>,
    pub identity: TransportIdentity,
}

fn domain_to_u8(domain: SequenceDomain) -> u8 {
    match domain {
        SequenceDomain::AuthorityControl => 0,
        SequenceDomain::ActionLifecycle => 1,
        SequenceDomain::SubscriberDelivery => 2,
        SequenceDomain::ObjectTransfer => 3,
        SequenceDomain::TelemetryBestEffort => 4,
    }
}

fn u8_to_domain(byte: u8) -> io::Result<SequenceDomain> {
    match byte {
        0 => Ok(SequenceDomain::AuthorityControl),
        1 => Ok(SequenceDomain::ActionLifecycle),
        2 => Ok(SequenceDomain::SubscriberDelivery),
        3 => Ok(SequenceDomain::ObjectTransfer),
        4 => Ok(SequenceDomain::TelemetryBestEffort),
        _ => Err(invalid("unknown ATP control sequence domain")),
    }
}

fn encode_control_payload(domain: SequenceDomain, seq: u64, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
        return Err(invalid("ATP control payload exceeds maximum bound"));
    }
    let len =
        u32::try_from(payload.len()).map_err(|_| invalid("ATP control payload length overflow"))?;
    let mut out = Vec::with_capacity(CONTROL_HEADER_LEN + payload.len());
    out.extend_from_slice(MAGIC_CONTROL);
    out.push(domain_to_u8(domain));
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_control_payload(bytes: &[u8]) -> io::Result<(SequenceDomain, u64, Vec<u8>)> {
    if bytes.len() < CONTROL_HEADER_LEN || &bytes[..MAGIC_CONTROL.len()] != MAGIC_CONTROL {
        return Err(invalid("malformed ATP multiplexed control header"));
    }
    let domain = u8_to_domain(bytes[8])?;
    let seq = u64::from_be_bytes(
        bytes[9..17]
            .try_into()
            .map_err(|_| invalid("truncated ATP control sequence"))?,
    );
    let len = usize::try_from(u32::from_be_bytes(
        bytes[17..21]
            .try_into()
            .map_err(|_| invalid("truncated ATP control length"))?,
    ))
    .map_err(|_| invalid("ATP control length exceeds address space"))?;
    if len > MAX_CONTROL_PAYLOAD_BYTES || CONTROL_HEADER_LEN + len != bytes.len() {
        return Err(invalid("ATP control payload length mismatch"));
    }
    Ok((domain, seq, bytes[CONTROL_HEADER_LEN..].to_vec()))
}

fn encode_object_chunk_payload(chunk: &AtpObjectChunk) -> io::Result<Vec<u8>> {
    if chunk.chunk_index == 0 {
        return Err(invalid("ATP object chunk_index must be >= 1"));
    }
    if chunk.data.is_empty() || chunk.data.len() > MAX_OBJECT_CHUNK_BYTES {
        return Err(invalid("ATP object chunk payload empty or exceeds bound"));
    }
    let len =
        u32::try_from(chunk.data.len()).map_err(|_| invalid("ATP object chunk length overflow"))?;
    let mut out = Vec::with_capacity(OBJECT_CHUNK_HEADER_LEN + chunk.data.len());
    out.extend_from_slice(MAGIC_OBJECT);
    out.extend_from_slice(&chunk.transfer_id.to_be_bytes());
    out.extend_from_slice(&chunk.chunk_index.to_be_bytes());
    out.extend_from_slice(&chunk.offset.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&chunk.chunk_digest);
    out.extend_from_slice(&chunk.data);
    Ok(out)
}

fn decode_object_chunk_payload(bytes: &[u8]) -> io::Result<AtpObjectChunk> {
    if bytes.len() < OBJECT_CHUNK_HEADER_LEN || &bytes[..MAGIC_OBJECT.len()] != MAGIC_OBJECT {
        return Err(invalid("malformed ATP binary object chunk header"));
    }
    let read_u64 = |at: usize| -> io::Result<u64> {
        let raw: [u8; 8] = bytes[at..at + 8]
            .try_into()
            .map_err(|_| invalid("truncated ATP object header field"))?;
        Ok(u64::from_be_bytes(raw))
    };
    let transfer_id = read_u64(8)?;
    let chunk_index = read_u64(16)?;
    if chunk_index == 0 {
        return Err(invalid("ATP object chunk_index must be >= 1"));
    }
    let offset = read_u64(24)?;
    let raw_len: [u8; 4] = bytes[32..36]
        .try_into()
        .map_err(|_| invalid("truncated ATP object chunk length"))?;
    let len = usize::try_from(u32::from_be_bytes(raw_len))
        .map_err(|_| invalid("ATP object chunk length exceeds address space"))?;
    if len == 0 || len > MAX_OBJECT_CHUNK_BYTES || OBJECT_CHUNK_HEADER_LEN + len != bytes.len() {
        return Err(invalid("ATP object chunk payload length mismatch"));
    }
    let chunk_digest: [u8; 32] = bytes[36..68]
        .try_into()
        .map_err(|_| invalid("truncated ATP object chunk digest"))?;
    Ok(AtpObjectChunk {
        transfer_id,
        chunk_index,
        offset,
        chunk_digest,
        data: bytes[OBJECT_CHUNK_HEADER_LEN..].to_vec(),
    })
}

/// Priority-framed native ATP multiplexer separating control and raw binary
/// bulk object traffic over one authenticated connection.
pub struct AtpObjectMux<S> {
    io: S,
    decoder: AtpFrameCodec,
    input: BytesMut,
    boundary_bytes: usize,
    output: Vec<u8>,
    output_offset: usize,
    outbound: ReservedPeerQueue,
    in_flight_bulk_bytes: Option<u64>,
    in_flight_is_control: bool,
    needs_flush: bool,
    control_completed_flush: bool,
    domains: DomainSet,
    buffered_controls: [BTreeMap<u64, Vec<u8>>; 5],
    ready_controls: VecDeque<AtpControlMessage>,
    next_send_seqs: [u64; 5],
    handshake_complete: bool,
    failed: bool,
    clock: TransportClock,
    read_deadline: Option<FrameDeadline>,
    idle_deadline: Option<FrameDeadline>,
    write_deadline: Option<FrameDeadline>,
    stats: AtpMuxStats,
}

impl<S> AtpObjectMux<S> {
    /// Wrap a 1-RTT authenticated stream using the active runtime clock.
    pub fn new(io: S) -> Self {
        Self::with_clock(io, runtime_transport_now)
    }

    /// Wrap an early-data (0-RTT) stream where state-changing operations are
    /// refused until [`Self::mark_handshake_complete`] is called.
    pub fn new_early_data(io: S) -> Self {
        let mut mux = Self::with_clock(io, runtime_transport_now);
        mux.handshake_complete = false;
        mux
    }

    /// Wrap a stream with an explicitly injected [`TransportClock`].
    pub fn with_clock(io: S, clock: TransportClock) -> Self {
        Self {
            io,
            decoder: AtpFrameCodec::with_max_frame_size(MAX_WIRE_FRAME as u64),
            input: BytesMut::new(),
            boundary_bytes: 0,
            output: Vec::new(),
            output_offset: 0,
            outbound: ReservedPeerQueue::new(
                PeerQueueLimits {
                    max_bytes: DEFAULT_OUTBOUND_MAX_BYTES,
                    max_messages: DEFAULT_OUTBOUND_MAX_MESSAGES,
                },
                DEFAULT_CONTROL_RESERVE_BYTES,
            ),
            in_flight_bulk_bytes: None,
            in_flight_is_control: false,
            needs_flush: false,
            control_completed_flush: false,
            domains: DomainSet::new(DEFAULT_DOMAIN_WINDOW),
            buffered_controls: std::array::from_fn(|_| BTreeMap::new()),
            ready_controls: VecDeque::new(),
            next_send_seqs: [1; 5],
            handshake_complete: true,
            failed: false,
            clock,
            read_deadline: None,
            idle_deadline: None,
            write_deadline: None,
            stats: AtpMuxStats::default(),
        }
    }

    /// Override outbound priority-queue bounds and control reserve.
    #[must_use]
    pub fn with_queue_limits(
        mut self,
        limits: PeerQueueLimits,
        control_reserve_bytes: u64,
    ) -> Self {
        self.outbound = ReservedPeerQueue::new(limits, control_reserve_bytes);
        self
    }

    /// Mark the 1-RTT authenticated handshake complete.
    pub fn mark_handshake_complete(&mut self) {
        self.handshake_complete = true;
    }

    /// Whether the 1-RTT authenticated handshake has completed.
    #[must_use]
    pub const fn is_handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    /// Enforce J022 0-RTT replay-safety policy before dispatching an operation.
    ///
    /// # Errors
    /// Returns [`ZeroRttRefusal`] if `handshake_complete` is `false` and the
    /// operation is not allowlisted read-only.
    pub fn check_operation_admission(
        &self,
        class: MessageClass,
        operation: &str,
    ) -> Result<(), ZeroRttRefusal> {
        enforce_zero_rtt_policy(self.handshake_complete, class, operation)
    }

    /// Current acked high-water sequence for a given [`SequenceDomain`].
    pub fn domain_high_water(&mut self, domain: SequenceDomain) -> u64 {
        self.domains.window(domain).acked_high_water
    }

    /// Reset out-of-order buffer for a domain on reconnect, returning its
    /// exact acked high-water resume point.
    pub fn resume_domain(&mut self, domain: SequenceDomain) -> u64 {
        let slot = usize::from(domain_to_u8(domain));
        self.buffered_controls[slot].clear();
        self.domains.window(domain).resume_from()
    }

    /// Snapshot of exact wire/preemption/replay counters.
    #[must_use]
    pub const fn stats(&self) -> AtpMuxStats {
        self.stats
    }

    /// Outbound bulk bytes currently queued or in flight.
    #[must_use]
    pub const fn outbound_bulk_in_use(&self) -> u64 {
        self.outbound.bulk_in_use()
    }

    /// Number of outbound frames queued or currently transmitting.
    #[must_use]
    pub fn pending_outbound_frames(&self) -> usize {
        self.outbound.len() + usize::from(self.output_offset < self.output.len())
    }

    #[cfg(test)]
    pub(super) fn inner(&self) -> &S {
        &self.io
    }

    /// Enqueue a high-priority control frame into the untouchable control
    /// reserve using this session's next monotonic per-domain sequence number,
    /// so multiple operations on the same multiplexed connection never collide
    /// in the peer's [`DomainSet`] receive window.
    ///
    /// # Errors
    /// Returns [`OutboundEnqueueError::Invalid`] if poisoned, oversized, or
    /// sequence space is exhausted, or [`OutboundEnqueueError::Backpressure`]
    /// if even the control reserve is full.
    pub fn enqueue_control_next(
        &mut self,
        domain: SequenceDomain,
        payload: &[u8],
    ) -> Result<u64, OutboundEnqueueError> {
        let slot = usize::from(domain_to_u8(domain));
        let seq = self.next_send_seqs[slot];
        let next = seq.checked_add(1).ok_or_else(|| {
            OutboundEnqueueError::Invalid(invalid("ATP control domain sequence exhausted"))
        })?;
        self.enqueue_control(domain, seq, payload)?;
        self.next_send_seqs[slot] = next;
        Ok(seq)
    }

    /// Enqueue a high-priority control frame into the untouchable control
    /// reserve so it preempts all queued bulk chunks.
    ///
    /// # Errors
    /// Returns [`OutboundEnqueueError::Invalid`] if poisoned or oversized, or
    /// [`OutboundEnqueueError::Backpressure`] if even the control reserve is full.
    pub fn enqueue_control(
        &mut self,
        domain: SequenceDomain,
        seq: u64,
        payload: &[u8],
    ) -> Result<(), OutboundEnqueueError> {
        if self.failed {
            return Err(OutboundEnqueueError::Invalid(invalid(
                "ATP object mux connection is unusable",
            )));
        }
        let body =
            encode_control_payload(domain, seq, payload).map_err(OutboundEnqueueError::Invalid)?;
        let wire =
            encode_atp_frame(FrameType::Control, body).map_err(OutboundEnqueueError::Invalid)?;
        let wire_len = wire.len() as u64;
        let reservation = self
            .outbound
            .reserve_control(wire_len)
            .map_err(OutboundEnqueueError::Backpressure)?;
        self.outbound.commit(reservation, wire);
        Ok(())
    }

    /// Enqueue a raw binary bulk object chunk strictly within the non-control
    /// bulk budget, leaving the control reserve untouchable.
    ///
    /// # Errors
    /// Returns [`OutboundEnqueueError::Invalid`] if poisoned or malformed, or
    /// [`OutboundEnqueueError::Backpressure`] when the bulk lane is saturated.
    pub fn enqueue_object_chunk(
        &mut self,
        chunk: &AtpObjectChunk,
    ) -> Result<(), OutboundEnqueueError> {
        if self.failed {
            return Err(OutboundEnqueueError::Invalid(invalid(
                "ATP object mux connection is unusable",
            )));
        }
        let body = encode_object_chunk_payload(chunk).map_err(OutboundEnqueueError::Invalid)?;
        let wire =
            encode_atp_frame(FrameType::ObjectData, body).map_err(OutboundEnqueueError::Invalid)?;
        let wire_len = wire.len() as u64;
        let reservation = self
            .outbound
            .reserve_bulk(wire_len)
            .map_err(OutboundEnqueueError::Backpressure)?;
        self.outbound.commit(reservation, wire);
        Ok(())
    }

    fn poison(&mut self, error: io::Error) -> io::Error {
        self.failed = true;
        self.in_flight_bulk_bytes = None;
        self.in_flight_is_control = false;
        self.needs_flush = false;
        self.control_completed_flush = false;
        for buffered in &mut self.buffered_controls {
            buffered.clear();
        }
        self.ready_controls.clear();
        self.read_deadline = None;
        self.idle_deadline = None;
        self.write_deadline = None;
        error
    }

    fn check_live(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.failed {
            return Err(invalid("ATP object mux connection is unusable"));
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
            Some("ATP object mux partial-frame deadline exceeded")
        } else if self
            .write_deadline
            .as_mut()
            .is_some_and(|timer| timer.expired(cx, clock))
        {
            Some("ATP object mux write/flush deadline exceeded")
        } else if self
            .idle_deadline
            .as_mut()
            .is_some_and(|timer| timer.expired(cx, clock))
        {
            Some("ATP object mux idle-read deadline exceeded")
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

    fn finish_current_output(&mut self) {
        let wire_len = self.output.len() as u64;
        if wire_len > 0 {
            if let Some(bulk_bytes) = self.in_flight_bulk_bytes.take() {
                self.outbound.bulk_drained(bulk_bytes);
                self.stats.bulk_frames_sent += 1;
                self.stats.bulk_wire_bytes_sent += wire_len;
                // Recover exact chunk data length from the encoded ATP frame
                // payload (subtracting ATP header + OBJECT_CHUNK_HEADER_LEN).
                let header_window = &self.output[..self.output.len().min(64)];
                if let Some(pos) = header_window
                    .windows(MAGIC_OBJECT.len())
                    .position(|w| w == MAGIC_OBJECT)
                    && self.output.len() >= pos + OBJECT_CHUNK_HEADER_LEN
                {
                    let len_bytes: [u8; 4] =
                        self.output[pos + 32..pos + 36].try_into().unwrap_or([0; 4]);
                    self.stats.bulk_payload_bytes_sent += u64::from(u32::from_be_bytes(len_bytes));
                }
            } else if self.in_flight_is_control {
                self.stats.control_frames_sent += 1;
                self.stats.control_wire_bytes_sent += wire_len;
                self.control_completed_flush = true;
            }
        }
        self.in_flight_is_control = false;
        self.output.clear();
        self.output_offset = 0;
    }

    fn load_next_outbound_frame(&mut self) -> Option<Lane> {
        let bulk_queued_before = self.outbound.bulk_in_use();
        let (lane, next_frame) = self.outbound.dequeue_with_lane()?;
        match lane {
            Lane::Bulk => {
                self.in_flight_bulk_bytes = Some(next_frame.len() as u64);
                self.in_flight_is_control = false;
            }
            Lane::Control | Lane::Interactive => {
                self.in_flight_bulk_bytes = None;
                self.in_flight_is_control = true;
                if bulk_queued_before > 0 {
                    self.stats.control_preempted_bulk += 1;
                }
            }
        }
        self.output = next_frame;
        self.begin_write();
        Some(lane)
    }
}

impl<S: AsyncWrite + Unpin> AtpObjectMux<S> {
    /// Drain queued outbound frames (always draining `Control` frames ahead of
    /// `Bulk` frames). Caps bulk frames completed in a single call to
    /// `max_bulk_frames` so callers can interleave urgent control messages and
    /// inbound reads without head-of-line delay.
    pub fn poll_drain_outbound(
        &mut self,
        cx: &mut Context<'_>,
        max_bulk_frames: usize,
    ) -> Poll<io::Result<usize>> {
        let mut completed = 0_usize;
        let mut bulk_completed = 0_usize;
        for _ in 0..32 {
            self.check_live(cx)?;
            if self.output_offset == self.output.len() {
                self.finish_current_output();
                // Always keep draining Control/Interactive frames even after
                // reaching this turn's bulk slice; only pause for Bulk frames.
                if bulk_completed >= max_bulk_frames
                    && matches!(self.outbound.peek_lane(), None | Some(Lane::Bulk))
                {
                    return Poll::Ready(Ok(completed));
                }
                if self.load_next_outbound_frame().is_none() {
                    return Poll::Ready(Ok(completed));
                }
            }
            let was_bulk = self.in_flight_bulk_bytes.is_some();
            match Pin::new(&mut self.io).poll_write(cx, &self.output[self.output_offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(self.poison(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ATP object mux write made no progress",
                    ))));
                }
                Poll::Ready(Ok(n)) => {
                    self.needs_flush = true;
                    self.output_offset += n;
                    if self.output_offset == self.output.len() {
                        self.finish_current_output();
                        completed += 1;
                        if was_bulk {
                            bulk_completed += 1;
                        }
                        if self.outbound.is_empty() {
                            return Poll::Ready(Ok(completed));
                        }
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(self.poison(error))),
                Poll::Pending => {
                    if completed > 0 {
                        return Poll::Ready(Ok(completed));
                    }
                    return Poll::Pending;
                }
            }
        }
        if completed > 0 {
            Poll::Ready(Ok(completed))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    /// Flush every queued outbound frame (`Control` strictly ahead of `Bulk`)
    /// and flush the underlying transport.
    pub async fn flush_all(&mut self) -> io::Result<()> {
        poll_fn(|cx| {
            self.check_live(cx)?;
            loop {
                ready!(self.poll_drain_outbound(cx, usize::MAX))?;
                if self.output_offset == self.output.len() && self.outbound.is_empty() {
                    break;
                }
            }
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Pending => {
                    self.begin_write();
                    self.check_live(cx)?;
                    Poll::Pending
                }
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                    self.control_completed_flush = false;
                    if self.output.is_empty() && self.outbound.is_empty() {
                        self.write_deadline = None;
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(self.poison(error))),
            }
        })
        .await
    }

    /// Flush all queued frames and send a clean transport shutdown (including
    /// TLS `close_notify` on `TlsStream`) so the peer observes clean EOF.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.flush_all().await?;
        poll_fn(|cx| {
            self.check_live(cx)?;
            match Pin::new(&mut self.io).poll_shutdown(cx) {
                Poll::Pending => {
                    self.begin_write();
                    self.check_live(cx)?;
                    Poll::Pending
                }
                Poll::Ready(Ok(())) => {
                    self.write_deadline = None;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(self.poison(error))),
            }
        })
        .await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AtpObjectMux<S> {
    fn poll_decode_next(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<AtpMuxFrame>>> {
        self.check_live(cx)?;
        if let Some(ready_msg) = self.ready_controls.pop_front() {
            self.stats.control_frames_received += 1;
            return Poll::Ready(Ok(Some(AtpMuxFrame::Control(ready_msg))));
        }
        for _ in 0..32 {
            self.check_live(cx)?;
            let before_decode = self.input.len();
            match self.decoder.decode(&mut self.input) {
                Ok(Some(frame)) => {
                    let frame_wire_bytes = before_decode.saturating_sub(self.input.len()) as u64;
                    if frame.version() != ProtocolVersion::CURRENT
                        || !frame.header.extensions.is_empty()
                    {
                        return Poll::Ready(Err(
                            self.poison(invalid("unsupported ATP object mux frame header"))
                        ));
                    }
                    self.boundary_bytes = self.input.len();
                    self.read_deadline = None;
                    self.idle_deadline = None;
                    match frame.frame_type() {
                        FrameType::Control => {
                            let (domain, seq, payload) =
                                match decode_control_payload(&frame.payload) {
                                    Ok(decoded) => decoded,
                                    Err(error) => return Poll::Ready(Err(self.poison(error))),
                                };
                            if seq == 0 {
                                self.stats.control_frames_received += 1;
                                return Poll::Ready(Ok(Some(AtpMuxFrame::Control(
                                    AtpControlMessage {
                                        domain,
                                        seq,
                                        payload,
                                        receive_outcome: ReceiveOutcome::Deliver,
                                    },
                                ))));
                            }
                            let slot = usize::from(domain_to_u8(domain));
                            let outcome = self.domains.window(domain).receive(seq);
                            match outcome {
                                ReceiveOutcome::DuplicateIgnored => {
                                    self.stats.duplicate_control_ignored += 1;
                                    continue;
                                }
                                ReceiveOutcome::WindowExceeded => {
                                    return Poll::Ready(Err(self.poison(invalid(
                                        "ATP control sequence exceeded bounded domain window",
                                    ))));
                                }
                                ReceiveOutcome::Buffered => {
                                    // Hold out-of-order frames until the causal gap closes;
                                    // suppress duplicate re-arrivals of already-buffered seqs.
                                    if let std::collections::btree_map::Entry::Vacant(slot_entry) =
                                        self.buffered_controls[slot].entry(seq)
                                    {
                                        slot_entry.insert(payload);
                                    } else {
                                        self.stats.duplicate_control_ignored += 1;
                                    }
                                    continue;
                                }
                                ReceiveOutcome::Deliver => {
                                    let high_water = self.domains.window(domain).acked_high_water;
                                    let mut next_seq = seq;
                                    while next_seq < high_water {
                                        next_seq += 1;
                                        if let Some(buffered_payload) =
                                            self.buffered_controls[slot].remove(&next_seq)
                                        {
                                            self.ready_controls.push_back(AtpControlMessage {
                                                domain,
                                                seq: next_seq,
                                                payload: buffered_payload,
                                                receive_outcome: ReceiveOutcome::Deliver,
                                            });
                                        }
                                    }
                                    self.stats.control_frames_received += 1;
                                    return Poll::Ready(Ok(Some(AtpMuxFrame::Control(
                                        AtpControlMessage {
                                            domain,
                                            seq,
                                            payload,
                                            receive_outcome: ReceiveOutcome::Deliver,
                                        },
                                    ))));
                                }
                            }
                        }
                        FrameType::ObjectData => {
                            let chunk = match decode_object_chunk_payload(&frame.payload) {
                                Ok(chunk) => chunk,
                                Err(error) => return Poll::Ready(Err(self.poison(error))),
                            };
                            self.stats.bulk_frames_received += 1;
                            self.stats.bulk_wire_bytes_received += frame_wire_bytes;
                            self.stats.bulk_payload_bytes_received += chunk.data.len() as u64;
                            return Poll::Ready(Ok(Some(AtpMuxFrame::ObjectChunk(chunk))));
                        }
                        _ => {
                            return Poll::Ready(Err(
                                self.poison(invalid("unsupported ATP object mux frame type"))
                            ));
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    return Poll::Ready(Err(
                        self.poison(invalid(format!("ATP object mux decode: {error}")))
                    ));
                }
            }
            let clock = self.clock;
            self.idle_deadline
                .get_or_insert_with(|| FrameDeadline::new_with_clock(IDLE_READ_TIMEOUT, clock));
            if self.boundary_bytes != 0 {
                self.read_deadline
                    .get_or_insert_with(|| FrameDeadline::new_with_clock(FRAME_IO_TIMEOUT, clock));
            }
            self.check_live(cx)?;
            if self.boundary_bytes >= MAX_WIRE_FRAME {
                return Poll::Ready(Err(
                    self.poison(invalid("ATP object mux frame exceeds MAX_WIRE_FRAME"))
                ));
            }
            let mut bytes = [0_u8; 32_768];
            let capacity = bytes.len().min(MAX_WIRE_FRAME - self.boundary_bytes);
            let mut read = ReadBuf::new(&mut bytes[..capacity]);
            match ready!(Pin::new(&mut self.io).poll_read(cx, &mut read)) {
                Ok(()) if read.filled().is_empty() => {
                    if self.boundary_bytes != 0 {
                        return Poll::Ready(Err(self.poison(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated ATP object mux frame",
                        ))));
                    }
                    self.idle_deadline = None;
                    return Poll::Ready(Ok(None));
                }
                Ok(()) => {
                    self.boundary_bytes += read.filled().len();
                    self.input.extend_from_slice(read.filled());
                    let clock = self.clock;
                    self.read_deadline.get_or_insert_with(|| {
                        FrameDeadline::new_with_clock(FRAME_IO_TIMEOUT, clock)
                    });
                }
                Err(error) => return Poll::Ready(Err(self.poison(error))),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Drive prioritized outbound frames while awaiting the next inbound frame
    /// (`Control` or `ObjectChunk`), returning `None` on clean EOF.
    pub async fn recv_frame(&mut self) -> io::Result<Option<AtpMuxFrame>> {
        poll_fn(|cx| {
            self.check_live(cx)?;
            if self.pending_outbound_frames() > 0 || self.needs_flush {
                if self.pending_outbound_frames() > 0 {
                    match self.poll_drain_outbound(cx, 1) {
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(_)) => {
                            if self.pending_outbound_frames() > 0 {
                                // Still more queued outbound frames; keep waking so
                                // outbound progress cannot stall while waiting on read.
                                cx.waker().wake_by_ref();
                            }
                        }
                        Poll::Pending => {}
                    }
                }
                if self.needs_flush
                    && (self.pending_outbound_frames() == 0 || self.control_completed_flush)
                {
                    match Pin::new(&mut self.io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            self.needs_flush = false;
                            self.control_completed_flush = false;
                            if self.output.is_empty() && self.outbound.is_empty() {
                                self.write_deadline = None;
                            }
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(self.poison(error))),
                        Poll::Pending => {
                            self.begin_write();
                            self.check_live(cx)?;
                        }
                    }
                }
            }
            self.poll_decode_next(cx)
        })
        .await
    }

    /// Poll one non-starving bidirectional turn: flush any urgent queued
    /// outbound `Control` frames first (so `control-pong`/`cancel`/`transfer-ack`
    /// never wait behind a full receive buffer of bulk chunks), then check for
    /// an inbound frame (so peer controls are never starved by bulk writes),
    /// then complete at most `max_bulk_frames` outbound bulk frames.
    pub fn poll_pump_once(
        &mut self,
        cx: &mut Context<'_>,
        max_bulk_frames: usize,
    ) -> Poll<io::Result<AtpMuxEvent>> {
        self.check_live(cx)?;
        let mut completed = 0_usize;
        if self.in_flight_is_control
            || matches!(
                self.outbound.peek_lane(),
                Some(Lane::Control | Lane::Interactive)
            )
        {
            match self.poll_drain_outbound(cx, 0) {
                Poll::Ready(Ok(n)) => completed += n,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
            if self.needs_flush && self.control_completed_flush {
                match Pin::new(&mut self.io).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.needs_flush = false;
                        self.control_completed_flush = false;
                        if self.output.is_empty() && self.outbound.is_empty() {
                            self.write_deadline = None;
                        }
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(self.poison(error))),
                    Poll::Pending => {
                        self.begin_write();
                        self.check_live(cx)?;
                    }
                }
            }
        }
        match self.poll_decode_next(cx) {
            Poll::Ready(Ok(Some(frame))) => return Poll::Ready(Ok(AtpMuxEvent::Inbound(frame))),
            Poll::Ready(Ok(None)) => return Poll::Ready(Ok(AtpMuxEvent::Eof)),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => {}
        }
        if self.pending_outbound_frames() > 0 {
            match self.poll_drain_outbound(cx, max_bulk_frames) {
                Poll::Ready(Ok(n)) => completed += n,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        if self.needs_flush && (self.pending_outbound_frames() == 0 || self.control_completed_flush)
        {
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                    self.control_completed_flush = false;
                    if self.output.is_empty() && self.outbound.is_empty() {
                        self.write_deadline = None;
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(self.poison(error))),
                Poll::Pending => {
                    self.begin_write();
                    self.check_live(cx)?;
                }
            }
        }
        if completed > 0 {
            Poll::Ready(Ok(AtpMuxEvent::OutboundProgressed(completed)))
        } else {
            Poll::Pending
        }
    }

    /// Perform one non-starving bidirectional turn: check for an inbound frame
    /// FIRST (so peer control/cancel/ACK is never starved by outbound writes),
    /// then complete at most `max_bulk_frames` outbound bulk frames (plus any
    /// queued Control frames immediately ahead of them).
    pub async fn pump_once(&mut self, max_bulk_frames: usize) -> io::Result<AtpMuxEvent> {
        poll_fn(|cx| self.poll_pump_once(cx, max_bulk_frames)).await
    }
}

/// Accept a mutually-authenticated [`AtpObjectMux`] peer on the dedicated
/// `rabs-object-atp/1` ALPN, verifying its SPKI pin against `allowed_pins`.
pub async fn accept_object_mux(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    allowed_pins: &[[u8; 32]],
    role: TrustScope,
) -> Result<AuthenticatedObjectMux, String> {
    validate_enrollment(allowed_pins, role)?;
    let (tls_stream, identity) =
        accept_peer_raw(acceptor, stream, PeerProtocol::ObjectTransfer).await?;
    verify_pin_enrollment(identity, allowed_pins, role)?;
    Ok(AuthenticatedObjectMux {
        mux: AtpObjectMux::new(tls_stream),
        identity,
    })
}

/// Connect an [`AtpObjectMux`] client over mutual TLS on the dedicated
/// `rabs-object-atp/1` ALPN, verifying the server's SPKI pin against `peer_pin`.
pub async fn connect_object_mux(
    address: &str,
    server_name: &str,
    files: &TlsFiles,
    peer_pin: [u8; 32],
    role: TrustScope,
) -> Result<AuthenticatedObjectMux, String> {
    validate_enrollment(&[peer_pin], role)?;
    let (tls_stream, identity) =
        connect_peer_raw(address, server_name, files, PeerProtocol::ObjectTransfer).await?;
    verify_pin_enrollment(identity, &[peer_pin], role)?;
    Ok(AuthenticatedObjectMux {
        mux: AtpObjectMux::new(tls_stream),
        identity,
    })
}

fn verify_pin_enrollment(
    identity: TransportIdentity,
    pins: &[[u8; 32]],
    role: TrustScope,
) -> Result<(), String> {
    let pin = pins
        .iter()
        .find(|pin| **pin == identity.peer_id)
        .ok_or_else(|| format!("authenticated peer is not enrolled for {role:?} role"))?;
    let mut identities = IdentityStore::default();
    identities
        .create(*pin, *pin, role, 1)
        .map_err(|error| format!("{role:?} identity enrollment: {error:?}"))?;
    match identities.verify(&identity.peer_id, &identity.fingerprint) {
        VerifyVerdict::Valid { scope, .. } if scope == role => Ok(()),
        _ => Err(format!(
            "authenticated peer does not prove its {role:?} enrollment"
        )),
    }
}
