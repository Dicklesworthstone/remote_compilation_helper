//! Native multiplexed binary ATP CAS object transfer (bead 9.1 / M7 + M8).
//!
//! Composes the three previously unwired M7/M8 transport building blocks over
//! real mutual-TLS [`AtpObjectMux`] sessions (`rabs-object-atp/1`):
//! 1. **Bounded missing-object negotiation + windowed cumulative/island ACKs +
//!    credit windows** (`rabs_protocol::object_transfer::{FindMissingObjects,
//!    TransferAckState, CreditWindow}`);
//! 2. **Untouchable control-plane reserve + 0-RTT policy + per-domain sequence
//!    windows** (`rabs_protocol::{control_reserve, zero_rtt_policy,
//!    sequence_domains}` via [`AtpObjectMux`]);
//! 3. **Crash-resumable sparse staging + corrupt-chunk location quarantine and
//!    automatic replica failover** (`rabs_cas::{sparse_writer::SparseTransfer,
//!    blob_store, metadata_store::RabsMetadataStore}`).

use rabs_asupersync::worker_transport::{
    AtpMuxEvent, AtpMuxFrame, AtpMuxStats, AtpObjectChunk, AtpObjectMux, MAX_OBJECT_CHUNK_BYTES,
    OutboundEnqueueError, TlsFiles, connect_object_mux,
};
use rabs_cas::blob_store::{BlobStoreLayout, DurabilityPolicy, PutOutcome};
use rabs_cas::metadata_store::{QuarantineScope, RabsMetadataStore, digest_key};
use rabs_cas::sparse_writer::{SparseError, SparseTransfer};
use rabs_protocol::identity_store::TrustScope;
use rabs_protocol::object_transfer::{
    CreditWindow, FindMissingObjects, MAX_QUERY_BATCH, TransferAckState,
};
use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
use rabs_protocol::sequence_domains::SequenceDomain;
use rabs_protocol::zero_rtt_policy::MessageClass;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Default raw binary chunk size (`64 KiB` — small enough for sub-millisecond
/// control-frame preemption, zero hex expansion on the wire).
pub const DEFAULT_CHUNK_BYTES: u32 = 64 * 1024;
/// Default credit window in chunks (`16 × 64 KiB = 1 MiB` per windowed ACK).
pub const DEFAULT_CREDIT_WINDOW: u64 = 16;

/// Typed errors for native binary ATP object transfers.
#[derive(Debug)]
pub enum ObjectTransferError {
    /// Underlying transport/socket/TLS/framing error (safe to resume on reconnect).
    Transport(io::Error),
    /// Peer violated wire protocol, bounds, 0-RTT policy, or sequence rules.
    Protocol(String),
    /// A received chunk failed SHA-256 verification before touching `SparseTransfer`.
    CorruptChunk {
        chunk_index: u64,
        offset: u64,
    },
    /// Assembled sparse file failed whole-object digest verification on `finish`.
    WholeObjectDigestMismatch {
        declared: String,
        computed: String,
    },
    /// Durable CAS staging or metadata store failure.
    Storage(String),
    /// All configured replicas were already quarantined or failed.
    AllReplicasExhausted {
        quarantined_locations: Vec<String>,
        last_error: String,
    },
}

impl fmt::Display for ObjectTransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "ATP object transport error: {error}"),
            Self::Protocol(detail) => write!(f, "ATP object protocol error: {detail}"),
            Self::CorruptChunk {
                chunk_index,
                offset,
            } => write!(
                f,
                "corrupt binary ATP chunk index={chunk_index} offset={offset}"
            ),
            Self::WholeObjectDigestMismatch { declared, computed } => write!(
                f,
                "whole-object digest mismatch: declared={declared} computed={computed}"
            ),
            Self::Storage(detail) => write!(f, "CAS storage error: {detail}"),
            Self::AllReplicasExhausted {
                quarantined_locations,
                last_error,
            } => write!(
                f,
                "all object replicas exhausted (quarantined={quarantined_locations:?}): {last_error}"
            ),
        }
    }
}

impl std::error::Error for ObjectTransferError {}

impl From<io::Error> for ObjectTransferError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

/// Optional schedule for injecting urgent control pings on `AuthorityControl`
/// during a bulk object download to measure live control-under-bulk latency.
#[derive(Debug, Clone, Copy, Default)]
pub struct ControlProbeConfig {
    /// Send a `control-ping` every `every_n_chunks` bulk chunks received (`0` = disabled).
    pub every_n_chunks: u64,
    /// Maximum number of probes to emit during the transfer.
    pub max_probes: usize,
}

/// Exact transfer options for [`fetch_object_over_atp_mux`].
#[derive(Debug, Clone)]
pub struct ObjectFetchOptions {
    pub transfer_id: u64,
    pub operation_id: u128,
    pub attempt_id: u128,
    pub chunk_size: u32,
    pub credit_window: u64,
    pub durability: DurabilityPolicy,
    pub control_probes: ControlProbeConfig,
}

impl Default for ObjectFetchOptions {
    fn default() -> Self {
        Self {
            transfer_id: 1,
            operation_id: 1,
            attempt_id: 1,
            chunk_size: DEFAULT_CHUNK_BYTES,
            credit_window: DEFAULT_CREDIT_WINDOW,
            durability: DurabilityPolicy::Durable,
            control_probes: ControlProbeConfig::default(),
        }
    }
}

/// Verified outcome and measured transport counters of one binary ATP fetch.
#[derive(Debug, Clone)]
pub struct ObjectTransferReceipt {
    pub outcome: PutOutcome,
    pub total_bytes: u64,
    pub total_chunks: u64,
    pub chunks_received_this_session: u64,
    pub resumed_from_cumulative: u64,
    pub acks_sent: u64,
    pub control_probe_rtts_us: Vec<u64>,
    pub stats: AtpMuxStats,
}

/// Remote peer replica endpoint for automatic corrupt-chunk quarantine/failover.
#[derive(Debug, Clone)]
pub struct ReplicaEndpoint {
    /// Canonical store_path identifier stored in `object_locations` / `quarantines`.
    pub location_id: String,
    pub address: String,
    pub server_name: String,
    pub peer_pin: [u8; 32],
    pub role: TrustScope,
}

/// Outcome of [`fetch_object_with_quarantine_failover`].
#[derive(Debug, Clone)]
pub struct FailoverTransferReceipt {
    pub receipt: ObjectTransferReceipt,
    pub served_by_location: String,
    pub quarantined_locations: Vec<String>,
}

/// Optional deterministic fault injector for server-side chaos / corruption tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct ServerFaultInjection {
    /// Abort/drop the connection cleanly after sending this many chunks (`0` = disabled).
    pub drop_after_chunks: u64,
    /// Corrupt 1 bit of payload on this 1-based chunk index (`0` = disabled).
    pub corrupt_chunk_index: u64,
    /// Pre-queue up to this many bulk chunks in `ReservedPeerQueue` ahead of
    /// pumping so control-under-bulk preemption is exercised under saturation.
    pub burst_prefetch_chunks: usize,
}

/// Backing object provider for [`serve_object_mux_session`].
pub trait ObjectProvider {
    /// Return whether an unquarantined verified object exists for `digest`.
    fn has_object(&mut self, digest: &[u8; 32]) -> Result<bool, String>;

    /// Read raw slice `[offset..offset+len]` of object `digest`.
    fn read_object_range(
        &mut self,
        digest: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, String>;
}

/// In-memory map-backed [`ObjectProvider`] (used by tests and standalone object mirrors).
#[derive(Debug, Default, Clone)]
pub struct MemoryObjectProvider {
    objects: BTreeMap<[u8; 32], Vec<u8>>,
}

impl MemoryObjectProvider {
    pub fn insert(&mut self, digest: [u8; 32], bytes: Vec<u8>) {
        self.objects.insert(digest, bytes);
    }
}

impl ObjectProvider for MemoryObjectProvider {
    fn has_object(&mut self, digest: &[u8; 32]) -> Result<bool, String> {
        Ok(self.objects.contains_key(digest))
    }

    fn read_object_range(
        &mut self,
        digest: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, String> {
        let bytes = self
            .objects
            .get(digest)
            .ok_or_else(|| "requested object not found".to_owned())?;
        let start = usize::try_from(offset).map_err(|_| "offset exceeds address space")?;
        let end = start
            .checked_add(len)
            .ok_or("range end overflow")?;
        let slice = bytes
            .get(start..end)
            .ok_or_else(|| "requested range out of bounds".to_owned())?;
        Ok(slice.to_vec())
    }
}

/// Authoritative CAS-backed [`ObjectProvider`] reading verified objects from
/// [`RabsMetadataStore`] (never serving quarantined locations).
pub struct CasObjectProvider {
    store: Arc<Mutex<Box<dyn RabsMetadataStore + Send>>>,
}

impl CasObjectProvider {
    pub fn new(store: Arc<Mutex<Box<dyn RabsMetadataStore + Send>>>) -> Self {
        Self { store }
    }

    fn unquarantined_path(&self, digest: &[u8; 32]) -> Result<Option<String>, String> {
        let typed = TypedDigest {
            algorithm: DigestAlgorithm::Blake3V1,
            domain: "rabs.atp-content.v1",
            bytes: *digest,
        };
        let mut store = self
            .store
            .lock()
            .map_err(|_| "metadata store lock poisoned".to_owned())?;
        let locations = store
            .object_locations(&typed)
            .map_err(|error| format!("object_locations: {error:?}"))?;
        Ok(locations
            .into_iter()
            .find(|(_, encoding, _)| encoding == "raw")
            .map(|(path, _, _)| path))
    }
}

impl ObjectProvider for CasObjectProvider {
    fn has_object(&mut self, digest: &[u8; 32]) -> Result<bool, String> {
        Ok(self.unquarantined_path(digest)?.is_some())
    }

    fn read_object_range(
        &mut self,
        digest: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, String> {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let path = self
            .unquarantined_path(digest)?
            .ok_or_else(|| "verified CAS object location unavailable".to_owned())?;
        let mut file =
            std::fs::File::open(&path).map_err(|error| format!("open {path}: {error}"))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|error| format!("seek {path}: {error}"))?;
        let mut buf = vec![0_u8; len];
        file.read_exact(&mut buf)
            .map_err(|error| format!("read {path}: {error}"))?;
        Ok(buf)
    }
}

/// Run a bounded [`FindMissingObjects`] query over a live [`AtpObjectMux`].
///
/// Enforces `MAX_QUERY_BATCH = 4096` locally before sending, and validates the
/// responder's missing-index set fail-closed.
///
/// # Errors
/// Returns [`ObjectTransferError::Protocol`] if the batch exceeds
/// [`MAX_QUERY_BATCH`] or the responder returns malformed indices.
pub async fn find_missing_objects_over_atp<S: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin>(
    mux: &mut AtpObjectMux<S>,
    ids: Vec<[u8; 32]>,
    seq: u64,
) -> Result<Vec<[u8; 32]>, ObjectTransferError> {
    let query = FindMissingObjects::new(ids).map_err(|len| {
        ObjectTransferError::Protocol(format!(
            "FindMissingObjects batch {len} exceeds MAX_QUERY_BATCH ({MAX_QUERY_BATCH})"
        ))
    })?;
    mux.check_operation_admission(MessageClass::ReadOnlyQuery, "rabs.worker.probe.v1")
        .map_err(|refusal| ObjectTransferError::Protocol(refusal.to_string()))?;
    let ids_hex: Vec<String> = query.ids.iter().map(|id| hex_bytes(id)).collect();
    let req = json!({
        "kind": "find-missing-objects",
        "ids": ids_hex,
    });
    let payload = serde_json::to_vec(&req)
        .map_err(|error| ObjectTransferError::Protocol(format!("encode query: {error}")))?;
    mux.enqueue_control(SequenceDomain::ObjectTransfer, seq, &payload)
        .map_err(|error| ObjectTransferError::Protocol(error.to_string()))?;
    mux.flush_all().await?;

    loop {
        let Some(frame) = mux.recv_frame().await? else {
            return Err(ObjectTransferError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed before find-missing-objects reply",
            )));
        };
        if let AtpMuxFrame::Control(msg) = frame {
            let reply: Value = serde_json::from_slice(&msg.payload)
                .map_err(|error| ObjectTransferError::Protocol(format!("decode reply: {error}")))?;
            if reply["kind"] != "find-missing-objects-reply" {
                return Err(ObjectTransferError::Protocol(format!(
                    "unexpected control reply kind {:?}",
                    reply["kind"]
                )));
            }
            let arr = reply["missing_indices"]
                .as_array()
                .ok_or_else(|| ObjectTransferError::Protocol("missing_indices must be array".into()))?;
            let mut missing = Vec::with_capacity(arr.len().min(query.ids.len()));
            let mut seen = BTreeSet::new();
            for item in arr {
                let idx = item
                    .as_u64()
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| ObjectTransferError::Protocol("invalid missing index".into()))?;
                if idx >= query.ids.len() || !seen.insert(idx) {
                    return Err(ObjectTransferError::Protocol(
                        "out-of-range or duplicate missing index".into(),
                    ));
                }
                missing.push(query.ids[idx]);
            }
            return Ok(missing);
        }
    }
}

/// Fetch one content-addressed object over a live [`AtpObjectMux`] session into
/// `layout` + `store` using crash-resumable [`SparseTransfer`] staging,
/// windowed cumulative/island ACKs ([`TransferAckState`]), and credit-windowed
/// streaming ([`CreditWindow`]).
///
/// Every chunk's SHA-256 is verified BEFORE touching `SparseTransfer`, and
/// every windowed range is `fsync`ed through `SparseTransfer::write_range`
/// BEFORE the corresponding `transfer-ack` leaves the wire.
///
/// # Errors
/// Returns [`ObjectTransferError::CorruptChunk`] or
/// [`ObjectTransferError::WholeObjectDigestMismatch`] on data corruption
/// (without poisoning CAS), or [`ObjectTransferError::Transport`] on disconnect
/// (preserving durable staged progress for seamless resume).
pub async fn fetch_object_over_atp_mux<
    S: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
>(
    mux: &mut AtpObjectMux<S>,
    layout: &BlobStoreLayout,
    store: &mut dyn RabsMetadataStore,
    declared: &TypedDigest,
    total_bytes: u64,
    options: &ObjectFetchOptions,
) -> Result<ObjectTransferReceipt, ObjectTransferError> {
    if options.chunk_size == 0 || usize::try_from(options.chunk_size).unwrap_or(usize::MAX) > MAX_OBJECT_CHUNK_BYTES {
        return Err(ObjectTransferError::Protocol(
            "chunk_size must be 1..=MAX_OBJECT_CHUNK_BYTES".to_owned(),
        ));
    }
    if options.credit_window == 0 {
        return Err(ObjectTransferError::Protocol(
            "credit_window must be >= 1".to_owned(),
        ));
    }
    mux.check_operation_admission(
        MessageClass::ActionSubmission,
        "rabs.worker.execute_action.v1",
    )
    .map_err(|refusal| ObjectTransferError::Protocol(refusal.to_string()))?;

    let (mut transfer, _torn) = SparseTransfer::resume(
        layout,
        options.operation_id,
        options.attempt_id,
        declared,
        total_bytes,
    )
    .map_err(|error| ObjectTransferError::Storage(format!("SparseTransfer::resume: {error:?}")))?;

    let total_chunks = total_chunks_for(total_bytes, options.chunk_size);
    let mut ack_state = reconstruct_ack_state(&transfer, total_bytes, options.chunk_size, total_chunks);
    let resumed_from_cumulative = ack_state.cumulative;

    // Fast path: empty object or already 100% staged before reconnect.
    if total_chunks == 0 || ack_state.cumulative == total_chunks {
        let outcome = finalize_sparse_transfer(transfer, store, options.durability)?;
        return Ok(ObjectTransferReceipt {
            outcome,
            total_bytes,
            total_chunks,
            chunks_received_this_session: 0,
            resumed_from_cumulative,
            acks_sent: 0,
            control_probe_rtts_us: Vec::new(),
            stats: mux.stats(),
        });
    }

    let mut obj_seq = 1_u64;
    let mut ctrl_seq = 1_u64;
    let begin_frame = json!({
        "kind": "transfer-begin",
        "transfer_id": options.transfer_id,
        "digest_hex": hex_bytes(&declared.bytes),
        "total_bytes": total_bytes,
        "chunk_size": options.chunk_size,
        "credit_window": options.credit_window,
        "cumulative": ack_state.cumulative,
        "islands": ack_state.islands,
    });
    let begin_bytes = serde_json::to_vec(&begin_frame)
        .map_err(|error| ObjectTransferError::Protocol(format!("encode begin: {error}")))?;
    mux.enqueue_control(SequenceDomain::ObjectTransfer, obj_seq, &begin_bytes)
        .map_err(|error| ObjectTransferError::Protocol(error.to_string()))?;
    obj_seq += 1;
    mux.flush_all().await?;

    let mut staged_window: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut chunks_received_this_session = 0_u64;
    let mut unacked_chunks = 0_u64;
    let mut acks_sent = 0_u64;
    let mut pending_probes: BTreeMap<u64, Instant> = BTreeMap::new();
    let mut next_probe_id = 1_u64;
    let mut control_probe_rtts_us = Vec::new();

    while ack_state.cumulative < total_chunks || !pending_probes.is_empty() {
        let Some(frame) = mux.recv_frame().await? else {
            return Err(ObjectTransferError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "peer disconnected mid-transfer ({}/{} chunks cumulative)",
                    ack_state.cumulative, total_chunks
                ),
            )));
        };

        match frame {
            AtpMuxFrame::ObjectChunk(chunk) => {
                if chunk.transfer_id != options.transfer_id {
                    return Err(ObjectTransferError::Protocol(
                        "unexpected transfer_id on binary chunk".to_owned(),
                    ));
                }
                if chunk.chunk_index == 0 || chunk.chunk_index > total_chunks {
                    return Err(ObjectTransferError::Protocol(
                        "chunk_index out of range".to_owned(),
                    ));
                }
                let expected_offset = (chunk.chunk_index - 1) * u64::from(options.chunk_size);
                let expected_len = expected_chunk_len(total_bytes, options.chunk_size, chunk.chunk_index);
                if chunk.offset != expected_offset || chunk.data.len() as u64 != expected_len {
                    return Err(ObjectTransferError::Protocol(
                        "chunk offset or length mismatch".to_owned(),
                    ));
                }
                // Verify per-chunk cryptographic SHA-256 BEFORE staging any byte.
                let actual_digest: [u8; 32] = Sha256::digest(&chunk.data).into();
                if actual_digest != chunk.chunk_digest {
                    return Err(ObjectTransferError::CorruptChunk {
                        chunk_index: chunk.chunk_index,
                        offset: chunk.offset,
                    });
                }

                let is_new = chunk.chunk_index > ack_state.cumulative
                    && !ack_state.islands.contains(&chunk.chunk_index);
                if is_new {
                    staged_window.insert(chunk.offset, chunk.data);
                    let _ = ack_state.receive_chunk(chunk.chunk_index);
                    chunks_received_this_session += 1;
                    unacked_chunks += 1;
                }

                // Inject urgent control probes periodically while bulk saturates the link.
                if options.control_probes.every_n_chunks > 0
                    && chunks_received_this_session.is_multiple_of(options.control_probes.every_n_chunks)
                    && (next_probe_id as usize) <= options.control_probes.max_probes
                {
                    let probe_id = next_probe_id;
                    next_probe_id += 1;
                    pending_probes.insert(probe_id, Instant::now());
                    let ping = json!({
                        "kind": "control-ping",
                        "transfer_id": options.transfer_id,
                        "probe_id": probe_id,
                    });
                    let ping_bytes = serde_json::to_vec(&ping).map_err(|error| {
                        ObjectTransferError::Protocol(format!("encode ping: {error}"))
                    })?;
                    mux.enqueue_control(SequenceDomain::AuthorityControl, ctrl_seq, &ping_bytes)
                        .map_err(|error| ObjectTransferError::Protocol(error.to_string()))?;
                    ctrl_seq += 1;
                }

                // Windowed ACK discipline (J013 + H008): flush contiguous verified
                // ranges durably into SparseTransfer BEFORE emitting the ACK!
                if unacked_chunks >= options.credit_window || ack_state.cumulative == total_chunks {
                    flush_staged_runs(&mut transfer, &mut staged_window)?;
                    let ack = json!({
                        "kind": "transfer-ack",
                        "transfer_id": options.transfer_id,
                        "cumulative": ack_state.cumulative,
                        "islands": ack_state.islands,
                        "credit_grant": unacked_chunks,
                    });
                    let ack_bytes = serde_json::to_vec(&ack).map_err(|error| {
                        ObjectTransferError::Protocol(format!("encode ack: {error}"))
                    })?;
                    mux.enqueue_control(SequenceDomain::ObjectTransfer, obj_seq, &ack_bytes)
                        .map_err(|error| ObjectTransferError::Protocol(error.to_string()))?;
                    obj_seq += 1;
                    unacked_chunks = 0;
                    acks_sent += 1;
                }
            }
            AtpMuxFrame::Control(msg) => {
                let value: Value = serde_json::from_slice(&msg.payload).map_err(|error| {
                    ObjectTransferError::Protocol(format!("decode control: {error}"))
                })?;
                match value["kind"].as_str() {
                    Some("control-pong") => {
                        let probe_id = value["probe_id"].as_u64().ok_or_else(|| {
                            ObjectTransferError::Protocol("control-pong missing probe_id".into())
                        })?;
                        if let Some(sent_at) = pending_probes.remove(&probe_id) {
                            let rtt_us =
                                u64::try_from(sent_at.elapsed().as_micros()).unwrap_or(u64::MAX);
                            control_probe_rtts_us.push(rtt_us);
                        }
                    }
                    Some("transfer-error") => {
                        let detail = value["detail"]
                            .as_str()
                            .unwrap_or("remote transfer error")
                            .to_owned();
                        return Err(ObjectTransferError::Protocol(detail));
                    }
                    other => {
                        return Err(ObjectTransferError::Protocol(format!(
                            "unexpected control kind during fetch: {other:?}"
                        )));
                    }
                }
            }
        }
    }

    flush_staged_runs(&mut transfer, &mut staged_window)?;
    mux.check_operation_admission(MessageClass::Publication, "rabs.worker.publication.v1")
        .map_err(|refusal| ObjectTransferError::Protocol(refusal.to_string()))?;
    let outcome = finalize_sparse_transfer(transfer, store, options.durability)?;

    let complete = json!({
        "kind": "transfer-complete",
        "transfer_id": options.transfer_id,
        "outcome": match outcome {
            PutOutcome::Stored => "stored",
            PutOutcome::AlreadyPresent => "already-present",
        },
    });
    let complete_bytes = serde_json::to_vec(&complete)
        .map_err(|error| ObjectTransferError::Protocol(format!("encode complete: {error}")))?;
    mux.enqueue_control(SequenceDomain::ActionLifecycle, 1, &complete_bytes)
        .map_err(|error| ObjectTransferError::Protocol(error.to_string()))?;
    mux.flush_all().await?;

    Ok(ObjectTransferReceipt {
        outcome,
        total_bytes,
        total_chunks,
        chunks_received_this_session,
        resumed_from_cumulative,
        acks_sent,
        control_probe_rtts_us,
        stats: mux.stats(),
    })
}

/// Fetch a CAS object across an ordered list of mTLS replica peers. If a peer
/// serves a corrupt chunk or mismatched object digest, its location is durably
/// quarantined in `RabsMetadataStore` (`object_locations.quarantined = 1` +
/// `quarantines` incident row) and transfer automatically resumes from the
/// intact `SparseTransfer` prefix on the next healthy unquarantined replica.
pub async fn fetch_object_with_quarantine_failover(
    replicas: &[ReplicaEndpoint],
    tls: &TlsFiles,
    layout: &BlobStoreLayout,
    store: &mut dyn RabsMetadataStore,
    declared: &TypedDigest,
    total_bytes: u64,
    options: &ObjectFetchOptions,
) -> Result<FailoverTransferReceipt, ObjectTransferError> {
    let mut quarantined_locations = Vec::new();
    let mut last_error = "no replica endpoints supplied".to_owned();

    // Register every replica location in metadata_store (idempotent if already present)
    // so location quarantine rows persist durably across queries and restarts.
    for replica in replicas {
        let _ = store.record_object_location(
            declared,
            total_bytes,
            &replica.location_id,
            None,
            "atp-remote-replica",
            false,
        );
    }

    for replica in replicas {
        // Never select a location that is already quarantined.
        let active_locations = store
            .object_locations(declared)
            .map_err(|error| ObjectTransferError::Storage(format!("object_locations: {error:?}")))?;
        let is_eligible = active_locations
            .iter()
            .any(|(path, _, _)| path == &replica.location_id);
        if !is_eligible {
            quarantined_locations.push(replica.location_id.clone());
            continue;
        }

        let connected = connect_object_mux(
            &replica.address,
            &replica.server_name,
            tls,
            replica.peer_pin,
            replica.role,
        )
        .await;
        let mut peer = match connected {
            Ok(peer) => peer,
            Err(error) => {
                last_error = format!("connect {}: {error}", replica.location_id);
                continue;
            }
        };

        match fetch_object_over_atp_mux(
            &mut peer.mux,
            layout,
            store,
            declared,
            total_bytes,
            options,
        )
        .await
        {
            Ok(receipt) => {
                return Ok(FailoverTransferReceipt {
                    receipt,
                    served_by_location: replica.location_id.clone(),
                    quarantined_locations,
                });
            }
            Err(
                error @ (ObjectTransferError::CorruptChunk { .. }
                | ObjectTransferError::WholeObjectDigestMismatch { .. }),
            ) => {
                let reason = format!("atp-refetch-quarantine: {error}");
                store
                    .set_location_quarantined(declared, &replica.location_id, true)
                    .map_err(|e| {
                        ObjectTransferError::Storage(format!("set_location_quarantined: {e:?}"))
                    })?;
                store
                    .add_quarantine(QuarantineScope::Location, &replica.location_id, &reason)
                    .map_err(|e| ObjectTransferError::Storage(format!("add_quarantine: {e:?}")))?;
                quarantined_locations.push(replica.location_id.clone());
                last_error = error.to_string();
            }
            Err(error) => {
                last_error = format!("replica {}: {error}", replica.location_id);
            }
        }
    }

    Err(ObjectTransferError::AllReplicasExhausted {
        quarantined_locations,
        last_error,
    })
}

/// Serve one authenticated [`AtpObjectMux`] session handling:
/// - `find-missing-objects` (`FindMissingObjects` bounded batch lookup),
/// - `transfer-begin` / `transfer-ack` / `transfer-complete` (credit-windowed
///   binary `FrameType::ObjectData` streaming honoring resume holes),
/// - `control-ping` -> immediate `control-pong` (preempting queued bulk chunks
///   through `ReservedPeerQueue`'s untouchable control reserve!), and
/// - `control-cancel` -> immediate `control-cancel-ack`.
pub async fn serve_object_mux_session<
    S: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
    P: ObjectProvider,
>(
    mux: &mut AtpObjectMux<S>,
    provider: &mut P,
    faults: ServerFaultInjection,
) -> Result<AtpMuxStats, ObjectTransferError> {
    let mut ctrl_seq = 1_u64;
    let mut obj_seq = 1_u64;

    loop {
        let Some(frame) = mux.recv_frame().await? else {
            return Ok(mux.stats());
        };
        let AtpMuxFrame::Control(msg) = frame else {
            return Err(ObjectTransferError::Protocol(
                "server received unexpected inbound bulk chunk".to_owned(),
            ));
        };
        let req: Value = serde_json::from_slice(&msg.payload)
            .map_err(|error| ObjectTransferError::Protocol(format!("decode request: {error}")))?;
        match req["kind"].as_str() {
            Some("find-missing-objects") => {
                let ids_arr = req["ids"]
                    .as_array()
                    .ok_or_else(|| ObjectTransferError::Protocol("ids must be array".into()))?;
                if ids_arr.len() > MAX_QUERY_BATCH {
                    return Err(ObjectTransferError::Protocol(
                        "find-missing-objects exceeds MAX_QUERY_BATCH".into(),
                    ));
                }
                let mut ids = Vec::with_capacity(ids_arr.len());
                for item in ids_arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| ObjectTransferError::Protocol("id must be hex string".into()))?;
                    ids.push(parse_hex_32(s)?);
                }
                let query = FindMissingObjects::new(ids)
                    .map_err(|_| ObjectTransferError::Protocol("query batch exceeded".into()))?;
                let mut missing_indices = Vec::new();
                for (index, digest) in query.ids.iter().enumerate() {
                    let present = provider
                        .has_object(digest)
                        .map_err(ObjectTransferError::Storage)?;
                    if !present {
                        missing_indices.push(index);
                    }
                }
                let reply = json!({
                    "kind": "find-missing-objects-reply",
                    "missing_indices": missing_indices,
                });
                let bytes = serde_json::to_vec(&reply).map_err(|error| {
                    ObjectTransferError::Protocol(format!("encode missing reply: {error}"))
                })?;
                mux.enqueue_control(SequenceDomain::ObjectTransfer, obj_seq, &bytes)
                    .map_err(|error| ObjectTransferError::Protocol(error.to_string()))?;
                obj_seq += 1;
                mux.flush_all().await?;
            }
            Some("control-ping") => {
                let probe_id = req["probe_id"].as_u64().unwrap_or(0);
                let pong = json!({
                    "kind": "control-pong",
                    "probe_id": probe_id,
                });
                let bytes = serde_json::to_vec(&pong).map_err(|error| {
                    ObjectTransferError::Protocol(format!("encode pong: {error}"))
                })?;
                mux.enqueue_control(SequenceDomain::AuthorityControl, ctrl_seq, &bytes)
                    .map_err(|error| ObjectTransferError::Protocol(error.to_string()))?;
                ctrl_seq += 1;
                mux.flush_all().await?;
            }
            Some("transfer-begin") => {
                mux.check_operation_admission(
                    MessageClass::ActionSubmission,
                    "rabs.worker.execute_action.v1",
                )
                .map_err(|refusal| ObjectTransferError::Protocol(refusal.to_string()))?;

                let transfer_id = req["transfer_id"]
                    .as_u64()
                    .ok_or_else(|| ObjectTransferError::Protocol("missing transfer_id".into()))?;
                let digest = parse_hex_32(
                    req["digest_hex"]
                        .as_str()
                        .ok_or_else(|| ObjectTransferError::Protocol("missing digest_hex".into()))?,
                )?;
                let total_bytes = req["total_bytes"]
                    .as_u64()
                    .ok_or_else(|| ObjectTransferError::Protocol("missing total_bytes".into()))?;
                let chunk_size = req["chunk_size"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&v| v > 0 && (v as usize) <= MAX_OBJECT_CHUNK_BYTES)
                    .ok_or_else(|| ObjectTransferError::Protocol("invalid chunk_size".into()))?;
                let credit_limit = req["credit_window"]
                    .as_u64()
                    .filter(|&v| v > 0 && v <= 1024)
                    .ok_or_else(|| ObjectTransferError::Protocol("invalid credit_window".into()))?;
                let cumulative = req["cumulative"].as_u64().unwrap_or(0);
                let islands: Vec<u64> = req["islands"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
                    .unwrap_or_default();

                let total_chunks = total_chunks_for(total_bytes, chunk_size);
                let ack_state = TransferAckState {
                    cumulative,
                    islands,
                };
                let holes = ack_state.holes(total_chunks);
                let mut credit = CreditWindow {
                    credit: credit_limit,
                    in_flight: 0,
                };
                let mut cursor = 0_usize;
                let mut chunks_sent = 0_u64;
                let mut completed = false;

                while !completed {
                    // Fill up to the credit window (or burst prefetch cap) with binary chunks.
                    let prefetch_limit = if faults.burst_prefetch_chunks > 0 {
                        faults.burst_prefetch_chunks
                    } else {
                        usize::try_from(credit_limit).unwrap_or(16)
                    };
                    let mut enqueued_this_turn = 0_usize;
                    while credit.may_send()
                        && cursor < holes.len()
                        && enqueued_this_turn < prefetch_limit
                    {
                        if faults.drop_after_chunks > 0 && chunks_sent >= faults.drop_after_chunks {
                            // Flush already-queued chunks before dropping for deterministic resume test.
                            let _ = mux.flush_all().await;
                            return Ok(mux.stats());
                        }
                        let chunk_index = holes[cursor];
                        let offset = (chunk_index - 1) * u64::from(chunk_size);
                        let len = usize::try_from(expected_chunk_len(
                            total_bytes,
                            chunk_size,
                            chunk_index,
                        ))
                        .map_err(|_| ObjectTransferError::Protocol("chunk len overflow".into()))?;
                        let mut data = provider
                            .read_object_range(&digest, offset, len)
                            .map_err(ObjectTransferError::Storage)?;
                        let chunk_digest: [u8; 32] = Sha256::digest(&data).into();
                        if faults.corrupt_chunk_index == chunk_index && !data.is_empty() {
                            data[0] ^= 0x80;
                        }
                        let chunk = AtpObjectChunk {
                            transfer_id,
                            chunk_index,
                            offset,
                            chunk_digest,
                            data,
                        };
                        match mux.enqueue_object_chunk(&chunk) {
                            Ok(()) => {
                                credit.sent();
                                cursor += 1;
                                chunks_sent += 1;
                                enqueued_this_turn += 1;
                            }
                            Err(OutboundEnqueueError::Backpressure(_)) => break,
                            Err(OutboundEnqueueError::Invalid(error)) => {
                                return Err(ObjectTransferError::Transport(error));
                            }
                        }
                    }

                    // Non-starving bidirectional turn: check inbound controls FIRST,
                    // drain at most 1 bulk chunk (and ALL queued Control frames immediately!).
                    match mux.pump_once(1).await? {
                        AtpMuxEvent::Inbound(AtpMuxFrame::Control(in_msg)) => {
                            let ctrl: Value =
                                serde_json::from_slice(&in_msg.payload).map_err(|error| {
                                    ObjectTransferError::Protocol(format!("decode ctrl: {error}"))
                                })?;
                            match ctrl["kind"].as_str() {
                                Some("control-ping") => {
                                    let probe_id = ctrl["probe_id"].as_u64().unwrap_or(0);
                                    let pong = json!({
                                        "kind": "control-pong",
                                        "transfer_id": transfer_id,
                                        "probe_id": probe_id,
                                    });
                                    let bytes = serde_json::to_vec(&pong).map_err(|error| {
                                        ObjectTransferError::Protocol(format!("encode pong: {error}"))
                                    })?;
                                    // Enters untouchable control reserve -> preempts EVERY queued bulk chunk!
                                    mux.enqueue_control(
                                        SequenceDomain::AuthorityControl,
                                        ctrl_seq,
                                        &bytes,
                                    )
                                    .map_err(|error| ObjectTransferError::Protocol(error.to_string()))?;
                                    ctrl_seq += 1;
                                }
                                Some("control-cancel") => {
                                    mux.check_operation_admission(
                                        MessageClass::Cancellation,
                                        "rabs.worker.cancel.v1",
                                    )
                                    .map_err(|refusal| {
                                        ObjectTransferError::Protocol(refusal.to_string())
                                    })?;
                                    let ack = json!({
                                        "kind": "control-cancel-ack",
                                        "transfer_id": transfer_id,
                                    });
                                    let bytes = serde_json::to_vec(&ack).map_err(|error| {
                                        ObjectTransferError::Protocol(format!(
                                            "encode cancel ack: {error}"
                                        ))
                                    })?;
                                    mux.enqueue_control(
                                        SequenceDomain::AuthorityControl,
                                        ctrl_seq,
                                        &bytes,
                                    )
                                    .map_err(|error| ObjectTransferError::Protocol(error.to_string()))?;
                                    ctrl_seq += 1;
                                    mux.flush_all().await?;
                                    completed = true;
                                }
                                Some("transfer-ack") => {
                                    let granted = ctrl["credit_grant"].as_u64().unwrap_or(0);
                                    credit.acked(granted);
                                }
                                Some("transfer-complete") => {
                                    completed = true;
                                }
                                other => {
                                    return Err(ObjectTransferError::Protocol(format!(
                                        "unexpected control frame during send: {other:?}"
                                    )));
                                }
                            }
                        }
                        AtpMuxEvent::Inbound(AtpMuxFrame::ObjectChunk(_)) => {
                            return Err(ObjectTransferError::Protocol(
                                "server received unexpected bulk chunk during send".to_owned(),
                            ));
                        }
                        AtpMuxEvent::OutboundProgressed(_) => {}
                        AtpMuxEvent::Eof => return Ok(mux.stats()),
                    }
                }
            }
            other => {
                return Err(ObjectTransferError::Protocol(format!(
                    "unsupported ATP object request kind: {other:?}"
                )));
            }
        }
    }
}

fn finalize_sparse_transfer(
    transfer: SparseTransfer,
    store: &mut dyn RabsMetadataStore,
    durability: DurabilityPolicy,
) -> Result<PutOutcome, ObjectTransferError> {
    transfer.finish(store, durability).map_err(|error| match error {
        SparseError::DeclaredDigestMismatch { declared, computed } => {
            ObjectTransferError::WholeObjectDigestMismatch { declared, computed }
        }
        other => ObjectTransferError::Storage(format!("SparseTransfer::finish: {other:?}")),
    })
}

fn flush_staged_runs(
    transfer: &mut SparseTransfer,
    staged: &mut BTreeMap<u64, Vec<u8>>,
) -> Result<(), ObjectTransferError> {
    if staged.is_empty() {
        return Ok(());
    }
    let drained = std::mem::take(staged);
    let mut iter = drained.into_iter();
    let Some((mut run_offset, mut run_bytes)) = iter.next() else {
        return Ok(());
    };
    for (offset, bytes) in iter {
        if run_offset.saturating_add(run_bytes.len() as u64) == offset {
            run_bytes.extend_from_slice(&bytes);
        } else {
            transfer
                .write_range(run_offset, &run_bytes)
                .map_err(|error| {
                    ObjectTransferError::Storage(format!("SparseTransfer::write_range: {error:?}"))
                })?;
            run_offset = offset;
            run_bytes = bytes;
        }
    }
    transfer
        .write_range(run_offset, &run_bytes)
        .map_err(|error| {
            ObjectTransferError::Storage(format!("SparseTransfer::write_range: {error:?}"))
        })?;
    Ok(())
}

fn total_chunks_for(total_bytes: u64, chunk_size: u32) -> u64 {
    total_bytes.div_ceil(u64::from(chunk_size))
}

fn expected_chunk_len(total_bytes: u64, chunk_size: u32, chunk_index: u64) -> u64 {
    let cs = u64::from(chunk_size);
    let offset = (chunk_index - 1) * cs;
    total_bytes.saturating_sub(offset).min(cs)
}

fn reconstruct_ack_state(
    transfer: &SparseTransfer,
    total_bytes: u64,
    chunk_size: u32,
    total_chunks: u64,
) -> TransferAckState {
    let mut ack_state = TransferAckState::default();
    if total_chunks == 0 {
        return ack_state;
    }
    let cs = u64::from(chunk_size);
    for (range_offset, range_len) in transfer.received() {
        let range_end = range_offset.saturating_add(range_len);
        let first_idx = range_offset.div_ceil(cs) + 1;
        let last_idx = range_end.min(total_bytes).div_ceil(cs);
        for chunk_index in first_idx..=last_idx.min(total_chunks) {
            let c_off = (chunk_index - 1) * cs;
            let c_end = c_off.saturating_add(expected_chunk_len(total_bytes, chunk_size, chunk_index));
            if c_off >= range_offset && c_end <= range_end {
                let _ = ack_state.receive_chunk(chunk_index);
            }
        }
    }
    ack_state
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn parse_hex_32(raw: &str) -> Result<[u8; 32], ObjectTransferError> {
    if raw.len() != 64 {
        return Err(ObjectTransferError::Protocol(
            "expected 64-character hex digest".to_owned(),
        ));
    }
    let mut out = [0_u8; 32];
    for (slot, &[hi, lo]) in out.iter_mut().zip(raw.as_bytes().as_chunks::<2>().0) {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(ObjectTransferError::Protocol("invalid hex digit".to_owned())),
        };
        *slot = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::net::TcpListener;
    use asupersync::runtime::RuntimeBuilder;
    use rabs_asupersync::daemon_runtime::block_on_top_level;
    use rabs_asupersync::worker_transport::{accept_object_mux, connect_object_mux};
    use rabs_cas::blob_store::read_verified_object;
    use rabs_cas::digest_set::{DigestRequest, digest_set};
    use rabs_cas::metadata_store::{RusqliteEngine, SqlMetadataStore, SqlValue};
    use std::path::Path;
    use std::sync::mpsc;

    fn openssl(root: &Path, args: &[&str]) {
        let output = std::process::Command::new("openssl")
            .current_dir(root)
            .args(args)
            .output()
            .expect("openssl required for mTLS tests");
        assert!(
            output.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn make_mtls_fixture(root: &Path) -> (TlsFiles, TlsFiles, [u8; 32], [u8; 32]) {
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
                "/CN=RABS Object Mux Test CA",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
        let mk_leaf = |name: &str, usage: &str, serial: &str| -> TlsFiles {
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
                    "ca.pem",
                    "-CAkey",
                    "ca.key",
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
                ca: root.join("ca.pem"),
                certificate: root.join(format!("{name}.pem")),
                private_key: root.join(format!("{name}.key")),
            }
        };
        let server = mk_leaf("server", "serverAuth", "10");
        let client = mk_leaf("client", "clientAuth", "11");
        let server_pin = server.local_identity().unwrap().peer_id;
        let client_pin = client.local_identity().unwrap().peer_id;
        (server, client, server_pin, client_pin)
    }

    fn deterministic_blob(len: usize, seed: u8) -> Vec<u8> {
        let mut out = vec![0_u8; len];
        let mut state = u64::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        for chunk in out.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = state.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        out
    }

    fn atp_digest(bytes: &[u8]) -> TypedDigest {
        digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id
    }

    fn spawn_object_server(
        server_tls: TlsFiles,
        client_pin: [u8; 32],
        provider: MemoryObjectProvider,
        faults: ServerFaultInjection,
        max_connections: usize,
    ) -> (String, std::thread::JoinHandle<Vec<AtpMuxStats>>) {
        let (addr_tx, addr_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let rt = RuntimeBuilder::current_thread().build().unwrap();
            block_on_top_level(&rt, async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap().to_string();
                let acceptor = server_tls.object_transfer_acceptor().unwrap();
                addr_tx.send(addr).unwrap();
                let mut stats = Vec::new();
                for _ in 0..max_connections {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut peer = accept_object_mux(
                        &acceptor,
                        stream,
                        &[client_pin],
                        TrustScope::Worker,
                    )
                    .await
                    .unwrap();
                    let mut p = provider.clone();
                    match serve_object_mux_session(&mut peer.mux, &mut p, faults).await {
                        Ok(s) => stats.push(s),
                        Err(_) => stats.push(peer.mux.stats()),
                    }
                }
                stats
            })
        });
        let addr = addr_rx.recv().unwrap();
        (addr, handle)
    }

    #[test]
    fn live_mtls_128_mib_binary_atp_control_under_bulk_preemption_and_zero_hex_overhead() {
        let temp = crate::test_util::private_tempdir();
        let (server_tls, client_tls, server_pin, client_pin) = make_mtls_fixture(temp.path());

        // 128 MiB payload = 2048 × 64 KiB raw binary ATP ObjectData chunks.
        let payload_len = 128 * 1024 * 1024;
        let payload = deterministic_blob(payload_len, 0x42);
        let declared = atp_digest(&payload);

        let mut provider = MemoryObjectProvider::default();
        provider.insert(declared.bytes, payload);

        let (addr, server_handle) = spawn_object_server(
            server_tls,
            client_pin,
            provider,
            ServerFaultInjection {
                drop_after_chunks: 0,
                corrupt_chunk_index: 0,
                burst_prefetch_chunks: 24,
            },
            1,
        );

        let cas_root = temp.path().join("cas");
        std::fs::create_dir_all(&cas_root).unwrap();
        let layout = BlobStoreLayout::open(&cas_root).unwrap();
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();

        let options = ObjectFetchOptions {
            transfer_id: 901,
            operation_id: 901,
            attempt_id: 1,
            chunk_size: DEFAULT_CHUNK_BYTES,
            credit_window: 32, // 2 MiB durable SparseTransfer windows -> 64 ACKs for 2048 chunks!
            durability: DurabilityPolicy::FastLocal,
            control_probes: ControlProbeConfig {
                every_n_chunks: 80,
                max_probes: 25,
            },
        };

        let rt = RuntimeBuilder::current_thread().build().unwrap();
        let started = Instant::now();
        let receipt = block_on_top_level(&rt, async {
            let mut peer = connect_object_mux(
                &addr,
                "localhost",
                &client_tls,
                server_pin,
                TrustScope::Worker,
            )
            .await
            .unwrap();
            // Verify FindMissingObjects returns our object as missing before transfer.
            let missing = find_missing_objects_over_atp(&mut peer.mux, vec![declared.bytes], 1)
                .await
                .unwrap();
            assert_eq!(missing, vec![declared.bytes]);

            fetch_object_over_atp_mux(
                &mut peer.mux,
                &layout,
                &mut store,
                &declared,
                payload_len as u64,
                &options,
            )
            .await
            .unwrap()
        });
        let elapsed = started.elapsed();
        let server_stats = server_handle.join().unwrap();

        assert_eq!(receipt.outcome, PutOutcome::Stored);
        assert_eq!(receipt.total_bytes, payload_len as u64);
        assert_eq!(receipt.total_chunks, 2048);
        assert_eq!(receipt.chunks_received_this_session, 2048);
        // Flat windowed ACK ratio (J013): 64 ACKs for 2048 chunks, NOT 2048!
        assert_eq!(receipt.acks_sent, 64);

        // Verify raw binary wire efficiency: wire bytes / payload bytes < 1.01 (NO 2x hex bloat!).
        let s = server_stats[0];
        assert_eq!(s.bulk_payload_bytes_sent, payload_len as u64);
        let wire_overhead_bytes = s.bulk_wire_bytes_sent - s.bulk_payload_bytes_sent;
        assert!(
            wire_overhead_bytes < (payload_len as u64) / 100,
            "binary ObjectData overhead must be <1% (got {wire_overhead_bytes} bytes over {payload_len})"
        );
        // Prove control frames actually preempted queued bulk frames during saturation!
        assert!(
            s.control_preempted_bulk > 0,
            "urgent control pongs must preempt queued bulk frames under saturation: {s:?}"
        );

        // Control-under-bulk latency SLO across all 25 probes during 128 MiB mTLS transfer:
        assert_eq!(receipt.control_probe_rtts_us.len(), 25);
        let mut sorted = receipt.control_probe_rtts_us.clone();
        sorted.sort_unstable();
        let p95_us = sorted[(sorted.len() * 95) / 100];
        assert!(
            p95_us < 100_000,
            "control-under-bulk p95 RTT must stay < 100 ms during 128 MiB transfer (got {p95_us} us; total={elapsed:?}; samples={sorted:?})"
        );
    }

    #[test]
    fn live_mtls_interrupted_transfer_resumes_exact_holes_without_duplicate_publication() {
        let temp = crate::test_util::private_tempdir();
        let (server_tls, client_tls, server_pin, client_pin) = make_mtls_fixture(temp.path());

        let payload_len = 4 * 1024 * 1024; // 4 MiB = 64 × 64 KiB chunks
        let payload = deterministic_blob(payload_len, 0x77);
        let declared = atp_digest(&payload);

        let mut provider = MemoryObjectProvider::default();
        provider.insert(declared.bytes, payload.clone());

        // Server 1 hard-drops after sending 24 chunks (window=16 -> 16 chunks ACKed & durable!).
        let (drop_addr, drop_handle) = spawn_object_server(
            server_tls.clone(),
            client_pin,
            provider.clone(),
            ServerFaultInjection {
                drop_after_chunks: 24,
                corrupt_chunk_index: 0,
                burst_prefetch_chunks: 0,
            },
            1,
        );
        // Server 2 serves cleanly on reconnect (accepts 2 sessions to also test duplicate idempotency).
        let (resume_addr, resume_handle) = spawn_object_server(
            server_tls,
            client_pin,
            provider,
            ServerFaultInjection::default(),
            1,
        );

        let cas_root = temp.path().join("cas");
        std::fs::create_dir_all(&cas_root).unwrap();
        let layout = BlobStoreLayout::open(&cas_root).unwrap();
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();

        let options = ObjectFetchOptions {
            transfer_id: 42,
            operation_id: 42,
            attempt_id: 1,
            chunk_size: DEFAULT_CHUNK_BYTES,
            credit_window: 16,
            durability: DurabilityPolicy::Durable,
            control_probes: ControlProbeConfig::default(),
        };

        let rt = RuntimeBuilder::current_thread().build().unwrap();
        // Attempt 1: interrupted mid-transfer after window 1 (chunks 1..=16) is durable!
        let first_err = block_on_top_level(&rt, async {
            let mut peer = connect_object_mux(
                &drop_addr,
                "localhost",
                &client_tls,
                server_pin,
                TrustScope::Worker,
            )
            .await
            .unwrap();
            fetch_object_over_atp_mux(
                &mut peer.mux,
                &layout,
                &mut store,
                &declared,
                payload_len as u64,
                &options,
            )
            .await
            .unwrap_err()
        });
        assert!(
            matches!(first_err, ObjectTransferError::Transport(_)),
            "expected transport interruption, got {first_err:?}"
        );
        let _ = drop_handle.join().unwrap();

        // Attempt 2: reconnect on fresh mTLS session -> resumes at cumulative=16, transmits ONLY 48 holes!
        let resumed = block_on_top_level(&rt, async {
            let mut peer = connect_object_mux(
                &resume_addr,
                "localhost",
                &client_tls,
                server_pin,
                TrustScope::Worker,
            )
            .await
            .unwrap();
            fetch_object_over_atp_mux(
                &mut peer.mux,
                &layout,
                &mut store,
                &declared,
                payload_len as u64,
                &options,
            )
            .await
            .unwrap()
        });
        let resume_stats = resume_handle.join().unwrap();
        assert_eq!(resumed.outcome, PutOutcome::Stored);
        assert_eq!(resumed.resumed_from_cumulative, 16);
        assert_eq!(resumed.chunks_received_this_session, 48);
        assert_eq!(resume_stats[0].bulk_frames_sent, 48);

        // Verify published CAS object bytes match 100% and a single location row exists.
        let stored_bytes = read_verified_object(&mut store, &declared, payload_len as u64, |_, _| {
            unreachable!("raw storage profile")
        })
        .unwrap();
        assert_eq!(stored_bytes, payload);

        // Re-publishing the exact same object produces AlreadyPresent (zero duplicate publication).
        let (dup_addr, dup_handle) = spawn_object_server(
            TlsFiles {
                ca: temp.path().join("ca.pem"),
                certificate: temp.path().join("server.pem"),
                private_key: temp.path().join("server.key"),
            },
            client_pin,
            {
                let mut p = MemoryObjectProvider::default();
                p.insert(declared.bytes, payload);
                p
            },
            ServerFaultInjection::default(),
            1,
        );
        let dup_options = ObjectFetchOptions {
            attempt_id: 2,
            ..options
        };
        let second = block_on_top_level(&rt, async {
            let mut peer = connect_object_mux(
                &dup_addr,
                "localhost",
                &client_tls,
                server_pin,
                TrustScope::Worker,
            )
            .await
            .unwrap();
            fetch_object_over_atp_mux(
                &mut peer.mux,
                &layout,
                &mut store,
                &declared,
                payload_len as u64,
                &dup_options,
            )
            .await
            .unwrap()
        });
        let _ = dup_handle.join().unwrap();
        assert_eq!(second.outcome, PutOutcome::AlreadyPresent);
    }

    #[test]
    fn live_mtls_corrupt_chunk_quarantines_bad_replica_and_refetches_remaining_holes_from_healthy_peer() {
        let temp = crate::test_util::private_tempdir();
        let (server_tls, client_tls, server_pin, client_pin) = make_mtls_fixture(temp.path());

        let payload_len = 2 * 1024 * 1024; // 2 MiB = 32 × 64 KiB chunks
        let payload = deterministic_blob(payload_len, 0x99);
        let declared = atp_digest(&payload);

        let mut provider = MemoryObjectProvider::default();
        provider.insert(declared.bytes, payload.clone());

        // Replica A: delivers window 1 (chunks 1..=8) cleanly, then corrupts chunk 10!
        let (bad_addr, bad_handle) = spawn_object_server(
            server_tls.clone(),
            client_pin,
            provider.clone(),
            ServerFaultInjection {
                drop_after_chunks: 0,
                corrupt_chunk_index: 10,
                burst_prefetch_chunks: 0,
            },
            1,
        );
        // Replica B: healthy peer serving remaining holes 9..=32 cleanly!
        let (good_addr, good_handle) = spawn_object_server(
            server_tls,
            client_pin,
            provider,
            ServerFaultInjection::default(),
            1,
        );

        let cas_root = temp.path().join("cas");
        std::fs::create_dir_all(&cas_root).unwrap();
        let layout = BlobStoreLayout::open(&cas_root).unwrap();
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();

        let replicas = vec![
            ReplicaEndpoint {
                location_id: "atp://worker-corrupt-a".to_owned(),
                address: bad_addr,
                server_name: "localhost".to_owned(),
                peer_pin: server_pin,
                role: TrustScope::Worker,
            },
            ReplicaEndpoint {
                location_id: "atp://worker-healthy-b".to_owned(),
                address: good_addr,
                server_name: "localhost".to_owned(),
                peer_pin: server_pin,
                role: TrustScope::Worker,
            },
        ];

        let options = ObjectFetchOptions {
            transfer_id: 77,
            operation_id: 77,
            attempt_id: 1,
            chunk_size: DEFAULT_CHUNK_BYTES,
            credit_window: 8,
            durability: DurabilityPolicy::Durable,
            control_probes: ControlProbeConfig::default(),
        };

        let rt = RuntimeBuilder::current_thread().build().unwrap();
        let failover = block_on_top_level(&rt, async {
            fetch_object_with_quarantine_failover(
                &replicas,
                &client_tls,
                &layout,
                &mut store,
                &declared,
                payload_len as u64,
                &options,
            )
            .await
            .unwrap()
        });
        let _ = bad_handle.join().unwrap();
        let good_stats = good_handle.join().unwrap();

        assert_eq!(failover.served_by_location, "atp://worker-healthy-b");
        assert_eq!(
            failover.quarantined_locations,
            vec!["atp://worker-corrupt-a".to_owned()]
        );
        assert_eq!(failover.receipt.outcome, PutOutcome::Stored);
        // Healthy replica resumed from durable prefix (chunks 1..=8) and sent ONLY 24 holes!
        assert_eq!(failover.receipt.resumed_from_cumulative, 8);
        assert_eq!(failover.receipt.chunks_received_this_session, 24);
        assert_eq!(good_stats[0].bulk_frames_sent, 24);

        // Verify durable quarantine rows exist in SQLite for the corrupt replica!
        let loc_rows = store
            .query(
                "SELECT quarantined FROM object_locations WHERE object_key = ?1 AND store_path = ?2",
                &[
                    SqlValue::Text(digest_key(&declared)),
                    SqlValue::Text("atp://worker-corrupt-a".to_owned()),
                ],
            )
            .unwrap();
        assert_eq!(loc_rows[0][0], SqlValue::Int(1));

        let q_rows = store
            .query(
                "SELECT COUNT(*) FROM quarantines WHERE scope = 'location' AND subject = ?1",
                &[SqlValue::Text("atp://worker-corrupt-a".to_owned())],
            )
            .unwrap();
        assert_eq!(q_rows[0][0], SqlValue::Int(1));

        // Verify published CAS object is 100% byte-identical and uncorrupted!
        let stored_bytes = read_verified_object(&mut store, &declared, payload_len as u64, |_, _| {
            unreachable!("raw storage profile")
        })
        .unwrap();
        assert_eq!(stored_bytes, payload);
    }

    #[test]
    fn zero_rtt_early_data_refuses_state_changing_transfer_and_domain_window_drops_replays() {
        use rabs_asupersync::worker_transport::AtpObjectMux;

        let rt = RuntimeBuilder::current_thread().build().unwrap();
        block_on_top_level(&rt, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_stream, server_stream) = (
                asupersync::net::TcpStream::connect(addr).await.unwrap(),
                listener.accept().await.unwrap().0,
            );
            let mut client = AtpObjectMux::new_early_data(client_stream);
            let mut server = AtpObjectMux::new(server_stream);

            // 1. 0-RTT early-data refuses ActionSubmission, Cancellation, Publication, LeaseChange!
            for (class, op) in [
                (MessageClass::ActionSubmission, "rabs.worker.execute_action.v1"),
                (MessageClass::Cancellation, "rabs.worker.cancel.v1"),
                (MessageClass::Publication, "rabs.worker.publication.v1"),
                (MessageClass::LeaseChange, "rabs.worker.lease.v1"),
            ] {
                assert!(
                    client.check_operation_admission(class, op).is_err(),
                    "{class:?} must be refused in 0-RTT"
                );
            }
            // Allowlisted read-only probe is permitted in 0-RTT!
            assert!(
                client
                    .check_operation_admission(MessageClass::ReadOnlyQuery, "rabs.worker.probe.v1")
                    .is_ok()
            );

            // 2. Per-domain sequence window drops replayed seq=1 idempotently (J023).
            client.mark_handshake_complete();
            client
                .enqueue_control(SequenceDomain::AuthorityControl, 1, b"{\"kind\":\"first\"}")
                .unwrap();
            // Replay identical seq=1 (as in a replayed flight).
            client
                .enqueue_control(SequenceDomain::AuthorityControl, 1, b"{\"kind\":\"replay\"}")
                .unwrap();
            // Next fresh seq=2.
            client
                .enqueue_control(SequenceDomain::AuthorityControl, 2, b"{\"kind\":\"second\"}")
                .unwrap();
            client.flush_all().await.unwrap();

            let f1 = server.recv_frame().await.unwrap().unwrap();
            let f2 = server.recv_frame().await.unwrap().unwrap();
            match f1 {
                AtpMuxFrame::Control(m) => {
                    assert_eq!(m.seq, 1);
                    assert_eq!(m.payload, b"{\"kind\":\"first\"}");
                }
                _ => panic!("expected control"),
            }
            match f2 {
                AtpMuxFrame::Control(m) => {
                    assert_eq!(m.seq, 2);
                    assert_eq!(m.payload, b"{\"kind\":\"second\"}");
                }
                _ => panic!("expected control"),
            }
            assert_eq!(server.stats().duplicate_control_ignored, 1);
            assert_eq!(server.domain_high_water(SequenceDomain::AuthorityControl), 2);
        });
    }
}
